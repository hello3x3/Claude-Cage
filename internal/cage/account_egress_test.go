package cage

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lee-xeo/Claude-Cage/internal/exitpolicy"
	"github.com/Lee-xeo/Claude-Cage/internal/managedproxy"
	"github.com/miekg/dns"
)

type accountTestDial func(context.Context, string, string) (net.Conn, error)

func (f accountTestDial) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

func TestAccountRouteRetirementClosesLANDialAndTunnel(t *testing.T) {
	profile := t.TempDir()
	store, err := managedproxy.Load(profile)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Import("qa", "", []byte(`proxies: [{name: qa, type: socks5, server: 203.0.113.10, port: 1}]`), "qa", 0, ""); err != nil {
		t.Fatal(err)
	}
	store.Selected, store.Revision = store.Sources[0].Nodes[0].ID, "test-revision"
	if err := store.Save(profile); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.ProxyURL, cfg.ProxyRevision = store.Endpoint(), store.Revision
	configPath := filepath.Join(profile, "config.json")
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	base, err := gateSocketBase(profile)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, "acct-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	gate := fixtureGate(t) // The public lease stays closed throughout.
	target, ok := gate.raw.LANProbe()
	if !ok {
		t.Fatal("no eligible LAN policy fixture")
	}
	upstream, peer := net.Pipe()
	defer upstream.Close()
	defer peer.Close()
	var first atomic.Bool
	waiting, cancelled := make(chan struct{}), make(chan struct{})
	gate.raw.connect = accountTestDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != target.String() {
			return nil, fmt.Errorf("unexpected dial %s %s", network, addr)
		}
		if first.CompareAndSwap(false, true) {
			return upstream, nil
		}
		close(waiting)
		<-ctx.Done()
		close(cancelled)
		return nil, ctx.Err()
	})
	routes := nodeListeners{gate: gate, configPath: configPath, dir: dir}
	if err := routes.prepare(store.Selected); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(routes.close)
	connect := func() net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("unix", filepath.Join(dir, "n-"+store.Selected), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	reader := bufio.NewReader(connect())
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("LAN CONNECT with closed public lease: %s", resp.Status)
	}
	connect()
	select {
	case <-waiting:
	case <-time.After(3 * time.Second):
		t.Fatal("second account dial never started")
	}

	routes.close()
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("retired account still holds pending LAN dial")
	}
	peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("retired account kept upstream connection: %v", err)
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatalf("retired account kept hijacked client connection: %v", err)
	}
}

func TestAccountRouteRequiresBothGateAndNodeEvidence(t *testing.T) {
	g := fixtureGate(t)
	verified := 0
	accepted := true
	h := nodeHandler{parent: g, life: t.Context(), fingerprint: g.Status().Configuration, verify: func(context.Context) error {
		verified++
		if !accepted {
			return errors.New("exit changed")
		}
		return nil
	}}
	reject := func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/dns", nil))
		if w.Code != http.StatusForbidden {
			t.Fatalf("closed gate served request: %d", w.Code)
		}
	}
	reject()
	if verified != 0 {
		t.Fatal("closed gate sent probes")
	}
	ready := func(expected int) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodHead, "/ready", nil))
		if w.Code != expected {
			t.Fatalf("account node readiness is %d, want %d", w.Code, expected)
		}
	}
	ready(http.StatusForbidden)
	fixtureGrant(t, g)
	ready(http.StatusNoContent)
	permit, err := h.check(t.Context(), g.Status().Epoch, false)
	if err != nil {
		t.Fatal(err)
	}
	accepted = false
	h.checked = time.Now().Add(-time.Minute)
	ready(http.StatusForbidden)
	reject()
	select {
	case <-permit.Done():
	default:
		t.Fatal("active connections retained node permission")
	}
	g.Close("offline")
	accepted = true
	h.checked = time.Time{}
	reject()
	if verified != 2 {
		t.Fatal("unexpected verification count", verified)
	}
}

func TestNodeProbeDoesNotInheritRequestCancellation(t *testing.T) {
	g := fixtureGate(t)
	fixtureGrant(t, g)
	observed := make(chan context.Context, 1)
	release := make(chan struct{})
	h := nodeHandler{parent: g, life: t.Context(), fingerprint: g.Status().Configuration,
		verify: func(ctx context.Context) error {
			observed <- ctx
			<-release
			return ctx.Err()
		}}
	first, cancel := context.WithCancel(context.Background())
	type result struct {
		permit context.Context
		err    error
	}
	done := make(chan result, 1)
	go func() {
		permit, err := h.check(first, g.Status().Epoch, false)
		done <- result{permit, err}
	}()
	probe := <-observed
	cancel()
	if probe.Err() != nil {
		t.Fatal("node probe inherited the first request's cancellation")
	}
	close(release)
	got := <-done
	if got.err != nil || got.permit == nil || got.permit.Err() != nil {
		t.Fatal("cancelled request revoked the account-wide permit", got.err)
	}
	second, err := h.check(context.Background(), g.Status().Epoch, false)
	if err != nil || second.Err() != nil {
		t.Fatal("account permit unusable after first request was cancelled", err)
	}
}

func TestLocationLookupOptionsFollowWorkbenchPreference(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	if LocationLookupOptions(configPath).IPInfoFallback {
		t.Fatal("missing preferences must keep the ipinfo.io fallback off")
	}
	for _, tc := range []struct {
		body string
		want exitpolicy.LookupOptions
	}{
		{`{"reuse_claude_login":true}`, exitpolicy.LookupOptions{}},
		{`{"location_ipinfo_fallback":false}`, exitpolicy.LookupOptions{}},
		{`not json`, exitpolicy.LookupOptions{}},
		{`{"location_ipinfo_fallback":true}`, exitpolicy.LookupOptions{IPInfoFallback: true}},
		{`{"location_ip2location_fallback":true}`, exitpolicy.LookupOptions{IP2LocationFallback: true}},
		{`{"location_ipinfo_fallback":true,"location_ip2location_fallback":true}`, exitpolicy.LookupOptions{IPInfoFallback: true, IP2LocationFallback: true}},
	} {
		if err := os.WriteFile(filepath.Join(dir, "workbench.json"), []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := LocationLookupOptions(configPath); got != tc.want {
			t.Fatalf("%s: providers = %v, want %v", tc.body, got, tc.want)
		}
	}
}

func TestSaveAndLoadNodeLocation(t *testing.T) {
	profile := t.TempDir()
	nodeID := strings.Repeat("a", 24)
	if _, ok := LoadNodeLocation(profile, nodeID); ok {
		t.Fatal("missing node location reported ok")
	}
	if _, ok := LoadNodeLocation(profile, "not-a-valid-node-id"); ok {
		t.Fatal("invalid node id reported ok")
	}
	policyFile := filepath.Join(managedproxy.Dir(profile), "account-policy", nodeID+".json")
	saveNodeLocation(policyFile, exitpolicy.Location{CountryCode: "jp", Timezone: "Asia/Tokyo"})
	got, ok := LoadNodeLocation(profile, nodeID)
	if !ok || got.CountryCode != "JP" || got.Timezone != "Asia/Tokyo" {
		t.Fatalf("LoadNodeLocation = (%+v, %v), want ({JP Asia/Tokyo}, true)", got, ok)
	}
}

func TestAccountDNSPreservesTCPRetryForLargeAnswers(t *testing.T) {
	doh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err := q.Unpack(wire); err != nil {
			t.Error(err)
			return
		}
		reply := new(dns.Msg).SetReply(q)
		reply.Compress = true
		for i := 1; i <= 40; i++ {
			reply.Answer = append(reply.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(192, 0, 2, byte(i))})
		}
		wire, _ = reply.Pack()
		w.Write(wire)
	}))
	defer doh.Close()
	g := fixtureGate(t)
	fixtureGrant(t, g)
	h := nodeHandler{parent: g, life: t.Context(), fingerprint: g.Status().Configuration, verify: func(context.Context) error { return nil },
		raw: &Egress{client: doh.Client(), dnsURLs: []string{doh.URL}}}
	q := new(dns.Msg).SetQuestion("login.example.", dns.TypeA)
	q.SetEdns0(512, false)
	wire, _ := q.Pack()
	for _, path := range []string{"/dns?udp=1", "/dns"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(wire)))
		reply := new(dns.Msg)
		if err := reply.Unpack(w.Body.Bytes()); err != nil || reply.Id != q.Id {
			t.Fatalf("%s returned HTTP %d, DNS error %v", path, w.Code, err)
		}
		if path == "/dns?udp=1" {
			if w.Body.Len() > 512 || !reply.Truncated || len(reply.Answer) != 0 {
				t.Fatalf("UDP reply %d bytes, TC=%v, %d records", w.Body.Len(), reply.Truncated, len(reply.Answer))
			}
		} else if reply.Truncated || len(reply.Answer) != 40 {
			t.Fatalf("legacy/TCP reply lost records: %d", len(reply.Answer))
		}
	}
}

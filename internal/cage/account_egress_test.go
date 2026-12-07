package cage

import (
	"bufio"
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
	permit, err := h.check(t.Context(), false)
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

func TestLocationLookupOptionsFollowWorkbenchPreference(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	if LocationLookupOptions(configPath).IPInfoFallback {
		t.Fatal("missing preferences must keep the ipinfo.io fallback off")
	}
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`{"reuse_claude_login":true}`, false},
		{`{"location_ipinfo_fallback":false}`, false},
		{`not json`, false},
		{`{"location_ipinfo_fallback":true}`, true},
	} {
		if err := os.WriteFile(filepath.Join(dir, "workbench.json"), []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := LocationLookupOptions(configPath).IPInfoFallback; got != tc.want {
			t.Fatalf("%s: IPInfoFallback = %v, want %v", tc.body, got, tc.want)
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

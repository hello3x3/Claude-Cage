package workbench

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Lee-xeo/Claude-Cage/internal/cage"
	"github.com/Lee-xeo/Claude-Cage/internal/managedproxy"
)

func TestSubscriptionClientUsesSelectedProxyForPrivateDestinations(t *testing.T) {
	s := testServer(t)
	client, err := s.subscriptionClient(false)
	if err != nil {
		t.Fatal(err)
	}
	transport := client.Transport.(*http.Transport)
	const privateURL = "https://10.213.213.213/subscription"
	const redirectURL = "https://subscription.example/redirect"
	transport.RegisterProtocol("https", browserTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != redirectURL {
			return nil, http.ErrSkipAltProtocol
		}
		return &http.Response{StatusCode: http.StatusTemporaryRedirect,
			Header: http.Header{"Location": {privateURL}}, Body: http.NoBody}, nil
	}))
	// Cancel before dialing so a routing regression cannot open a LAN socket.
	// The dialer reports which hop failed even when the operation was canceled.
	dial := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		return dial(ctx, network, addr)
	}
	for _, start := range []string{privateURL, redirectURL} {
		_, err := client.Get(start)
		var failedURL *url.Error
		if !errors.As(err, &failedURL) || failedURL.URL != privateURL ||
			!errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "SOCKS5") {
			t.Fatalf("fetch from %s: expected private URL to use the selected SOCKS5 proxy, got %v", start, err)
		}
	}
}

func TestFailedSubscriptionRefreshKeepsWorkingNodesAndSecretsPrivate(t *testing.T) {
	s := testServer(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, e := listener.Accept()
			if e != nil {
				return
			}
			conn.Close()
		}
	}()
	cfg, err := loadConfig(s.configPath)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := managedproxy.Load(s.profile)
	p.Port = listener.Addr().(*net.TCPAddr).Port
	cfg.ProxyURL = p.Endpoint()
	if err = writePrivate(s.configPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err = p.Import("source", "https://example.com/sub?token=private-subscription", []byte(`proxies: [{name: qa, type: socks5, server: 192.0.2.1, port: 1080, password: private-node-password}]`), "source", 24, ""); err != nil {
		t.Fatal(err)
	}
	p.Selected = p.Sources[0].Nodes[0].ID
	if err = p.Save(s.profile); err != nil {
		t.Fatal(err)
	}
	before := p.Sources[0]
	if err = s.changeProxy("refresh", proxyInput{ID: "source"}, nil); err == nil {
		t.Fatal("broken subscription accepted")
	}
	after, err := managedproxy.Load(s.profile)
	if err != nil {
		t.Fatal(err)
	}
	if after.Sources[0].Nodes[0].ID != before.Nodes[0].ID || after.Selected != p.Selected || !after.Sources[0].Updated.Equal(before.Updated) || after.Sources[0].Error == "" {
		t.Fatal("failed refresh replaced last good data")
	}
	w := request(s, "GET", "/api/proxy", s.origin, "", true)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, secret := range []string{"private-subscription", "private-node-password", p.Auth} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("status leaked proxy credentials")
		}
	}
	if w = request(s, "POST", "/api/proxy/stop", s.origin, `{}`, false); w.Code != 401 {
		t.Fatal("proxy mutation accepted without authentication")
	}
}

func TestSettingsCannotWriteProxyEndpoint(t *testing.T) {
	s := testServer(t)
	for _, body := range []string{`{"proxy_url":"socks5://127.0.0.1:7890"}`, `{"proxy_username":"user"}`, `{"proxy_password":"secret"}`} {
		if w := request(s, "POST", "/api/settings", s.origin, body, true); w.Code != 400 {
			t.Fatal("removed proxy settings accepted", w.Code)
		}
	}
	if w := request(s, "POST", "/api/proxy/migrate", s.origin, `{}`, true); w.Code != 404 {
		t.Fatal("removed migration entry accepted", w.Code)
	}
}

// A DNS settings save restarts the environment; the core must be reloaded
// then so its resolvers match guest DNS and the network check.
func TestProxyDNSOutdatedCoversEveryDNSSetting(t *testing.T) {
	cfg := cage.DefaultConfig()
	store := managedproxy.Store{GuestDNS: cfg.DNSEndpoints(), BootstrapDNS: cfg.BootstrapEndpoints()}
	if proxyDNSOutdated(store, cfg) {
		t.Fatal("matching core DNS reported outdated")
	}
	if proxyDNSOutdated(managedproxy.Store{}, cfg) {
		t.Fatal("a store from before the DNS options must not force a core reload with default settings")
	}
	primary := cfg
	primary.DNSURL = "https://dns.example/dns-query"
	backup := cfg
	backup.DNS = cage.NewDNSOptions([]string{"https://9.9.9.9/dns-query"}, nil, false)
	public := cfg
	public.DNS = cage.NewDNSOptions(nil, nil, true)
	bootstrap := cfg
	bootstrap.DNS = cage.NewDNSOptions(nil, []string{"https://223.5.5.5/dns-query"}, false)
	for name, changed := range map[string]cage.Config{"primary": primary, "backup": backup, "public fallback": public, "node resolvers": bootstrap} {
		if !proxyDNSOutdated(store, changed) {
			t.Fatalf("%s change not detected", name)
		}
	}
}

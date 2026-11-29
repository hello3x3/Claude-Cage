package cage

import (
	"context"
	"errors"
	"net"
	"testing"
)

// Refuse every connection after recording its peer. This keeps both the
// configured proxy and every possible direct destination off the network.
type unavailableRecordingProxy struct {
	peers []string
}

func (p *unavailableRecordingProxy) DialContext(_ context.Context, _ string, address string) (net.Conn, error) {
	p.peers = append(p.peers, address)
	return nil, errors.New("fixture proxy unavailable")
}

func TestDialViaProxyKeepsPrivateTargetsOnSelectedProxy(t *testing.T) {
	egress, err := NewEgress(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"10.1.2.3:443", "172.18.0.9:8443", "192.168.17.8:443", "subscription.example:443"} {
		t.Run(target, func(t *testing.T) {
			proxy := &unavailableRecordingProxy{}
			egress.connect = proxy
			if _, err := egress.DialViaProxy(t.Context(), "tcp", target); err == nil {
				t.Fatal("expected unavailable proxy to fail the connection")
			}
			if len(proxy.peers) != 1 || proxy.peers[0] != egress.upstream.Host {
				t.Fatalf("attempted connections = %v, want only the configured proxy %s", proxy.peers, egress.upstream.Host)
			}
		})
	}
}

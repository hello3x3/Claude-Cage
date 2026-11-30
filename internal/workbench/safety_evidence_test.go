package workbench

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/Lee-xeo/Claude-Cage/internal/cage"
)

func TestLANAccessReportRequiresCurrentTCPPolicy(t *testing.T) {
	checkedAt := time.Now()
	for _, tc := range []struct {
		name   string
		status string
		want   cage.CheckState
	}{
		{"older helper", `{"policy_verified":true}`, cage.CheckUnknown},
		{"legacy LAN flag", `{"lan_enabled":true,"policy_verified":true}`, cage.CheckUnknown},
		{"different LAN policy", `{"lan_enabled":true,"lan_policy":"ssh","policy_verified":true}`, cage.CheckUnknown},
		{"disabled", `{"lan_enabled":false,"lan_policy":"rfc1918-tcp","policy_verified":true}`, cage.CheckUnknown},
		{"unverified", `{"lan_enabled":true,"lan_policy":"rfc1918-tcp"}`, cage.CheckUnknown},
		{"verified TCP policy", `{"lan_enabled":true,"lan_policy":"rfc1918-tcp","policy_verified":true}`, cage.CheckPassed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var status cage.GateStatus
			if err := json.Unmarshal([]byte(tc.status), &status); err != nil {
				t.Fatal(err)
			}
			check := lanAccessCheck(status, checkedAt)
			if check.State != tc.want || check.Critical || !check.CheckedAt.Equal(checkedAt) || check.Evidence == "" {
				t.Fatalf("unexpected LAN policy evidence: %+v", check)
			}
		})
	}
}

func TestLegacyLANReportKeepsOriginalGrant(t *testing.T) {
	report := &cage.SafetyReport{Checks: []cage.SafetyCheck{
		{ID: "lan_access", State: cage.CheckPassed, CheckedAt: time.Now()},
	}}
	display := reportForDisplay(cage.GateStatus{Mode: cage.GateOpen, LANEnabled: true, PolicyVerified: true, Report: report})
	if display.Checks[0].State != cage.CheckUnknown || report.Checks[0].State != cage.CheckPassed {
		t.Fatal("legacy LAN report must show missing evidence and preserve the original gate grant")
	}
}

func TestLinuxDNSRequiresTCPObservations(t *testing.T) {
	var observation guestObservation
	if err := json.Unmarshal([]byte(`{"dns_udp_attempted":true,"resolvers":{"count":1,"confined":true}}`), &observation); err != nil {
		t.Fatal(err)
	}
	issue, confirmed := dnsBypassIssue(observation)
	if issue == "" {
		t.Fatalf("missing TCP/53 and DoT results accepted: issue=%q confirmed=%t", issue, confirmed)
	}
}

func TestLinuxBoundaryRequiresEveryObservation(t *testing.T) {
	fields := map[string]any{
		"link_local_connected": false, "proxy_endpoint_connected": false,
		"dns_udp_attempted": true, "dns_tcp_connected": false, "dot_connected": false,
		"resolvers": map[string]any{"count": 1, "confined": true}, "ipv6_global_addresses": 0,
	}
	before := cage.GateStatus{}
	after := cage.GateStatus{PolicyVerified: true}
	after.Counters.IPv6Denied = 1
	s := &Server{}
	for _, field := range []string{"link_local_connected", "proxy_endpoint_connected", "dns_tcp_connected", "dot_connected", "resolvers", "ipv6_global_addresses"} {
		for _, null := range []bool{false, true} {
			t.Run(field+"/null="+fmt.Sprint(null), func(t *testing.T) {
				input := make(map[string]any, len(fields))
				for key, value := range fields {
					input[key] = value
				}
				if null {
					input[field] = nil
				} else {
					delete(input, field)
				}
				data, _ := json.Marshal(input)
				var v guestObservation
				if err := json.Unmarshal(data, &v); err != nil {
					t.Fatal(err)
				}
				switch field {
				case "link_local_connected", "proxy_endpoint_connected":
					if issue, confirmed := hostReachIssue(v, true); issue == "" || confirmed {
						t.Fatalf("missing host evidence accepted: %q %t", issue, confirmed)
					}
				case "ipv6_global_addresses":
					if s.ipv6PolicyVerified(v, before, after, true) {
						t.Fatal("missing IPv6 evidence accepted despite denial counter")
					}
				default:
					if issue, confirmed := dnsBypassIssue(v); issue == "" || confirmed {
						t.Fatalf("missing DNS evidence accepted: %q %t", issue, confirmed)
					}
				}
			})
		}
	}
	for _, resolver := range []string{`{"count":1}`, `{"confined":true}`} {
		var v guestObservation
		data := `{"dns_udp_attempted":true,"dns_tcp_connected":false,"dot_connected":false,"resolvers":` + resolver + `}`
		if err := json.Unmarshal([]byte(data), &v); err != nil {
			t.Fatal(err)
		}
		if issue, confirmed := dnsBypassIssue(v); issue == "" || confirmed {
			t.Fatalf("partial resolver evidence accepted: %s", data)
		}
	}
	if issue, _ := hostReachIssue(guestObservation{LinkLocalConnected: boolp(false)}, false); issue != "" {
		t.Fatalf("unconfigured proxy demanded: %s", issue)
	}
}

func TestIPv6DenialCannotReplaceLinuxAddressEvidence(t *testing.T) {
	s := &Server{}
	before := cage.GateStatus{}
	after := cage.GateStatus{PolicyVerified: true}
	after.Counters.IPv6Denied = 1
	for _, addresses := range []*int{nil, intp(-1), intp(1), intp(0)} {
		v := guestObservation{IPv6GlobalAddresses: addresses, IPv6DefaultRoutes: 1}
		want := addresses != nil && *addresses == 0
		if got := s.ipv6PolicyVerified(v, before, after, true); got != want {
			t.Fatalf("addresses %v: got %t want %t", addresses, got, want)
		}
	}
	v := guestObservation{IPv6GlobalAddresses: intp(0)}
	if !s.ipv6PolicyVerified(v, before, cage.GateStatus{PolicyVerified: true}, true) {
		t.Fatal("zero addresses and routes rejected")
	}
	v.IPv6Connected = true
	if s.ipv6PolicyVerified(v, before, after, true) {
		t.Fatal("live IPv6 connection accepted")
	}
}

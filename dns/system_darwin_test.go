//go:build darwin

package dns

import (
	"context"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"

	D "github.com/miekg/dns"
)

func TestFilterDarwinDNSServers(t *testing.T) {
	const tun4 = "198.18.0.2"
	const tun6 = "fdfe:dcba:9876::2"

	resolver.AddSystemDnsBlacklist(tun4, tun6)
	t.Cleanup(func() {
		resolver.RemoveSystemDnsBlacklist(tun4, tun6)
	})

	raw := []string{
		" " + tun4 + " ",
		tun6,
		"10.0.205.1",
		"10.0.205.2",
		"10.0.205.1",
		"fe80::1",
		"fe80::2%en1",
		"invalid-ip",
		"",
	}
	got := filterDarwinDNSServers(raw, "en0")
	want := []string{
		"10.0.205.1",
		"10.0.205.2",
		"fe80::1%en0",
		"fe80::2%en1",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filterDarwinDNSServers = %v, want %v", got, want)
	}
}

func TestDarwinDNSReadConfigWithBlacklistedTUN(t *testing.T) {
	const tun4 = "198.18.0.2"
	const tun6 = "fdfe:dcba:9876::2"

	resolver.AddSystemDnsBlacklist(tun4, tun6)
	t.Cleanup(func() {
		resolver.RemoveSystemDnsBlacklist(tun4, tun6)
	})

	servers, err := dnsReadConfig()
	if err != nil {
		t.Fatalf("dnsReadConfig() error = %v", err)
	}
	t.Logf("dnsReadConfig() returned: %v", servers)
	if len(servers) == 0 {
		t.Fatalf("dnsReadConfig() returned 0 servers")
	}
	for _, s := range servers {
		addr, parseErr := netip.ParseAddr(s)
		if parseErr != nil {
			t.Fatalf("dnsReadConfig() returned unparseable addr %q: %v", s, parseErr)
		}
		if s == tun4 || s == tun6 || addr.WithZone("").String() == tun6 {
			t.Fatalf("dnsReadConfig() leaked blacklisted TUN DNS server %q in %v", s, servers)
		}
	}
}

func TestSystemClientLiveLookupAndResetWithBlacklistedTUN(t *testing.T) {
	const tun4 = "198.18.0.2"
	const tun6 = "fdfe:dcba:9876::2"

	resolver.AddSystemDnsBlacklist(tun4, tun6)
	t.Cleanup(func() {
		resolver.RemoveSystemDnsBlacklist(tun4, tun6)
	})

	rs := NewResolver(Config{
		Main: []NameServer{
			{Addr: "223.5.5.5:53", Net: "udp"},
		},
		Policy: []Policy{
			{
				Domain:      "+.apple.com",
				NameServers: []NameServer{{Net: "system"}},
			},
		},
	})
	r := rs.Resolver

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	q := &D.Msg{}
	q.SetQuestion("www.apple.com.", D.TypeA)
	msg, err := r.ExchangeContext(ctx, q)
	if err != nil {
		t.Fatalf("ExchangeContext(www.apple.com) error = %v", err)
	}
	if len(msg.Answer) == 0 {
		t.Fatalf("ExchangeContext(www.apple.com) returned empty Answer: %v", msg)
	}
	t.Logf("ExchangeContext(www.apple.com) answered %d records", len(msg.Answer))

	var sysClient *systemClient
	for _, p := range r.policy {
		if matched := p.Match("www.apple.com"); len(matched) > 0 {
			if sc, ok := matched[0].(*systemClient); ok {
				sysClient = sc
				break
			}
		}
	}
	if sysClient == nil {
		t.Fatalf("failed to locate policy *systemClient")
	}
	if addr := sysClient.Address(); addr == "" || addr == "system()" {
		t.Fatalf("unexpected systemClient.Address() = %q", addr)
	} else {
		t.Logf("systemClient.Address() = %s", addr)
	}

	r.ResetConnection()

	sysClient.mu.Lock()
	flushed := sysClient.lastFlush.IsZero()
	sysClient.mu.Unlock()
	if !flushed {
		t.Fatalf("expected systemClient.lastFlush to be zeroed after Resolver.ResetConnection()")
	}

	r.ClearCache()
	q2 := &D.Msg{}
	q2.SetQuestion("captive.apple.com.", D.TypeA)
	msg2, err := r.ExchangeContext(ctx, q2)
	if err != nil {
		t.Fatalf("ExchangeContext(captive.apple.com) after reset error = %v", err)
	}
	if len(msg2.Answer) == 0 {
		t.Fatalf("ExchangeContext(captive.apple.com) returned empty Answer after reset")
	}
	t.Logf("ExchangeContext(captive.apple.com) after reset answered %d records", len(msg2.Answer))
}

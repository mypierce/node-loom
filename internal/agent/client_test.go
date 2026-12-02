package agent

import (
	"net"
	"net/netip"
	"testing"
)

func TestSelectPublicAddressesPrefersRoutedIPv6(t *testing.T) {
	var addresses []net.Addr
	for _, cidr := range []string{"fd00::1/64", "2406::1/64", "2401::2/64", "100.64.1.2/10", "8.8.8.8/24"} {
		ip, network, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		network.IP = ip
		addresses = append(addresses, network)
	}
	for _, test := range []struct {
		name      string
		preferred netip.Addr
		want      string
	}{
		{"public route", netip.MustParseAddr("2401::2"), "2401::2"},
		{"private route", netip.MustParseAddr("fd00::1"), "2406::1"},
		{"no route", netip.Addr{}, "2406::1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			v4, v6 := selectPublicAddresses(addresses, test.preferred)
			if v4 != "8.8.8.8" || v6 != test.want {
				t.Fatalf("selected IPv4 %q and IPv6 %q, want 8.8.8.8 and %q", v4, v6, test.want)
			}
		})
	}
}

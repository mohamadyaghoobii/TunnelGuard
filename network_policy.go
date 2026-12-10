package main

import (
	"fmt"
	"net/netip"
	"strings"
)
func parseServer(s string) (netip.Addr, error) {
	ip, e := netip.ParseAddr(strings.TrimSpace(s))
	if e != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return netip.Addr{}, fmt.Errorf("enter a literal IPv4 VPN server address, not a hostname or exit IP")
	}
	return ip, nil
}

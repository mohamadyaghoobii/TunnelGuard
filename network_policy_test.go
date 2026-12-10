package main
import "testing"
func TestServerAddress(t *testing.T) {
	for _, s := range []string{"203.0.113.5", " 10.0.0.5 "} {
		if _, e := parseServer(s); e != nil { t.Errorf("valid IPv4 %q: %v", s, e) }
	}
	for _, s := range []string{"", "vpn.example.com", "::1", "2001:db8::1", "127.0.0.1", "0.0.0.0", "255.255.255.255", "224.1.2.3", "169.254.1.2", "1.2.3.4:1194", "::ffff:1.2.3.4"} {
		if _, e := parseServer(s); e == nil { t.Errorf("accepted invalid endpoint %q", s) }
	}
}

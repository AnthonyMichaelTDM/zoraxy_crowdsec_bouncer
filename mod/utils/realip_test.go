package utils

import (
	"testing"

	plugin "github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/zoraxy_plugin"
)

func TestGetClientIP(t *testing.T) {
	forged := map[string][]string{
		"Cf-Connecting-Ip": {"198.51.100.9"},
		"X-Real-Ip":        {"198.51.100.9"},
		"X-Forwarded-For":  {"198.51.100.9"},
	}
	tests := []struct {
		name       string
		clientIP   string
		remoteAddr string
		want       string // empty means an error is expected
	}{
		{"client_ip IPv4", "203.0.113.7", "192.0.2.1:1234", "203.0.113.7"},
		{"client_ip IPv6", "2001:db8::7", "192.0.2.1:1234", "2001:db8::7"},
		{"client_ip IPv6 is canonicalized", "2001:DB8:0::7", "192.0.2.1:1234", "2001:db8::7"},
		{"client_ip IPv4-mapped", "::ffff:203.0.113.7", "192.0.2.1:1234", "203.0.113.7"},
		{"client_ip with zone", "fe80::1%eth0", "192.0.2.1:1234", "fe80::1"},
		{"invalid client_ip does not fall back", "not-an-ip", "192.0.2.1:1234", ""},
		{"no client_ip, IPv4 peer", "", "203.0.113.7:1234", "203.0.113.7"},
		{"no client_ip, IPv4 peer without port", "", "203.0.113.7", "203.0.113.7"},
		{"no client_ip, IPv6 peer", "", "[2001:db8::7]:1234", "2001:db8::7"},
		{"no client_ip, IPv6 peer without port", "", "2001:db8::7", "2001:db8::7"},
		{"no client_ip, IPv4-mapped peer", "", "[::ffff:203.0.113.7]:1234", "203.0.113.7"},
		{"no client_ip, link-local peer", "", "[fe80::1%eth0]:1234", "fe80::1"},
		{"no client_ip, invalid peer", "", "not-an-ip:1234", ""},
		{"nothing", "", "", ""},
	}
	for _, tt := range tests {
		for _, headers := range []map[string][]string{nil, forged} {
			t.Run(tt.name, func(t *testing.T) {
				got, err := GetClientIP(&plugin.DynamicSniffForwardRequest{
					ClientIP: tt.clientIP, RemoteAddr: tt.remoteAddr, Header: headers,
				})
				if got != tt.want || (err != nil) != (tt.want == "") {
					t.Errorf("GetClientIP() = %q, %v, want %q", got, err, tt.want)
				}
			})
		}
	}
}

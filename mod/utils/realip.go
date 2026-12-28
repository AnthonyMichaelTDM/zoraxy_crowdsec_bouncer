package utils

import (
	"net/netip"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/zoraxy_plugin"
)

// GetClientIP returns the IP address to look up in the decision cache.
//
// Zoraxy (>= 3.3.5) resolves the client IP with its own access rules and
// trusted proxy list and sends it as `client_ip`. Older versions don't, in that
// case the address of the connection is used.
//
// The request headers are never consulted: anyone can set them, and the plugin
// can't tell which connections come from a trusted proxy.
func GetClientIP(dsfr *zoraxy_plugin.DynamicSniffForwardRequest) (string, error) {
	if dsfr.ClientIP != "" {
		return ParseIP(dsfr.ClientIP)
	}
	return ParseIP(dsfr.RemoteAddr)
}

// ParseIP validates an address with an optional port, and returns it in the
// form used by the decision cache: no port, no zone, no IPv4-mapped IPv6.
func ParseIP(raw string) (string, error) {
	addrPort, err := netip.ParseAddrPort(raw)
	ip := addrPort.Addr()
	if err != nil {
		if ip, err = netip.ParseAddr(raw); err != nil {
			return "", err
		}
	}
	return ip.WithZone("").Unmap().String(), nil
}

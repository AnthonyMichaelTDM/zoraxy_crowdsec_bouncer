package utils

import (
	"fmt"
	"net/netip"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/zoraxy_plugin"
)

// GetClientIP returns the IP address to look up in the decision cache.
//
// Zoraxy (>= 3.3.5) resolves the client IP with its own access rules and trusted proxy list and sends it as `client_ip`.
// Older versions don't, so on those versions the plugin cannot determine the client IP and will fail-closed (blocking all requests).
func GetClientIP(dsfr *zoraxy_plugin.DynamicSniffForwardRequest) (string, error) {
	if dsfr.ClientIP != "" {
		return parseIP(dsfr.ClientIP)
	} else {
		// If ClientIp is not set, plugin is running on a too-old version of Zoraxy: fail-closed
		return "", fmt.Errorf("Zoraxy did not send client_ip (plugin requires Zoraxy >= 3.3.5)")
	}
}

// ParseIP validates an address with an optional port, and returns it in the
// form used by the decision cache: no port, no zone, no IPv4-mapped IPv6.
func parseIP(raw string) (string, error) {
	addrPort, err := netip.ParseAddrPort(raw)
	ip := addrPort.Addr()
	if err != nil {
		if ip, err = netip.ParseAddr(raw); err != nil {
			return "", err
		}
	}
	return ip.WithZone("").Unmap().String(), nil
}

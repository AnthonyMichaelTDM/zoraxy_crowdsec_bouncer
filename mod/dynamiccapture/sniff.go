package dynamiccapture

import (
	"net/http"
	"sync"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/config"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/decisions"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/metrics"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/utils"
	plugin "github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/zoraxy_plugin"
	"github.com/sirupsen/logrus"
)

// These would otherwise be logged for every request.
var warnMissingClientIP, warnUntrustedCloudflare sync.Once

// The Sniff handler is what decides whether to accept or skip a request
// It is called for each request
//
// TODO: if/when we support captchas, we should maybe add a header to the request, or something
func SniffHandler(logger *logrus.Logger, metricsHandler *metrics.MetricsHandler, config *config.PluginConfig, dsfr *plugin.DynamicSniffForwardRequest, decisions *decisions.Cache) plugin.SniffResult {
	defer metricsHandler.MarkRequestProcessed(dsfr.Hostname)

	// Look up the request IP in the local decision cache.
	ip, err := utils.GetClientIP(dsfr)
	if err != nil {
		// Zoraxy always knows who it is talking to, so this should never happen.
		// Skipping would let the request through without checking it.
		logger.Errorf("Blocking request for %s, no valid client IP: %v", dsfr.Hostname, err)
		return plugin.SniffResultAccept
	}
	warnMisconfiguration(logger, config, dsfr, ip)

	decision := decisions.GetBan(ip)
	if decision == nil {
		logger.Debugf("No decision found for IP: %s", ip)
		return plugin.SniffResultSkip // Skip the request if there is no decision
	}

	// This bouncer currently remediates ban decisions by handing the request
	// to the capture handler, which returns a forbidden response.
	logger.Debugf("Decision found for IP: %s", ip)
	metricsHandler.MarkRequestDropped(dsfr.Hostname, decision)
	return plugin.SniffResultAccept // Accept the request to be handled by the Capture handler
}

// warnMisconfiguration reports, once per process, setups in which bans don't
// apply to visitors that connect through a proxy.
func warnMisconfiguration(logger *logrus.Logger, config *config.PluginConfig, dsfr *plugin.DynamicSniffForwardRequest, ip string) {
	if dsfr.ClientIP == "" {
		warnMissingClientIP.Do(func() {
			logger.Warn("Zoraxy did not send client_ip (requires Zoraxy 3.3.5 or later), using the address of the connection: bans don't apply to visitors behind a proxy")
		})
		return
	}
	if !config.IsProxiedBehindCloudflare || http.Header(dsfr.Header).Get("CF-Connecting-IP") == "" {
		return
	}
	if peer, err := utils.ParseIP(dsfr.RemoteAddr); err == nil && peer == ip {
		warnUntrustedCloudflare.Do(func() {
			logger.Warnf("Request for %s from %s has a CF-Connecting-IP header that Zoraxy did not use. If %s belongs to Cloudflare, enable Trusted Proxy Gating (TrustProxyHeadersOnly) in its access rule, otherwise bans don't apply to visitors behind it", dsfr.Hostname, ip, ip)
		})
	}
}

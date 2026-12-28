package dynamiccapture

import (
	"bytes"
	"strings"
	"sync"
	"testing"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/config"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/decisions"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/metrics"
	plugin "github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/zoraxy_plugin"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/sirupsen/logrus"
)

const (
	missingClientIP = "did not send client_ip"
	untrustedProxy  = "TrustProxyHeadersOnly"
)

// newSniffer returns a sniff function backed by a cache that bans 203.0.113.7,
// and the buffer it logs to.
func newSniffer(t *testing.T, behindCloudflare bool) (func(payload string) plugin.SniffResult, *bytes.Buffer) {
	t.Helper()
	warnMissingClientIP, warnUntrustedCloudflare = sync.Once{}, sync.Once{}

	p := func(s string) *string { return &s }
	cache := decisions.NewCache()
	cache.Apply(&models.DecisionsStreamResponse{New: models.GetDecisionsResponse{{
		ID: 1, Type: p("ban"), Scope: p("Ip"), Value: p("203.0.113.7"), Origin: p("cscli"), Scenario: p("test"), Duration: p("1h"),
	}}})

	log := &bytes.Buffer{}
	logger := logrus.New()
	logger.SetOutput(log)
	logger.SetLevel(logrus.WarnLevel)
	metricsHandler := metrics.NewMetricsHandler(logger)
	cfg := &config.PluginConfig{IsProxiedBehindCloudflare: behindCloudflare}

	return func(payload string) plugin.SniffResult {
		t.Helper()
		dsfr, err := plugin.DecodeForwardRequestPayload([]byte(payload))
		if err != nil {
			t.Fatal(err)
		}
		return SniffHandler(logger, metricsHandler, cfg, &dsfr, cache)
	}, log
}

func TestSniffHandler(t *testing.T) {
	const block, pass = plugin.SniffResultAccept, plugin.SniffResultSkip
	tests := []struct {
		name    string
		payload string
		want    plugin.SniffResult
	}{
		{"banned", `{"client_ip":"203.0.113.7","remote_addr":"203.0.113.7:1"}`, block},
		{"clean", `{"client_ip":"203.0.113.8","remote_addr":"203.0.113.8:1"}`, pass},
		{"banned with forged headers", `{"client_ip":"203.0.113.7","remote_addr":"203.0.113.7:1","header":{"Cf-Connecting-Ip":["203.0.113.8"],"X-Real-Ip":["203.0.113.8"],"X-Forwarded-For":["203.0.113.8"]}}`, block},
		{"banned with malformed header", `{"client_ip":"203.0.113.7","remote_addr":"203.0.113.7:1","header":{"Cf-Connecting-Ip":["not-an-ip"]}}`, block},
		{"clean claiming a banned IP", `{"client_ip":"203.0.113.8","remote_addr":"203.0.113.8:1","header":{"X-Forwarded-For":["203.0.113.7"]}}`, pass},
		{"banned behind a trusted proxy", `{"client_ip":"203.0.113.7","remote_addr":"192.0.2.1:1"}`, block},
		{"old Zoraxy, banned peer", `{"remote_addr":"203.0.113.7:1","header":{"X-Forwarded-For":["203.0.113.8"]}}`, block},
		{"old Zoraxy, clean peer", `{"remote_addr":"203.0.113.8:1"}`, pass},
		{"no usable IP fails closed", `{"client_ip":"not-an-ip","remote_addr":"203.0.113.8:1"}`, block},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sniff, _ := newSniffer(t, true)
			if got := sniff(tt.payload); got != tt.want {
				t.Errorf("SniffHandler() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSniffHandlerWarnings(t *testing.T) {
	const cfHeader = `,"header":{"Cf-Connecting-Ip":["203.0.113.7"]}}`
	tests := []struct {
		name             string
		behindCloudflare bool
		payload          string
		want             string // empty means no warning
	}{
		{"old Zoraxy", true, `{"remote_addr":"192.0.2.1:1"` + cfHeader, missingClientIP},
		{"Cloudflare header not resolved by Zoraxy", true, `{"client_ip":"192.0.2.1","remote_addr":"192.0.2.1:1"` + cfHeader, untrustedProxy},
		{"Cloudflare header, IPv6 edge", true, `{"client_ip":"2001:db8::1","remote_addr":"[2001:db8::1]:1"` + cfHeader, untrustedProxy},
		{"Cloudflare header resolved by Zoraxy", true, `{"client_ip":"203.0.113.8","remote_addr":"192.0.2.1:1"` + cfHeader, ""},
		{"no Cloudflare header", true, `{"client_ip":"192.0.2.1","remote_addr":"192.0.2.1:1"}`, ""},
		{"option disabled", false, `{"client_ip":"192.0.2.1","remote_addr":"192.0.2.1:1"` + cfHeader, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sniff, log := newSniffer(t, tt.behindCloudflare)
			for range 3 {
				if got := sniff(tt.payload); got != plugin.SniffResultSkip {
					t.Errorf("SniffHandler() = %v, a warning must not change the result", got)
				}
			}
			lines := strings.Count(log.String(), "\n")
			if tt.want == "" && lines != 0 {
				t.Errorf("unexpected log: %s", log)
			}
			if tt.want != "" && (lines != 1 || !strings.Contains(log.String(), tt.want)) {
				t.Errorf("want one warning containing %q, got: %s", tt.want, log)
			}
		})
	}
}

package metrics

// Since I couldn't find documentation for how crowdsec handles metrics, I used
// https://github.com/crowdsecurity/cs-firewall-bouncer/blob/main/pkg/metrics/metrics.go
// as a reference implementation.
// Both it, and this repo, are licensed under the MIT license, so this is fine.

import (
	"net/netip"
	"net/url"
	"sync"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/crowdsecurity/go-cs-lib/ptr"
	"github.com/prometheus/client_golang/prometheus"
	io_prometheus_client "github.com/prometheus/client_model/go"
	"github.com/sirupsen/logrus"
)

type metricName string
type MetricUnit string

const (
	DROPPED_REQUESTS   metricName = "zoraxy_bouncer_blocked_requests"
	PROCESSED_REQUESTS metricName = "zoraxy_bouncer_processed_requests"
)

// NOTE: Currently, all metrics are treated as absolute counts.
type Metric struct {
	Name         string
	Unit         string
	Gauge        *prometheus.GaugeVec
	LabelKeys    []string
	LastValueMap map[string]float64 // keep last value to send deltas -- nil if absolute
	KeyFunc      func(labels []*io_prometheus_client.LabelPair) string
}

type metricMap map[metricName]*Metric

func (m metricMap) MustRegisterAll() {
	for _, met := range m {
		prometheus.MustRegister(met.Gauge)
	}
}

var Map = metricMap{
	DROPPED_REQUESTS: {
		Name: "dropped",
		Unit: "request",
		Gauge: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: string(DROPPED_REQUESTS),
			Help: "Denotes the total number of requests dropped by the Zoraxy bouncer",
		}, []string{"origin", "hostname"}),
		LabelKeys:    []string{"origin", "hostname"},
		LastValueMap: make(map[string]float64),
		KeyFunc: func(labels []*io_prometheus_client.LabelPair) string {
			return getLabelValue(labels, "origin") + getLabelValue(labels, "hostname")
		},
	},
	PROCESSED_REQUESTS: {
		Name: "processed",
		Unit: "request",
		Gauge: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: string(PROCESSED_REQUESTS),
			Help: "Denotes the total number of requests processed by the Zoraxy bouncer",
		}, []string{"hostname"}),
		LabelKeys:    []string{"hostname"},
		LastValueMap: make(map[string]float64),
		KeyFunc: func(labels []*io_prometheus_client.LabelPair) string {
			return getLabelValue(labels, "hostname")
		},
	},
}

func getLabelValue(labels []*io_prometheus_client.LabelPair, key string) string {
	for _, label := range labels {
		if label.GetName() == key {
			return label.GetValue()
		}
	}

	return ""
}

const (
	// RecentBlockedCapacity is how many recent blocked requests are kept in memory.
	RecentBlockedCapacity = 200

	IPModeMasked = "masked"
	IPModeFull   = "full"
)

// BlockedRequestInfo describes the blocked request. Only the parts that are
// safe to show are kept: headers, query strings and bodies can contain
// credentials and are never stored.
type BlockedRequestInfo struct {
	ClientIP   string
	Method     string
	RequestURI string
}

// RecentBlock is one entry of the "Recent Blocked Connections" list in the UI.
type RecentBlock struct {
	Timestamp     time.Time `json:"timestamp"`
	Hostname      string    `json:"hostname"`
	ClientAddress string    `json:"clientAddress"`
	Method        string    `json:"method"`
	Path          string    `json:"path"`
	Origin        string    `json:"origin"`
	Scenario      string    `json:"scenario"`
	DecisionType  string    `json:"decisionType"`
	Scope         string    `json:"scope"`
	Until         string    `json:"until,omitempty"`
}

type MetricsHandler struct {
	Lock   sync.RWMutex
	logger *logrus.Logger

	recentLock   sync.RWMutex
	recent       []RecentBlock // newest first, at most RecentBlockedCapacity
	recentIPMode string
}

func NewMetricsHandler(logger *logrus.Logger) *MetricsHandler {
	// Initialization logic for MetricsHandler if needed
	mh := &MetricsHandler{
		logger:       logger,
		Lock:         sync.RWMutex{},
		recentIPMode: IPModeMasked,
	}

	return mh
}

func (mh *MetricsHandler) MarkRequestDropped(hostname string, decision *models.Decision, request BlockedRequestInfo) {
	mh.Lock.Lock()
	defer mh.Lock.Unlock()

	// Increment the dropped requests metric
	// This is a simple counter, so we just increment the value
	Map[DROPPED_REQUESTS].Gauge.With(prometheus.Labels{"origin": *decision.Origin, "hostname": hostname}).Inc()

	mh.recordRecentBlock(hostname, decision, request)
}

// SetRecentIPMode sets how client addresses are shown in the recent blocked
// requests: IPModeMasked (default) or IPModeFull.
func (mh *MetricsHandler) SetRecentIPMode(mode string) {
	mh.recentLock.Lock()
	defer mh.recentLock.Unlock()
	if mode != IPModeFull {
		mode = IPModeMasked
	}
	mh.recentIPMode = mode
}

func (mh *MetricsHandler) recordRecentBlock(hostname string, decision *models.Decision, request BlockedRequestInfo) {
	mh.recentLock.Lock()
	defer mh.recentLock.Unlock()

	entry := RecentBlock{
		Timestamp:     time.Now().UTC(),
		Hostname:      hostname,
		ClientAddress: formatClientIP(request.ClientIP, mh.recentIPMode),
		Method:        request.Method,
		Path:          safePath(request.RequestURI),
		Origin:        valueOrUnknown(decision.Origin),
		Scenario:      valueOrUnknown(decision.Scenario),
		DecisionType:  valueOrUnknown(decision.Type),
		Scope:         valueOrUnknown(decision.Scope),
		Until:         decision.Until,
	}

	if len(mh.recent) < RecentBlockedCapacity {
		mh.recent = append(mh.recent, RecentBlock{})
	}
	copy(mh.recent[1:], mh.recent[:len(mh.recent)-1])
	mh.recent[0] = entry
}

// RecentBlocks returns the most recent blocked requests, newest first.
func (mh *MetricsHandler) RecentBlocks() []RecentBlock {
	mh.recentLock.RLock()
	defer mh.recentLock.RUnlock()

	result := make([]RecentBlock, len(mh.recent))
	copy(result, mh.recent)
	return result
}

func valueOrUnknown(value *string) string {
	if value == nil {
		return "unknown"
	}
	return *value
}

// formatClientIP masks IPv4 addresses to /24 and IPv6 addresses to /64 unless
// mode is IPModeFull.
func formatClientIP(value, mode string) string {
	address, err := netip.ParseAddr(value)
	if err != nil {
		return "unknown"
	}
	if mode == IPModeFull {
		return address.String()
	}
	if address.Is4() {
		return netip.PrefixFrom(address, 24).Masked().String()
	}
	return netip.PrefixFrom(address, 64).Masked().String()
}

// safePath returns the request path without the query string.
func safePath(requestURI string) string {
	parsed, err := url.ParseRequestURI(requestURI)
	if err != nil || parsed.EscapedPath() == "" {
		return "/"
	}
	return parsed.EscapedPath()
}

func (mh *MetricsHandler) MarkRequestProcessed(hostname string) {
	mh.Lock.Lock()
	defer mh.Lock.Unlock()

	// Increment the processed requests metric
	// This is a simple counter, so we just increment the value
	Map[PROCESSED_REQUESTS].Gauge.With(prometheus.Labels{"hostname": hostname}).Inc()
}

// MetricsUpdater receives a metrics struct with basic data and populates it with the current metrics.
func (mh *MetricsHandler) MetricsUpdater(met *models.RemediationComponentsMetrics, updateInterval time.Duration) {
	// Implementation goes here
	mh.logger.Debug("Updating metrics...")

	mh.Lock.RLock()
	defer mh.Lock.RUnlock()

	// Most of the common fields are set automatically by the metrics provider
	// We only need to care about the metrics themselves

	promMetrics, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		mh.logger.Errorf("unable to gather prometheus metrics: %s", err)
		return
	}

	met.Metrics = append(met.Metrics, &models.DetailedMetrics{
		Meta: &models.MetricsMeta{
			UtcNowTimestamp:   ptr.Of(time.Now().Unix()),
			WindowSizeSeconds: ptr.Of(int64(updateInterval.Seconds())),
		},
		Items: make([]*models.MetricsDetailItem, 0),
	})

	for _, pm := range promMetrics {
		cfg, ok := Map[metricName(pm.GetName())]
		if !ok {
			mh.logger.Debugf("unknown metric %s, skipping", pm.GetName())
			continue
		}

		for _, metric := range pm.GetMetric() {
			labels := metric.GetLabel()
			gaugeValue := metric.GetGauge().GetValue()

			labelMap := make(map[string]string)
			for _, key := range cfg.LabelKeys {
				labelMap[key] = getLabelValue(labels, key)
			}

			valueToReport := gaugeValue
			if cfg.LastValueMap == nil {
				// always send absolute values
				mh.logger.Debugf("Sending %s for %+v %f", cfg.Name, labelMap, valueToReport)
			} else {
				// the final value to send must be relative, and never negative
				// because the firewall counter may have been reset since last collection.
				key := cfg.KeyFunc(labels)

				// no need to guard access to LastValueMap, as we are in the main thread -- it's
				// the gauge that is updated by the requests
				valueToReport = gaugeValue - cfg.LastValueMap[key]

				if valueToReport < 0 {
					valueToReport = -valueToReport

					mh.logger.Warningf("metric value for %s %+v is negative, assuming external counter was reset", cfg.Name, labelMap)
				}

				cfg.LastValueMap[key] = gaugeValue
				mh.logger.Debugf("Sending %s for %+v %f | current value: %f | previous value: %f", cfg.Name, labelMap, valueToReport, gaugeValue, cfg.LastValueMap[key])
			}

			met.Metrics[0].Items = append(met.Metrics[0].Items, &models.MetricsDetailItem{
				Name:   ptr.Of(cfg.Name),
				Value:  &valueToReport,
				Labels: labelMap,
				Unit:   ptr.Of(cfg.Unit),
			})
		}
	}
}

package metrics

import (
	"path/filepath"
	"sync"
	"testing"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/crowdsecurity/go-cs-lib/ptr"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/sirupsen/logrus"
)

var registerOnce sync.Once

func resetGlobals() {
	registerOnce.Do(Map.MustRegisterAll)
	for _, m := range Map {
		m.Counter.Reset()
		clear(m.LastValueMap)
	}
}

func reportedItems(t *testing.T, mh *MetricsHandler) map[string]float64 {
	t.Helper()
	met := &models.RemediationComponentsMetrics{}
	mh.MetricsUpdater(met, 0)
	out := map[string]float64{}
	for _, item := range met.Metrics[0].Items {
		out[*item.Name+"/"+item.Labels["hostname"]] = *item.Value
	}
	return out
}

func TestCountersSurviveRestartWithoutReportingTwiceToCrowdSec(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	logger := logrus.New()
	path := filepath.Join(t.TempDir(), "metrics.json")
	decision := &models.Decision{Origin: ptr.Of("crowdsec")}

	first := NewMetricsHandler(logger, path)
	for i := 0; i < 3; i++ {
		first.MarkRequestProcessed("a.example")
	}
	first.MarkRequestDropped("a.example", decision)
	if got := reportedItems(t, first)["processed/a.example"]; got != 3 {
		t.Fatalf("first report processed = %v, want 3", got)
	}
	if err := first.blockedRequestsAggregator.Flush(); err != nil {
		t.Fatal(err)
	}

	// restart: new process, empty Prometheus state, same file
	resetGlobals()
	second := NewMetricsHandler(logger, path)
	if got := testutil.ToFloat64(Map[PROCESSED_REQUESTS].Counter.With(prometheus.Labels{"hostname": "a.example"})); got != 3 {
		t.Fatalf("restored processed counter = %v, want 3", got)
	}
	if got := reportedItems(t, second)["processed/a.example"]; got != 0 {
		t.Fatalf("report right after restart = %v, want 0 (already reported before restart)", got)
	}
	second.MarkRequestProcessed("a.example")
	if got := reportedItems(t, second)["processed/a.example"]; got != 1 {
		t.Fatalf("report after one new request = %v, want 1", got)
	}
}

func TestResetZeroesCountersAndSendsNoPhantomDelta(t *testing.T) {
	resetGlobals()
	t.Cleanup(resetGlobals)
	logger := logrus.New()
	path := filepath.Join(t.TempDir(), "metrics.json")

	mh := NewMetricsHandler(logger, path)
	for i := 0; i < 5; i++ {
		mh.MarkRequestProcessed("a.example")
	}
	reportedItems(t, mh) // CrowdSec has now seen 5

	if err := mh.Reset(); err != nil {
		t.Fatal(err)
	}
	if got := testutil.CollectAndCount(Map[PROCESSED_REQUESTS].Counter); got != 0 {
		t.Fatalf("series after reset = %d, want 0", got)
	}
	mh.MarkRequestProcessed("a.example")
	if got := reportedItems(t, mh)["processed/a.example"]; got != 1 {
		t.Fatalf("report after reset + 1 request = %v, want 1 (not 4 or 6)", got)
	}

	// the reset survives a restart
	resetGlobals()
	again := NewMetricsHandler(logger, path)
	blocked, processed := again.blockedRequestsAggregator.Totals()
	if len(blocked) != 0 || len(processed) != 0 {
		t.Fatalf("reset state came back after restart: %v %v", blocked, processed)
	}
}

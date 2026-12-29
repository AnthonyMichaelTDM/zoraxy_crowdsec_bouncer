package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/metrics"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/crowdsecurity/go-cs-lib/ptr"
	"github.com/sirupsen/logrus"
)

func TestAPIBlockedEventsHandlerReturnsSanitizedEvents(t *testing.T) {
	mh := metrics.NewMetricsHandler(logrus.New())
	mh.MarkRequestDropped("service.example", &models.Decision{
		Origin: ptr.Of("crowdsec"), Scenario: ptr.Of("crowdsecurity/http-probing"), Type: ptr.Of("ban"), Scope: ptr.Of("ip"),
	}, metrics.BlockedRequestInfo{ClientIP: "198.51.100.24", Method: http.MethodPost, RequestURI: "/login?token=secret"})
	runtimeMetricsHandler = mh
	t.Cleanup(func() { runtimeMetricsHandler = nil })

	response := httptest.NewRecorder()
	apiBlockedEventsHandler(response, httptest.NewRequest(http.MethodGet, "/api/blocked-events", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d", response.Code)
	}
	var got []metrics.RecentBlock
	if err := json.NewDecoder(response.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ClientAddress != "198.51.100.0/24" || got[0].Path != "/login" {
		t.Fatalf("unexpected events: %#v", got)
	}
}

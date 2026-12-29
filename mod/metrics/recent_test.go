package metrics

import (
	"testing"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/crowdsecurity/go-cs-lib/ptr"
	"github.com/sirupsen/logrus"
)

func testDecision() *models.Decision {
	return &models.Decision{
		Origin:   ptr.Of("crowdsec"),
		Scenario: ptr.Of("crowdsecurity/http-probing"),
		Type:     ptr.Of("ban"),
		Scope:    ptr.Of("ip"),
	}
}

func TestRecentBlocksKeepSafeNewestEntries(t *testing.T) {
	mh := NewMetricsHandler(logrus.New())
	mh.MarkRequestDropped("one.example", testDecision(), BlockedRequestInfo{ClientIP: "192.0.2.42", Method: "GET", RequestURI: "/first?token=secret"})
	mh.MarkRequestDropped("two.example", testDecision(), BlockedRequestInfo{ClientIP: "2001:db8:abcd:1234::1", Method: "POST", RequestURI: "/second"})
	mh.MarkRequestDropped("three.example", testDecision(), BlockedRequestInfo{ClientIP: "invalid", Method: "GET", RequestURI: "/third"})

	got := mh.RecentBlocks()
	if len(got) != 3 || got[0].Hostname != "three.example" || got[2].Hostname != "one.example" {
		t.Fatalf("not newest first: %#v", got)
	}
	if got[2].ClientAddress != "192.0.2.0/24" || got[2].Path != "/first" {
		t.Fatalf("IPv4 / query string not stripped: %#v", got[2])
	}
	if got[1].ClientAddress != "2001:db8:abcd:1234::/64" {
		t.Fatalf("IPv6 not masked: %q", got[1].ClientAddress)
	}
	if got[0].ClientAddress != "unknown" {
		t.Fatalf("invalid IP = %q, want unknown", got[0].ClientAddress)
	}
}

func TestRecentBlocksAreCapped(t *testing.T) {
	mh := NewMetricsHandler(logrus.New())
	for i := 0; i < RecentBlockedCapacity+10; i++ {
		mh.MarkRequestDropped("a.example", testDecision(), BlockedRequestInfo{ClientIP: "192.0.2.1", Method: "GET", RequestURI: "/"})
	}
	if got := len(mh.RecentBlocks()); got != RecentBlockedCapacity {
		t.Fatalf("kept %d entries, want %d", got, RecentBlockedCapacity)
	}
}

func TestRecentBlocksFullIPMode(t *testing.T) {
	mh := NewMetricsHandler(logrus.New())
	mh.SetRecentIPMode(IPModeFull)
	mh.MarkRequestDropped("a.example", testDecision(), BlockedRequestInfo{ClientIP: "192.0.2.42", Method: "GET", RequestURI: "/"})
	if got := mh.RecentBlocks()[0].ClientAddress; got != "192.0.2.42" {
		t.Fatalf("full mode stored %q", got)
	}
}

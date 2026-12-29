package metrics

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBlockedRequestsAggregatorPersistsMinuteBucketsAndRetains72Hours(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocked-requests-24h.json")
	base := time.Date(2026, time.August, 11, 12, 0, 15, 0, time.UTC)

	now := base
	aggregator, err := newBlockedRequestsAggregator(path, func() time.Time { return now })
	if err != nil {
		t.Fatalf("newBlockedRequestsAggregator() error = %v", err)
	}
	aggregator.Record("home.example", "crowdsec")
	now = base.Add(30 * time.Second)
	aggregator.Record("home.example", "crowdsec")
	if err := aggregator.Flush(); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}

	now = base.Add(25 * time.Hour)
	reloaded, err := newBlockedRequestsAggregator(path, func() time.Time { return now })
	if err != nil {
		t.Fatalf("newBlockedRequestsAggregator(reload) error = %v", err)
	}
	if got := len(reloaded.Snapshot(BlockedRequestsMetricWindow)); got != 0 {
		t.Fatalf("24-hour snapshot length = %d, want 0", got)
	}
	if got := reloaded.Snapshot(BlockedRequestsAggregationWindow)[BlockedRequestKey{Hostname: "home.example", Origin: "crowdsec"}]; got != 2 {
		t.Fatalf("72-hour retained count = %d, want 2", got)
	}

	now = base.Add(73 * time.Hour)
	if got := len(reloaded.Snapshot(BlockedRequestsAggregationWindow)); got != 0 {
		t.Fatalf("72-hour snapshot length = %d, want 0", got)
	}
}

func TestBlockedRequestsAggregatorLoadsSampleData(t *testing.T) {
	fixturePath := filepath.Join("testdata", "blocked-requests-sample.json")
	content, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("ReadFile(%q) error = %v", fixturePath, err)
	}
	path := filepath.Join(t.TempDir(), "blocked-requests-24h.json")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	now := time.Date(2026, time.August, 11, 14, 42, 0, 0, time.UTC)
	aggregator, err := newBlockedRequestsAggregator(path, func() time.Time { return now })
	if err != nil {
		t.Fatalf("newBlockedRequestsAggregator() error = %v", err)
	}

	snapshot := aggregator.Snapshot(BlockedRequestsMetricWindow)
	var total uint64
	for _, count := range snapshot {
		total += count
	}
	if total != 18 {
		t.Fatalf("total blocks = %d, want 18", total)
	}
	if got := snapshot[BlockedRequestKey{Hostname: "pve2.patking73.ch", Origin: "crowdsec"}]; got != 9 {
		t.Fatalf("pve2 CrowdSec blocks = %d, want 9", got)
	}
	if got := snapshot[BlockedRequestKey{Hostname: "pve2.patking73.ch", Origin: "cscli"}]; got != 5 {
		t.Fatalf("pve2 cscli blocks = %d, want 5", got)
	}
}

func TestAggregatorRestoresTotalsAndSince(t *testing.T) {
	path := filepath.Join(t.TempDir(), "metrics.json")
	now := time.Date(2026, time.December, 1, 8, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	a, _ := newBlockedRequestsAggregator(path, clock)
	a.Record("a.example", "crowdsec")
	a.Record("a.example", "crowdsec")
	a.RecordProcessed("a.example")
	a.RecordProcessed("a.example")
	a.RecordProcessed("a.example")
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}

	now = now.Add(40 * time.Hour) // later start, 24h metric window has passed
	b, err := newBlockedRequestsAggregator(path, clock)
	if err != nil {
		t.Fatal(err)
	}
	blocked, processed := b.Totals()
	if got := blocked[BlockedRequestKey{Hostname: "a.example", Origin: "crowdsec"}]; got != 2 {
		t.Fatalf("restored blocked total = %d, want 2", got)
	}
	if got := processed["a.example"]; got != 3 {
		t.Fatalf("restored processed total = %d, want 3", got)
	}
	if want := time.Date(2026, time.December, 1, 8, 0, 0, 0, time.UTC); !b.Since().Equal(want) {
		t.Fatalf("Since() = %v, want %v", b.Since(), want)
	}
}

func TestAggregatorResetClearsEverythingAndPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "metrics.json")
	now := time.Date(2026, time.December, 1, 8, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	a, _ := newBlockedRequestsAggregator(path, clock)
	a.Record("a.example", "crowdsec")
	a.RecordProcessed("a.example")
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}

	now = now.Add(time.Hour)
	a.Reset()
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}

	b, _ := newBlockedRequestsAggregator(path, clock)
	blocked, processed := b.Totals()
	if len(blocked) != 0 || len(processed) != 0 || len(b.Snapshot(BlockedRequestsAggregationWindow)) != 0 {
		t.Fatalf("state not empty after reset: %v %v", blocked, processed)
	}
	if !b.Since().Equal(now) {
		t.Fatalf("Since() = %v, want %v", b.Since(), now)
	}
}

func TestAggregatorFlushOnlyWritesWhenChanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "metrics.json")
	a, _ := NewBlockedRequestsAggregator(path)
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("nothing changed, but a file was written (err = %v)", err)
	}
	a.Record("a.example", "crowdsec")
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("file missing after change: %v", err)
	}
}

func TestAggregatorLoadsLegacyArrayFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.json")
	now := time.Date(2026, time.August, 11, 14, 42, 0, 0, time.UTC)
	legacy := `[{"timestamp":"2026-08-11T14:00:00Z","hostname":"a.example","origin":"crowdsec","count":4}]`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := newBlockedRequestsAggregator(path, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if got := a.Snapshot(BlockedRequestsMetricWindow)[BlockedRequestKey{Hostname: "a.example", Origin: "crowdsec"}]; got != 4 {
		t.Fatalf("legacy count = %d, want 4", got)
	}
}

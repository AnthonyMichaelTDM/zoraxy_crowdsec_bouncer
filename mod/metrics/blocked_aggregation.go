package metrics

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	BlockedRequestsAggregationWindow = 72 * time.Hour
	BlockedRequestsMetricWindow      = 24 * time.Hour
	BlockedRequestsBucketDuration    = time.Minute
)

type BlockedRequestBucket struct {
	Timestamp time.Time `json:"timestamp"`
	Hostname  string    `json:"hostname"`
	Origin    string    `json:"origin"`
	Count     uint64    `json:"count,omitempty"`
}

type BlockedRequestKey struct {
	Hostname string
	Origin   string
}

type blockedRequestBucketKey struct {
	Timestamp time.Time
	Hostname  string
	Origin    string
}

// BlockedRequestsAggregator keeps the plugin's persistent counter state:
// 72 hours of per-minute block counts, plus the running totals shown in the UI.
// It intentionally stores no client IP, request path, headers, or body.
//
// All state sits behind one mutex, and only Flush writes the file. Requests
// just update memory, so a block never causes disk I/O.
type BlockedRequestsAggregator struct {
	mu              sync.Mutex
	path            string
	now             func() time.Time
	buckets         map[blockedRequestBucketKey]uint64
	blockedTotals   map[BlockedRequestKey]uint64
	processedTotals map[string]uint64
	since           time.Time
	dirty           bool
}

// persistedState is the on-disk format. Earlier versions stored only a JSON
// array of buckets; load still accepts that.
type persistedState struct {
	Version   int                    `json:"version"`
	Since     time.Time              `json:"since"`
	Buckets   []BlockedRequestBucket `json:"buckets"`
	Blocked   []totalEntry           `json:"blockedTotals"`
	Processed []totalEntry           `json:"processedTotals"`
}

type totalEntry struct {
	Hostname string `json:"hostname"`
	Origin   string `json:"origin,omitempty"`
	Count    uint64 `json:"count"`
}

func NewBlockedRequestsAggregator(path string) (*BlockedRequestsAggregator, error) {
	return newBlockedRequestsAggregator(path, time.Now)
}

func newBlockedRequestsAggregator(path string, now func() time.Time) (*BlockedRequestsAggregator, error) {
	a := &BlockedRequestsAggregator{
		path:            path,
		now:             now,
		buckets:         make(map[blockedRequestBucketKey]uint64),
		blockedTotals:   make(map[BlockedRequestKey]uint64),
		processedTotals: make(map[string]uint64),
		since:           now().UTC(),
	}
	if err := a.load(); err != nil {
		return a, err
	}
	return a, nil
}

// Record counts one blocked request.
func (a *BlockedRequestsAggregator) Record(hostname, origin string) {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.now().UTC()
	bucketTime := now.Truncate(BlockedRequestsBucketDuration)
	a.buckets[blockedRequestBucketKey{Timestamp: bucketTime, Hostname: hostname, Origin: origin}]++
	a.blockedTotals[BlockedRequestKey{Hostname: hostname, Origin: origin}]++
	a.dirty = true
}

// RecordProcessed counts one processed request.
func (a *BlockedRequestsAggregator) RecordProcessed(hostname string) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.processedTotals[hostname]++
	a.dirty = true
}

func (a *BlockedRequestsAggregator) Snapshot(window time.Duration) map[BlockedRequestKey]uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now().UTC()
	a.pruneLocked(now)
	return a.snapshotLocked(now, window)
}

// Totals returns copies of the running totals.
func (a *BlockedRequestsAggregator) Totals() (blocked map[BlockedRequestKey]uint64, processed map[string]uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()

	blocked = make(map[BlockedRequestKey]uint64, len(a.blockedTotals))
	for k, v := range a.blockedTotals {
		blocked[k] = v
	}
	processed = make(map[string]uint64, len(a.processedTotals))
	for k, v := range a.processedTotals {
		processed[k] = v
	}
	return blocked, processed
}

// Since returns when the running totals started counting.
func (a *BlockedRequestsAggregator) Since() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.since
}

// Reset clears all counters and starts counting from now. Call Flush to save.
func (a *BlockedRequestsAggregator) Reset() {
	a.mu.Lock()
	defer a.mu.Unlock()

	clear(a.buckets)
	clear(a.blockedTotals)
	clear(a.processedTotals)
	a.since = a.now().UTC()
	a.dirty = true
}

// Run saves changed state every interval and once more when ctx is cancelled,
// so a normal restart loses nothing and a crash loses at most one interval.
func (a *BlockedRequestsAggregator) Run(ctx context.Context, interval time.Duration, onError func(error)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			if err := a.Flush(); err != nil {
				onError(err)
			}
			return
		case <-ticker.C:
			if err := a.Flush(); err != nil {
				onError(err)
			}
		}
	}
}

func (a *BlockedRequestsAggregator) load() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	content, err := os.ReadFile(a.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read persisted metrics: %w", err)
	}

	var state persistedState
	if trimmed := bytes.TrimSpace(content); len(trimmed) > 0 && trimmed[0] == '[' {
		// Legacy format: a plain array of buckets, no totals.
		if err := json.Unmarshal(content, &state.Buckets); err != nil {
			return fmt.Errorf("decode persisted metrics: %w", err)
		}
	} else if err := json.Unmarshal(content, &state); err != nil {
		return fmt.Errorf("decode persisted metrics: %w", err)
	}

	if !state.Since.IsZero() {
		a.since = state.Since.UTC()
	}
	for _, bucket := range state.Buckets {
		// Version 1 stored one event per item without a count. Preserve those
		// historical entries when upgrading to per-minute buckets.
		if bucket.Count == 0 {
			bucket.Count = 1
		}
		bucket.Timestamp = bucket.Timestamp.UTC().Truncate(BlockedRequestsBucketDuration)
		a.buckets[blockedRequestBucketKey{Timestamp: bucket.Timestamp, Hostname: bucket.Hostname, Origin: bucket.Origin}] += bucket.Count
	}
	for _, e := range state.Blocked {
		a.blockedTotals[BlockedRequestKey{Hostname: e.Hostname, Origin: e.Origin}] += e.Count
	}
	for _, e := range state.Processed {
		a.processedTotals[e.Hostname] += e.Count
	}
	a.pruneLocked(a.now().UTC())
	return nil
}

func (a *BlockedRequestsAggregator) pruneLocked(now time.Time) {
	cutoff := now.Add(-BlockedRequestsAggregationWindow).Truncate(BlockedRequestsBucketDuration)
	for key := range a.buckets {
		if key.Timestamp.Before(cutoff) {
			delete(a.buckets, key)
		}
	}
}

func (a *BlockedRequestsAggregator) snapshotLocked(now time.Time, window time.Duration) map[BlockedRequestKey]uint64 {
	cutoff := now.Add(-window).Truncate(BlockedRequestsBucketDuration)
	snapshot := make(map[BlockedRequestKey]uint64)
	for key, count := range a.buckets {
		if !key.Timestamp.Before(cutoff) {
			snapshot[BlockedRequestKey{Hostname: key.Hostname, Origin: key.Origin}] += count
		}
	}
	return snapshot
}

// Flush writes the state to disk if it changed since the last successful write.
// The file is replaced atomically, so a crash never leaves a corrupt file.
func (a *BlockedRequestsAggregator) Flush() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.dirty {
		return nil
	}
	a.pruneLocked(a.now().UTC())
	if err := a.saveLocked(); err != nil {
		return err
	}
	a.dirty = false
	return nil
}

func (a *BlockedRequestsAggregator) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(a.path), 0o755); err != nil {
		return fmt.Errorf("create metrics directory: %w", err)
	}
	buckets := make([]BlockedRequestBucket, 0, len(a.buckets))
	for key, count := range a.buckets {
		buckets = append(buckets, BlockedRequestBucket{Timestamp: key.Timestamp, Hostname: key.Hostname, Origin: key.Origin, Count: count})
	}
	sort.Slice(buckets, func(i, j int) bool {
		if !buckets[i].Timestamp.Equal(buckets[j].Timestamp) {
			return buckets[i].Timestamp.Before(buckets[j].Timestamp)
		}
		if buckets[i].Hostname != buckets[j].Hostname {
			return buckets[i].Hostname < buckets[j].Hostname
		}
		return buckets[i].Origin < buckets[j].Origin
	})
	state := persistedState{
		Version:   2,
		Since:     a.since,
		Buckets:   buckets,
		Blocked:   make([]totalEntry, 0, len(a.blockedTotals)),
		Processed: make([]totalEntry, 0, len(a.processedTotals)),
	}
	for key, count := range a.blockedTotals {
		state.Blocked = append(state.Blocked, totalEntry{Hostname: key.Hostname, Origin: key.Origin, Count: count})
	}
	for hostname, count := range a.processedTotals {
		state.Processed = append(state.Processed, totalEntry{Hostname: hostname, Count: count})
	}
	sort.Slice(state.Blocked, func(i, j int) bool {
		if state.Blocked[i].Hostname != state.Blocked[j].Hostname {
			return state.Blocked[i].Hostname < state.Blocked[j].Hostname
		}
		return state.Blocked[i].Origin < state.Blocked[j].Origin
	})
	sort.Slice(state.Processed, func(i, j int) bool { return state.Processed[i].Hostname < state.Processed[j].Hostname })
	content, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode persisted metrics: %w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(a.path), ".blocked-requests-*.json")
	if err != nil {
		return fmt.Errorf("create blocked request aggregation temporary file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if _, err := temporary.Write(content); err != nil {
		temporary.Close()
		return fmt.Errorf("write blocked request aggregation: %w", err)
	}
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return fmt.Errorf("set blocked request aggregation permissions: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close blocked request aggregation: %w", err)
	}
	if err := os.Rename(temporaryPath, a.path); err != nil {
		return fmt.Errorf("replace blocked request aggregation: %w", err)
	}
	return nil
}

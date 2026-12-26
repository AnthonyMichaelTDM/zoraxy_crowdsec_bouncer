package decisions

import (
	"testing"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"
)

func dec(id int64, value, origin, dur string) *models.Decision {
	d := decision(id, "ip", value, "ban")
	d.Origin = str(origin)
	d.Duration = str(dur)
	return d
}

// LAPI hard-deletes the old CAPI/lists row when it re-pulls a list and inserts
// the same value with a new ID; the stream never reports the old ID deleted.
func TestReissuedListDecisionReplacesOld(t *testing.T) {
	c := NewCache()
	for i := int64(0); i < 50; i++ { // 50 refreshes of the same two IPs
		c.Apply(&models.DecisionsStreamResponse{New: []*models.Decision{
			dec(100+2*i, "203.0.113.7", "CAPI", "167h"),
			dec(101+2*i, "198.51.100.9", "lists", "12h"),
		}})
	}
	ids, prefixes, others := stats(c)
	if ids != 2 || prefixes != 2 || others != 0 {
		t.Fatalf("leak: ids=%d prefixes=%d others=%d, want 2/2/0", ids, prefixes, others)
	}
	if got := c.GetBan("203.0.113.7"); got == nil || got.ID != 198 {
		t.Fatalf("expected newest CAPI decision 198, got %#v", got)
	}
	// deleting the newest ID must leave no ban behind (old copies are gone)
	c.Apply(&models.DecisionsStreamResponse{Deleted: []*models.Decision{dec(198, "203.0.113.7", "CAPI", "0s")}})
	if got := c.GetBan("203.0.113.7"); got != nil {
		t.Fatalf("expected no ban after delete, got %#v", got)
	}
}

// Decisions of another origin (local crowdsec, cscli) for the same IP must stay.
func TestOtherOriginsKept(t *testing.T) {
	c := NewCache()
	c.Apply(&models.DecisionsStreamResponse{New: []*models.Decision{dec(1, "203.0.113.7", "crowdsec", "4h")}})
	c.Apply(&models.DecisionsStreamResponse{New: []*models.Decision{dec(2, "203.0.113.7", "CAPI", "167h")}})
	c.Apply(&models.DecisionsStreamResponse{New: []*models.Decision{dec(3, "203.0.113.7", "lists", "12h")}})
	if ids, _, _ := stats(c); ids != 3 {
		t.Fatalf("ids=%d, want 3", ids)
	}
	c.Apply(&models.DecisionsStreamResponse{Deleted: []*models.Decision{dec(3, "203.0.113.7", "lists", "0s"), dec(2, "203.0.113.7", "CAPI", "0s")}})
	if got := c.GetBan("203.0.113.7"); got == nil || got.ID != 1 {
		t.Fatalf("local decision should remain, got %#v", got)
	}
}

func TestExpiredDecisionsPruned(t *testing.T) {
	c := NewCache()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	c.Apply(&models.DecisionsStreamResponse{New: []*models.Decision{
		dec(1, "203.0.113.7", "crowdsec", "1h"),
		dec(2, "203.0.113.8", "crowdsec", "5h"),
	}})
	now = now.Add(2 * time.Hour)
	c.Apply(nil) // empty poll still triggers the periodic sweep
	if c.GetBan("203.0.113.7") != nil || c.GetBan("203.0.113.8") == nil {
		t.Fatal("expected only the 1h decision to be pruned")
	}
	if ids, _, _ := stats(c); ids != 1 || len(c.expires) != 1 {
		t.Fatalf("ids=%d expires=%d, want 1/1", ids, len(c.expires))
	}
}

// stats returns the number of tracked decision IDs, trie prefixes, and the
// total length of all per-prefix "others" lists.
func stats(c *Cache) (ids, prefixes, others int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	ids = len(c.decisions)
	prefixes = c.trie.Size()
	for _, e := range c.trie.All() {
		others += len(e.others)
	}
	return
}

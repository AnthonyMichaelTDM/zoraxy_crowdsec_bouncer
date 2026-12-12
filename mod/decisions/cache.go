// Package decisions maintains the local CrowdSec decision cache used by the
// stream bouncer.
package decisions

import (
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/gaissmai/bart"
)

// entry is the trie value for one prefix.
type entry struct {
	best *models.Decision
	// others holds the remaining decisions at the prefix, so the next-best one
	// can be promoted when the winner is removed. It is nil in the common case
	// of a single decision.
	others []*models.Decision
}

// Cache applies decision stream updates and offers concurrent-safe IP lookups.
// CrowdSec sends deleted decisions as well as new decisions, so the cache can
// retain its last known-good state while a later stream update temporarily
// fails.
type Cache struct {
	// mu guards decisions and trie. Updates edit the trie in place under the
	// write lock, so lookups block while an update is being applied.
	mu sync.RWMutex
	// decisions maps decision IDs to decisions, so a deleted or replaced ID
	// can be removed from the prefix it was originally indexed under.
	decisions map[int64]*models.Decision
	trie      bart.Table[entry]
	// expires holds the local expiry time of each decision (receive time +
	// its duration), so decisions that LAPI never reports as deleted are
	// still dropped eventually.
	expires   map[int64]time.Time
	lastPrune time.Time
	now       func() time.Time
}

// pruneInterval is how often expired decisions are swept from the cache.
const pruneInterval = 10 * time.Minute

func NewCache() *Cache {
	return &Cache{
		decisions: make(map[int64]*models.Decision),
		expires:   make(map[int64]time.Time),
		now:       time.Now,
	}
}

// remove drops a decision (by its stored copy) from the trie and all maps.
func (c *Cache) remove(d *models.Decision) {
	c.unindex(d)
	delete(c.decisions, d.ID)
	delete(c.expires, d.ID)
}

// replacesSameValue reports whether LAPI replaces older decisions for the same
// value when it inserts this one. LAPI does this for community (CAPI) and
// blocklist (lists) pulls by HARD-deleting the old rows, and the stream never
// reports hard-deleted decisions as deleted, so the bouncer has to mirror it.
func replacesSameValue(d *models.Decision) bool {
	if d.Origin == nil {
		return false
	}
	o := *d.Origin
	return strings.EqualFold(o, "CAPI") || strings.EqualFold(o, "lists")
}

// dropSuperseded removes older decisions with the same origin and value as d
// (see replacesSameValue).
func (c *Cache) dropSuperseded(d *models.Decision) {
	if !replacesSameValue(d) || d.Value == nil {
		return
	}
	prefix, ok := prefixFromDecision(d)
	if !ok {
		return
	}
	e, found := c.trie.Get(prefix)
	if !found {
		return
	}
	// copy first: remove() edits the entry's slice in place
	list := append([]*models.Decision{e.best}, e.others...)
	for _, old := range list {
		if old == nil || old.ID == d.ID || old.Origin == nil || old.Value == nil {
			continue
		}
		if *old.Origin == *d.Origin && *old.Value == *d.Value {
			c.remove(old)
		}
	}
}

// pruneExpired removes decisions whose local expiry time has passed.
func (c *Cache) pruneExpired(now time.Time) {
	for id, until := range c.expires {
		if now.After(until) {
			if d, ok := c.decisions[id]; ok {
				c.remove(d)
			} else {
				delete(c.expires, id)
			}
		}
	}
	c.lastPrune = now
}

func prefixFromDecision(decision *models.Decision) (netip.Prefix, bool) {
	if decision == nil || decision.Value == nil || decision.Scope == nil {
		return netip.Prefix{}, false
	}
	scope := strings.ToLower(*decision.Scope)
	if scope != "ip" && scope != "range" {
		return netip.Prefix{}, false
	}
	if ip, err := netip.ParseAddr(*decision.Value); err == nil && scope == "ip" {
		// PrefixFrom drops the zone, which would make a zoned decision ban the
		// unzoned address. decisionMatchSpecificity never matched those.
		// Zoned decisions should never appear in practice
		if ip.Zone() != "" {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(ip, ip.BitLen()), true
	}
	prefix, err := netip.ParsePrefix(*decision.Value)
	if err != nil {
		return netip.Prefix{}, false
	}
	return prefix.Masked(), true
}

// better reports whether a should win over b at the same prefix: higher
// specificity first, then higher ID.
func better(a, b *models.Decision, addr netip.Addr) bool {
	aSpec, _ := decisionMatchSpecificity(a, addr)
	bSpec, _ := decisionMatchSpecificity(b, addr)
	return aSpec > bSpec || (aSpec == bSpec && a.ID > b.ID)
}

// removeAt removes list[i] in place by swapping in the last element. Order is
// not preserved, which is fine because the winner is chosen by scanning. It is
// safe because the trie is only touched under c.mu, so no reader or older
// snapshot shares the slice.
func removeAt(list []*models.Decision, i int) []*models.Decision {
	last := len(list) - 1
	list[i] = list[last]
	list[last] = nil // don't retain the decision through the backing array
	if last == 0 {
		return nil
	}
	return list[:last]
}

// removeID removes the decision with the given ID from list, if present.
func removeID(list []*models.Decision, id int64) []*models.Decision {
	for i, d := range list {
		if d.ID == id {
			return removeAt(list, i)
		}
	}
	return list
}

// unindex removes the decision from its prefix in the trie.
func (c *Cache) unindex(decision *models.Decision) {
	prefix, ok := prefixFromDecision(decision)
	if !ok {
		return
	}
	c.trie.Modify(prefix, func(old entry, found bool) (entry, bool) {
		if !found {
			return entry{}, true
		}
		if old.best.ID != decision.ID {
			return entry{best: old.best, others: removeID(old.others, decision.ID)}, false
		}
		if len(old.others) == 0 {
			return entry{}, true
		}
		bestIdx := 0
		for i, d := range old.others[1:] {
			if better(d, old.others[bestIdx], prefix.Addr()) {
				bestIdx = i + 1
			}
		}
		nextBest := old.others[bestIdx]
		return entry{best: nextBest, others: removeAt(old.others, bestIdx)}, false
	})
}

// index adds the decision to its prefix in the trie.
func (c *Cache) index(decision *models.Decision) {
	prefix, ok := prefixFromDecision(decision)
	if !ok {
		return
	}
	c.trie.Modify(prefix, func(old entry, found bool) (entry, bool) {
		if !found {
			return entry{best: decision}, false
		}
		winner, loser := old.best, decision
		if better(decision, old.best, prefix.Addr()) {
			winner, loser = decision, old.best
		}
		return entry{best: winner, others: append(old.others, loser)}, false
	})
}

// Apply updates the cache with one response from /v1/decisions/stream.
func (c *Cache) Apply(update *models.DecisionsStreamResponse) {
	empty := update == nil || (len(update.New) == 0 && len(update.Deleted) == 0)

	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if now.Sub(c.lastPrune) >= pruneInterval {
		c.pruneExpired(now)
	}
	if empty {
		return
	}

	for _, decision := range update.Deleted {
		if decision == nil {
			continue
		}
		if existing, ok := c.decisions[decision.ID]; ok {
			c.remove(existing)
		}
	}

	for _, decision := range update.New {
		if decision == nil || decision.Type == nil || !strings.EqualFold(*decision.Type, "ban") {
			continue
		}
		if existing, ok := c.decisions[decision.ID]; ok {
			c.remove(existing)
		}
		c.dropSuperseded(decision)
		c.decisions[decision.ID] = decision
		if decision.Duration != nil {
			if d, err := time.ParseDuration(*decision.Duration); err == nil {
				c.expires[decision.ID] = now.Add(d)
			}
		}
		c.index(decision)
	}
}

// GetBan returns the most specific matching IP or CIDR ban decision, if any.
func (c *Cache) GetBan(rawIP string) *models.Decision {
	ip, err := netip.ParseAddr(rawIP)
	if err != nil {
		return nil
	}

	c.mu.RLock()
	defer c.mu.RUnlock()
	if e, ok := c.trie.Lookup(ip); ok {
		return e.best
	}
	return nil
}

func decisionMatchSpecificity(decision *models.Decision, ip netip.Addr) (int, bool) {
	if decision == nil || decision.Scope == nil || decision.Value == nil {
		return 0, false
	}

	switch strings.ToLower(*decision.Scope) {
	case "ip":
		decisionIP, err := netip.ParseAddr(*decision.Value)
		if err == nil {
			return decisionIP.BitLen() + 1, decisionIP == ip
		}
		// CAPI decisions may be represented as an IP scope with a /32 or
		// /128 suffix, so accept a valid prefix here as well.
		prefix, err := netip.ParsePrefix(*decision.Value)
		if err != nil || !prefix.Contains(ip) {
			return 0, false
		}
		if prefix.Bits() == ip.BitLen() {
			return prefix.Bits() + 1, true
		}
		return prefix.Bits(), true
	case "range":
		prefix, err := netip.ParsePrefix(*decision.Value)
		if err != nil || !prefix.Contains(ip) {
			return 0, false
		}
		return prefix.Bits(), true
	default:
		return 0, false
	}
}

package inspect

import (
	"container/list"
	"hash/maphash"
	"sync"
	"sync/atomic"

	"github.com/vivekjami/tripwire/internal/detect"
)

// Cache is the message-level detection cache (ARCHITECTURE §6.8, ADR-16). Agents
// resend the whole conversation every turn; without it inspection cost grows with
// the SQUARE of the number of turns, and the growth is a denial-of-service lever.
//
// Detection is a pure function of text, so (tenant, detector bundle version, kind,
// text) -> detections is safe to cache. The key is a 128-bit hash of the DECODED
// text computed with two independently seeded hash functions whose seeds are
// random per process: an attacker cannot find colliding texts offline, so a
// collision cannot be used to make a sensitive message inherit "no detections".
// The tenant is part of the key: one tenant can never hit (or learn about)
// another tenant's entries.
type Cache struct {
	shards     [cacheShards]cacheShard
	s1, s2     maphash.Seed
	perShard   int64
	hits, miss atomic.Uint64
}

const cacheShards = 64

// MinCacheText: shorter texts are cheaper to scan than to look up.
const MinCacheText = 64

// Key identifies one cached text.
type Key struct {
	Tenant string
	Ver    uint32 // detector bundle version
	Kind   uint8  // role/profile kind (message text, tool arguments, ...)
	H1, H2 uint64
	N      uint32
}

type cacheShard struct {
	mu    sync.Mutex
	m     map[Key]*list.Element
	lru   *list.List
	bytes int64
}

type cacheEntry struct {
	k    Key
	dets []detect.Detection
	size int64
}

// NewCache returns a cache with the given byte budget (<= 0 returns nil: caching disabled).
func NewCache(budget int64) *Cache {
	if budget <= 0 {
		return nil
	}
	c := &Cache{s1: maphash.MakeSeed(), s2: maphash.MakeSeed(), perShard: budget / cacheShards}
	if c.perShard < 4096 {
		c.perShard = 4096
	}
	for i := range c.shards {
		c.shards[i].m = make(map[Key]*list.Element)
		c.shards[i].lru = list.New()
	}
	return c
}

// KeyFor builds the key for a decoded text.
func (c *Cache) KeyFor(tenant string, ver uint32, kind uint8, text []byte) Key {
	return Key{Tenant: tenant, Ver: ver, Kind: kind, H1: maphash.Bytes(c.s1, text), H2: maphash.Bytes(c.s2, text), N: uint32(len(text))}
}

func (c *Cache) shard(k Key) *cacheShard { return &c.shards[k.H1&(cacheShards-1)] }

// Get returns the cached detections (read-only: the slice is shared).
func (c *Cache) Get(k Key) ([]detect.Detection, bool) {
	if c == nil {
		return nil, false
	}
	s := c.shard(k)
	s.mu.Lock()
	el, ok := s.m[k]
	if ok {
		s.lru.MoveToFront(el)
	}
	s.mu.Unlock()
	if !ok {
		c.miss.Add(1)
		return nil, false
	}
	c.hits.Add(1)
	return el.Value.(*cacheEntry).dets, true
}

// Put stores detections (copied).
func (c *Cache) Put(k Key, dets []detect.Detection) {
	if c == nil {
		return
	}
	e := &cacheEntry{k: k, dets: append([]detect.Detection(nil), dets...)}
	e.size = int64(96 + len(k.Tenant) + 32*len(dets))
	s := c.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.m[k]; ok {
		s.bytes -= old.Value.(*cacheEntry).size
		s.lru.Remove(old)
	}
	s.m[k] = s.lru.PushFront(e)
	s.bytes += e.size
	for s.bytes > c.perShard && s.lru.Len() > 1 {
		b := s.lru.Back()
		be := b.Value.(*cacheEntry)
		delete(s.m, be.k)
		s.bytes -= be.size
		s.lru.Remove(b)
	}
}

// Stats returns hits, misses and the bytes held.
func (c *Cache) Stats() (hits, misses uint64, bytes int64) {
	if c == nil {
		return 0, 0, 0
	}
	for i := range c.shards {
		c.shards[i].mu.Lock()
		bytes += c.shards[i].bytes
		c.shards[i].mu.Unlock()
	}
	return c.hits.Load(), c.miss.Load(), bytes
}

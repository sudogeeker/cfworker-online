package dns

import (
	"container/list"
	"sync"
	"time"
)

type cacheEntry[V any] struct {
	key       string
	value     V
	expiresAt time.Time
}

// TTLCache is a bounded thread-safe LRU cache with TTL clamping [minTTL, maxTTL].
type TTLCache[V any] struct {
	mu         sync.Mutex
	maxEntries int
	minTTL     time.Duration
	maxTTL     time.Duration
	nowFn      func() time.Time
	items      map[string]*list.Element
	order      *list.List
}

// NewTTLCache creates a bounded LRU cache clamping TTLs to [minTTL, maxTTL].
func NewTTLCache[V any](maxEntries int, minTTL, maxTTL time.Duration) *TTLCache[V] {
	if maxEntries < 1 {
		maxEntries = 1
	}
	if minTTL <= 0 {
		minTTL = 60 * time.Second
	}
	if maxTTL < minTTL {
		maxTTL = minTTL
	}
	return &TTLCache[V]{
		maxEntries: maxEntries,
		minTTL:     minTTL,
		maxTTL:     maxTTL,
		nowFn:      time.Now,
		items:      make(map[string]*list.Element, maxEntries),
		order:      list.New(),
	}
}

// ClampTTL clamps ttl into the cache's [minTTL, maxTTL] window.
func (c *TTLCache[V]) ClampTTL(ttl time.Duration) time.Duration {
	if ttl < c.minTTL {
		return c.minTTL
	}
	if ttl > c.maxTTL {
		return c.maxTTL
	}
	return ttl
}

// Get retrieves a non-expired cached value and refreshes its LRU position.
func (c *TTLCache[V]) Get(key string) (V, time.Duration, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var zero V
	elem, ok := c.items[key]
	if !ok {
		return zero, 0, false
	}
	entry := elem.Value.(*cacheEntry[V])
	rem := entry.expiresAt.Sub(c.nowFn())
	if rem <= 0 {
		c.order.Remove(elem)
		delete(c.items, key)
		return zero, 0, false
	}
	c.order.MoveToFront(elem)
	return entry.value, rem, true
}

// Set stores a value in the cache with TTL clamped to [minTTL, maxTTL].
func (c *TTLCache[V]) Set(key string, value V, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	clamped := c.ClampTTL(ttl)
	exp := c.nowFn().Add(clamped)

	if elem, ok := c.items[key]; ok {
		entry := elem.Value.(*cacheEntry[V])
		entry.value = value
		entry.expiresAt = exp
		c.order.MoveToFront(elem)
		return
	}

	if c.order.Len() >= c.maxEntries {
		if oldest := c.order.Back(); oldest != nil {
			c.order.Remove(oldest)
			delete(c.items, oldest.Value.(*cacheEntry[V]).key)
		}
	}

	elem := c.order.PushFront(&cacheEntry[V]{
		key:       key,
		value:     value,
		expiresAt: exp,
	})
	c.items[key] = elem
}

// Len returns the current number of entries stored in the cache.
func (c *TTLCache[V]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

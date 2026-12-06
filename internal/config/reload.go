package config

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
)

// ReloadCallback is invoked whenever a new validated Config is loaded via Reload.
type ReloadCallback func(newCfg *Config) error

// Manager holds the live configuration atomically and coordinates SIGHUP hot-reloads.
type Manager struct {
	path      string
	current   atomic.Pointer[Config]
	mu        sync.Mutex
	callbacks []ReloadCallback
}

// NewManager wraps an initial validated Config loaded from path.
func NewManager(path string, initial *Config) *Manager {
	m := &Manager{path: path}
	m.current.Store(initial)
	return m
}

// Current returns the currently active configuration snapshot.
func (m *Manager) Current() *Config {
	return m.current.Load()
}

// OnReload registers a callback triggered on successful config reloads.
func (m *Manager) OnReload(cb ReloadCallback) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callbacks = append(m.callbacks, cb)
}

// Reload re-reads and validates the YAML config from disk, invokes all reload
// callbacks, and atomically swaps the live configuration if everything succeeds.
func (m *Manager) Reload() (*Config, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	next, err := Load(m.path)
	if err != nil {
		return nil, fmt.Errorf("reload config: %w", err)
	}

	for _, cb := range m.callbacks {
		if err := cb(next); err != nil {
			return nil, fmt.Errorf("apply reloaded config: %w", err)
		}
	}

	m.current.Store(next)
	return next, nil
}

// WatchReload listens for OS reload signals (SIGHUP on POSIX) until ctx is cancelled.
func (m *Manager) WatchReload(ctx context.Context, logger *slog.Logger, onResult func(ok bool)) {
	watchPlatformReload(ctx, m, logger, onResult)
}

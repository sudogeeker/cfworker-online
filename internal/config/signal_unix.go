//go:build !windows

package config

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

func watchPlatformReload(ctx context.Context, m *Manager, logger *slog.Logger, onResult func(ok bool)) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	defer signal.Stop(ch)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ch:
			logger.Info("received SIGHUP, reloading configuration")
			if _, err := m.Reload(); err != nil {
				logger.Error("configuration reload failed; keeping previous config", "error", err)
				if onResult != nil {
					onResult(false)
				}
				continue
			}
			logger.Info("configuration reloaded successfully")
			if onResult != nil {
				onResult(true)
			}
		}
	}
}

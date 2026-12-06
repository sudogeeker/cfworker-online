//go:build windows

package config

import (
	"context"
	"log/slog"
)

func watchPlatformReload(ctx context.Context, _ *Manager, _ *slog.Logger, _ func(ok bool)) {
	// Windows does not have POSIX SIGHUP; wait until context cancellation.
	<-ctx.Done()
}

//go:build !linux && !darwin && !windows

package egress

import (
	"errors"
	"fmt"
	"syscall"
)

func bindControl(_ string, ifaceName string, _ int, strict bool, _ syscall.RawConn, onFallback func(error)) error {
	err := fmt.Errorf("OS-level interface socket binding is unsupported on this platform (%s)", ifaceName)
	if strict {
		return fmt.Errorf("%w: %v", ErrBindFailed, err)
	}
	if onFallback != nil {
		onFallback(err)
	}
	return nil
}

func probePlatformBind(_, ifaceName string, _ int, strict bool, onFallback func(error)) error {
	err := fmt.Errorf("OS-level interface socket binding is unsupported on this platform (%s)", ifaceName)
	if strict {
		return fmt.Errorf("%w: %v", ErrBindFailed, err)
	}
	if onFallback != nil {
		onFallback(err)
	}
	return nil
}

func isAddrNotAvail(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL)
}

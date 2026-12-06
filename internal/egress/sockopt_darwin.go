//go:build darwin

package egress

import (
	"errors"
	"fmt"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func bindControl(network string, ifaceName string, ifaceIndex int, strict bool, c syscall.RawConn, onFallback func(error)) error {
	var sockErr error
	err := c.Control(func(fd uintptr) {
		if strings.HasSuffix(network, "6") {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, ifaceIndex)
		} else {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, ifaceIndex)
		}
	})
	if err != nil {
		return fmt.Errorf("%w: rawconn control: %v", ErrBindFailed, err)
	}
	if sockErr != nil {
		if !strict {
			if onFallback != nil {
				onFallback(sockErr)
			}
			return nil
		}
		return fmt.Errorf("%w: IP_BOUND_IF(%s/%d): %v", ErrBindFailed, ifaceName, ifaceIndex, sockErr)
	}
	return nil
}

func probePlatformBind(network, ifaceName string, ifaceIndex int, strict bool, onFallback func(error)) error {
	domain := unix.AF_INET
	level := unix.IPPROTO_IP
	opt := unix.IP_BOUND_IF
	if strings.HasSuffix(network, "6") {
		domain = unix.AF_INET6
		level = unix.IPPROTO_IPV6
		opt = unix.IPV6_BOUND_IF
	}
	fd, err := unix.Socket(domain, unix.SOCK_DGRAM, 0)
	if err != nil {
		return fmt.Errorf("%w: probe socket: %v", ErrBindFailed, err)
	}
	defer unix.Close(fd)

	if err := unix.SetsockoptInt(fd, level, opt, ifaceIndex); err != nil {
		if !strict {
			if onFallback != nil {
				onFallback(err)
			}
			return nil
		}
		return fmt.Errorf("%w: IP_BOUND_IF(%s/%d): %v", ErrBindFailed, ifaceName, ifaceIndex, err)
	}
	return nil
}

func isAddrNotAvail(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL)
}

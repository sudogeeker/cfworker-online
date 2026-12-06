//go:build linux

package egress

import (
	"errors"
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

func bindControl(_ string, ifaceName string, _ int, strict bool, c syscall.RawConn, onFallback func(error)) error {
	var sockErr error
	err := c.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifaceName)
	})
	if err != nil {
		return fmt.Errorf("%w: rawconn control: %v", ErrBindFailed, err)
	}
	if sockErr != nil {
		if !strict && (errors.Is(sockErr, unix.EPERM) || errors.Is(sockErr, unix.EACCES)) {
			if onFallback != nil {
				onFallback(sockErr)
			}
			return nil
		}
		return fmt.Errorf("%w: SO_BINDTODEVICE(%s): %v", ErrBindFailed, ifaceName, sockErr)
	}
	return nil
}

func probePlatformBind(network, ifaceName string, _ int, strict bool, onFallback func(error)) error {
	domain := unix.AF_INET
	if network == "udp6" || network == "tcp6" {
		domain = unix.AF_INET6
	}
	fd, err := unix.Socket(domain, unix.SOCK_DGRAM, 0)
	if err != nil {
		return fmt.Errorf("%w: probe socket: %v", ErrBindFailed, err)
	}
	defer unix.Close(fd)

	if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifaceName); err != nil {
		if !strict && (errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES)) {
			if onFallback != nil {
				onFallback(err)
			}
			return nil
		}
		return fmt.Errorf("%w: SO_BINDTODEVICE(%s) requires CAP_NET_RAW or strict_bind=false: %v", ErrBindFailed, ifaceName, err)
	}
	return nil
}

func isAddrNotAvail(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL)
}

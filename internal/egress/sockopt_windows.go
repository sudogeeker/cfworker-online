//go:build windows

package egress

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

const (
	// WinSock2 ws2ipdef.h constants.
	ipUnicastIF   = 31
	ipv6UnicastIF = 31
)

// htonl converts a 32-bit unsigned integer from host byte order to network byte
// order (big-endian), as required by Windows IP_UNICAST_IF for IPv4.
func htonl(v uint32) int {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return int(int32(binary.LittleEndian.Uint32(b[:])))
}

func bindControl(network string, ifaceName string, ifaceIndex int, strict bool, c syscall.RawConn, onFallback func(error)) error {
	var sockErr error
	err := c.Control(func(fd uintptr) {
		if strings.HasSuffix(network, "6") {
			// IPV6_UNICAST_IF expects host byte order.
			sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipv6UnicastIF, ifaceIndex)
		} else {
			// IP_UNICAST_IF expects network byte order.
			sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIF, htonl(uint32(ifaceIndex)))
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
		return fmt.Errorf("%w: IP_UNICAST_IF(%s/%d): %v", ErrBindFailed, ifaceName, ifaceIndex, sockErr)
	}
	return nil
}

func probePlatformBind(network, ifaceName string, ifaceIndex int, strict bool, onFallback func(error)) error {
	domain := windows.AF_INET
	level := windows.IPPROTO_IP
	opt := ipUnicastIF
	val := htonl(uint32(ifaceIndex))
	if strings.HasSuffix(network, "6") {
		domain = windows.AF_INET6
		level = windows.IPPROTO_IPV6
		opt = ipv6UnicastIF
		val = ifaceIndex
	}

	fd, err := windows.Socket(domain, windows.SOCK_DGRAM, 0)
	if err != nil {
		return fmt.Errorf("%w: probe socket: %v", ErrBindFailed, err)
	}
	defer func() { _ = windows.Closesocket(fd) }()

	if err := windows.SetsockoptInt(fd, level, opt, val); err != nil {
		if !strict {
			if onFallback != nil {
				onFallback(err)
			}
			return nil
		}
		return fmt.Errorf("%w: IP_UNICAST_IF(%s/%d): %v", ErrBindFailed, ifaceName, ifaceIndex, err)
	}
	return nil
}

func isAddrNotAvail(err error) bool {
	return errors.Is(err, windows.WSAEADDRNOTAVAIL)
}

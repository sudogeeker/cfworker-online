package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/sudogeeker/cfworker-online/internal/config"
)

// LocalStub exposes a lightweight loopback UDP + TCP DNS forwarder backed by
// the encrypted RFC 8484 DoH Resolver so the host and cloudflared avoid UDP/53.
type LocalStub struct {
	cfg      config.LocalStubConfig
	resolver *Resolver
	logger   *slog.Logger

	mu      sync.Mutex
	udpConn net.PacketConn
	tcpLn   net.Listener
	wg      sync.WaitGroup
}

// NewLocalStub validates bind addresses and constructs a LocalStub server.
func NewLocalStub(cfg config.LocalStubConfig, resolver *Resolver, logger *slog.Logger) (*LocalStub, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if !cfg.AllowNonLoopback {
		for _, addr := range []string{cfg.ListenUDP, cfg.ListenTCP} {
			if addr == "" {
				continue
			}
			host, _, err := net.SplitHostPort(addr)
			if err != nil || !config.IsLoopbackHost(host) {
				return nil, fmt.Errorf("local DNS stub refuses non-loopback address %q unless allow_non_loopback=true", addr)
			}
		}
	}
	return &LocalStub{
		cfg:      cfg,
		resolver: resolver,
		logger:   logger,
	}, nil
}

// Start binds the configured UDP and/or TCP sockets and serves queries until ctx cancels.
func (s *LocalStub) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.cfg.ListenUDP != "" {
		pc, err := net.ListenPacket("udp", s.cfg.ListenUDP)
		if err != nil {
			return fmt.Errorf("listen local DNS stub UDP %s: %w", s.cfg.ListenUDP, err)
		}
		s.udpConn = pc
		s.wg.Add(1)
		go s.serveUDP(ctx, pc)
		s.logger.Info("local DoH DNS stub listening on UDP", "addr", pc.LocalAddr().String())
	}

	if s.cfg.ListenTCP != "" {
		ln, err := net.Listen("tcp", s.cfg.ListenTCP)
		if err != nil {
			if s.udpConn != nil {
				_ = s.udpConn.Close()
			}
			return fmt.Errorf("listen local DNS stub TCP %s: %w", s.cfg.ListenTCP, err)
		}
		s.tcpLn = ln
		s.wg.Add(1)
		go s.serveTCP(ctx, ln)
		s.logger.Info("local DoH DNS stub listening on TCP", "addr", ln.Addr().String())
	}

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()
	return nil
}

// UDPAddr returns the bound UDP listener address (useful when binding port 0 in tests).
func (s *LocalStub) UDPAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.udpConn == nil {
		return ""
	}
	return s.udpConn.LocalAddr().String()
}

// TCPAddr returns the bound TCP listener address (useful when binding port 0 in tests).
func (s *LocalStub) TCPAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tcpLn == nil {
		return ""
	}
	return s.tcpLn.Addr().String()
}

// Close shuts down the UDP and TCP listeners and waits for active handlers.
func (s *LocalStub) Close() error {
	s.mu.Lock()
	udpConn := s.udpConn
	tcpLn := s.tcpLn
	s.udpConn = nil
	s.tcpLn = nil
	s.mu.Unlock()

	var errs []error
	if udpConn != nil {
		if err := udpConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if tcpLn != nil {
		if err := tcpLn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	s.wg.Wait()
	return errors.Join(errs...)
}

func (s *LocalStub) serveUDP(ctx context.Context, pc net.PacketConn) {
	defer s.wg.Done()
	sem := make(chan struct{}, 64)
	buf := make([]byte, 4096)

	for {
		n, peer, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.logger.Debug("local DNS stub UDP read error", "error", err)
			continue
		}
		query := append([]byte(nil), buf[:n]...)

		select {
		case sem <- struct{}{}:
			s.wg.Add(1)
			go func() {
				defer func() {
					<-sem
					s.wg.Done()
				}()
				qctx, cancel := context.WithTimeout(ctx, 8*time.Second)
				defer cancel()
				resp, _, err := s.resolver.ExchangeRaw(qctx, query)
				if err != nil {
					resp = buildServFail(query)
				}
				if len(resp) > 0 {
					_, _ = pc.WriteTo(resp, peer)
				}
			}()
		default:
			// Drop if overwhelmed to protect memory.
		}
	}
}

func (s *LocalStub) serveTCP(ctx context.Context, ln net.Listener) {
	defer s.wg.Done()
	sem := make(chan struct{}, 64)

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.logger.Debug("local DNS stub TCP accept error", "error", err)
			continue
		}

		select {
		case sem <- struct{}{}:
			s.wg.Add(1)
			go func(c net.Conn) {
				defer func() {
					_ = c.Close()
					<-sem
					s.wg.Done()
				}()
				s.handleTCPConn(ctx, c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (s *LocalStub) handleTCPConn(ctx context.Context, conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen < 12 || msgLen > maxDNSMessageBytes {
		return
	}
	query := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, query); err != nil {
		return
	}

	qctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	resp, _, err := s.resolver.ExchangeRaw(qctx, query)
	if err != nil {
		resp = buildServFail(query)
	}
	if len(resp) == 0 || len(resp) > 65535 {
		return
	}
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
	_, _ = conn.Write(lenBuf[:])
	_, _ = conn.Write(resp)
}

// buildServFail creates a minimal RFC 1035 SERVFAIL response copying the query ID.
func buildServFail(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	resp := make([]byte, 12)
	copy(resp[:2], query[:2]) // Transaction ID
	resp[2] = 0x80 | (query[2] & 0x01)
	resp[3] = 0x82 // RA=1, RCODE=2 (SERVFAIL)
	return resp
}

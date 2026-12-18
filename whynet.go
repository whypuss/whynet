// Package whynet provides the official embeddable Go SDK for the WhyNet v4.1 protocol
// (RTT-aware Smart Hybrid Dual-Plane Scheduler: 0-RTT WhyTLS-Vision Ghost-TCP +
// 0-Extra-RTT Pipelined WhyUDP Native QUIC Multi-Stream with DPLPMTUD 1252->1432B,
// Linux recvmmsg batching, Encrypt-then-MAC & Anti-Replay control frames, and opt-in
// WhyBBRv3.5 / ECMP / GF(256) FEC / Passive Size-Blackhole Self-Healing).
//
// Third-party proxy kernels (sing-box, mihomo/Clash.Meta, Xray-core) and mobile/desktop
// VPN clients can embed WhyNet outbound/inbound support in under 25 lines of Go:
//
//	d, err := whynet.NewDialerFromURI("whynet://<token>@<host>:<port>?mode=hybrid&insecure=1&pinSHA256=<pin>")
//	conn, err := d.DialContext(ctx, "tcp", "example.com:443")
//	pc, err := d.ListenPacket(ctx)
package whynet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/whypuss/whynet/pkg/client"
	"github.com/whypuss/whynet/pkg/proto"
	"github.com/whypuss/whynet/pkg/server"
	"github.com/whypuss/whynet/pkg/transport"
)

const (
	// Version is the Go module SDK SemVer release tag.
	Version = "v1.4.2"
	// ProtocolVersion is the underlying WhyNet protocol & core release version.
	ProtocolVersion = "v4.1.0"
)

// Re-export acceleration modes for convenient single-package imports.
type Mode = proto.Mode

const (
	ModeHybrid = proto.ModeHybrid
	ModeBond   = proto.ModeBond
	ModeRace   = proto.ModeRace
	ModeUDP    = proto.ModeUDP
	ModeTLS    = proto.ModeTLS
)

// DialerOptions configures an embeddable WhyNet outbound Dialer.
type DialerOptions struct {
	// Server is the WhyTLS (TCP) server "host:port" (and default WhyUDP address).
	Server string
	// UDPServer optionally specifies an independent WhyUDP "host:port" (when TCP & UDP use separate ports).
	UDPServer string
	// Token is the pre-shared WhyNet authentication key.
	Token string
	// Mode selects the dual-plane scheduler: "hybrid" (default), "bond", "race", "udp", or "tls".
	Mode Mode
	// SNI is optional; leave empty ("") for default Zero-SNI WhyTLS Ghost mode.
	SNI string
	// Insecure allows self-signed server certificates (recommended with PinSHA256).
	Insecure bool
	// PinSHA256 pins the exact lowercase hex SHA-256 digest of the server leaf certificate.
	PinSHA256 string
	// UpMbps / DownMbps are optional bandwidth hints for pacing (0 = unlimited).
	UpMbps   uint32
	DownMbps uint32

	// DialTCP optionally overrides underlying TCP socket creation (e.g. Android VpnService.protect,
	// iOS NEPacketTunnelProvider, sing-box N.Dialer detour, or mihomo proxy chains).
	DialTCP client.DialTCPFunc
	// ListenUDP optionally overrides underlying UDP PacketConn creation.
	ListenUDP client.ListenUDPFunc
	// Logger optionally receives client diagnostic logs (defaults to io.Discard when nil).
	Logger *log.Logger
}

// ParseURI parses a "whynet://..." share link into ClientConfig.
func ParseURI(uri string) (*proto.ClientConfig, error) {
	return proto.ParseShareURI(uri)
}

// BuildURI formats a ClientConfig into a standardized "whynet://..." share link.
func BuildURI(cfg proto.ClientConfig, remark string) string {
	return proto.BuildShareURI(cfg, remark)
}

// NewServer creates an embeddable WhyNet v4.1 (WhyTLS-Vision + WhyUDP) server.
func NewServer(cfg *proto.ServerConfig, logger *log.Logger) (*server.Server, error) {
	return server.New(cfg, logger)
}

// Dialer is a concurrency-safe, lazy-connecting, auto-healing WhyNet outbound adapter
// ready to drop directly into sing-box, mihomo (Clash.Meta), or mobile VPN apps.
type Dialer struct {
	opts DialerOptions

	connectMu sync.Mutex
	mu        sync.Mutex
	cli       *client.Client
	closed    bool
}

// NewDialer constructs an embeddable WhyNet outbound Dialer.
func NewDialer(opts DialerOptions) (*Dialer, error) {
	if strings.TrimSpace(opts.Server) == "" {
		return nil, errors.New("whynet: Server (host:port) is required")
	}
	if strings.TrimSpace(opts.Token) == "" {
		return nil, errors.New("whynet: Token is required")
	}
	m, err := proto.ParseMode(string(opts.Mode))
	if err != nil {
		return nil, err
	}
	opts.Mode = m
	if opts.Logger == nil {
		opts.Logger = log.New(io.Discard, "", 0)
	}
	return &Dialer{opts: opts}, nil
}

// NewDialerFromURI constructs an embeddable WhyNet outbound Dialer directly from a whynet:// URI.
func NewDialerFromURI(uri string) (*Dialer, error) {
	cfg, err := proto.ParseShareURI(uri)
	if err != nil {
		return nil, err
	}
	return NewDialer(DialerOptions{
		Server:    cfg.Server,
		UDPServer: cfg.UDPServer,
		Token:     cfg.Token,
		Mode:      cfg.Mode,
		SNI:       cfg.SNI,
		Insecure:  cfg.Insecure,
		PinSHA256: cfg.PinSHA256,
		UpMbps:    cfg.UpMbps,
		DownMbps:  cfg.DownMbps,
	})
}

// SetSocketHooks attaches custom underlying TCP/UDP socket dialers (for VpnService.protect or proxy chains).
func (d *Dialer) SetSocketHooks(dialTCP client.DialTCPFunc, listenUDP client.ListenUDPFunc) {
	d.mu.Lock()
	d.opts.DialTCP = dialTCP
	d.opts.ListenUDP = listenUDP
	d.mu.Unlock()
}

func (d *Dialer) ensureClient(ctx context.Context) (*client.Client, error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, net.ErrClosed
	}
	if d.cli != nil && d.cli.Session().HasAnyHealthyLane() {
		c := d.cli
		d.mu.Unlock()
		return c, nil
	}
	d.mu.Unlock()

	d.connectMu.Lock()
	defer d.connectMu.Unlock()

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, net.ErrClosed
	}
	if d.cli != nil && d.cli.Session().HasAnyHealthyLane() {
		c := d.cli
		d.mu.Unlock()
		return c, nil
	}
	if d.cli != nil {
		_ = d.cli.Close()
		d.cli = nil
	}
	opts := d.opts
	d.mu.Unlock()

	cli, err := client.New(&proto.ClientConfig{
		Server:    opts.Server,
		UDPServer: opts.UDPServer,
		Token:     opts.Token,
		SNI:       opts.SNI,
		Mode:      opts.Mode,
		Insecure:  opts.Insecure,
		PinSHA256: opts.PinSHA256,
		UpMbps:    opts.UpMbps,
		DownMbps:  opts.DownMbps,
	}, opts.Logger)
	if err != nil {
		return nil, err
	}
	if opts.DialTCP != nil {
		cli.SetDialTCP(opts.DialTCP)
	}
	if opts.ListenUDP != nil {
		cli.SetListenUDP(opts.ListenUDP)
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if _, ok := ctx.Deadline(); !ok {
		dialCtx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}
	if err := cli.Connect(dialCtx); err != nil {
		_ = cli.Close()
		return nil, err
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		_ = cli.Close()
		return nil, net.ErrClosed
	}
	d.cli = cli
	d.mu.Unlock()
	return cli, nil
}

func (d *Dialer) invalidate(cli *client.Client) {
	d.mu.Lock()
	if d.cli == cli {
		d.cli = nil
	}
	d.mu.Unlock()
	if cli != nil {
		_ = cli.Close()
	}
}

// DialContext connects to address ("host:port") on network ("tcp", "tcp4", "tcp6", "udp", "udp4", "udp6")
// over the multiplexed WhyNet session, automatically reconnecting once if the session dropped.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
		cli, err := d.ensureClient(ctx)
		if err != nil {
			return nil, err
		}
		conn, err := cli.DialTCP(ctx, address)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil || !errors.Is(err, transport.ErrNoHealthyLane) && !errors.Is(err, transport.ErrSessionClosed) {
			// If session has no healthy lanes left, reconnect once transparently.
			if cli.Session().HasAnyHealthyLane() {
				return nil, err
			}
		}
		d.invalidate(cli)
		cli, err = d.ensureClient(ctx)
		if err != nil {
			return nil, err
		}
		return cli.DialTCP(ctx, address)

	case "udp", "udp4", "udp6":
		pc, err := d.ListenPacket(ctx)
		if err != nil {
			return nil, err
		}
		raddr, err := net.ResolveUDPAddr("udp", address)
		if err != nil {
			_ = pc.Close()
			return nil, err
		}
		return &boundUDPConn{PacketConn: pc, remote: raddr}, nil

	default:
		return nil, fmt.Errorf("whynet: unsupported network %q", network)
	}
}

// ListenPacket opens a full-cone UDP relay net.PacketConn over WhyNet.
func (d *Dialer) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	cli, err := d.ensureClient(ctx)
	if err != nil {
		return nil, err
	}
	return cli.ListenPacket(), nil
}

// Reset immediately tears down active sockets so mobile network transitions (Wi-Fi <-> 5G)
// reconnect cleanly on the next DialContext / ListenPacket call without zombie-socket stalls.
func (d *Dialer) Reset() {
	d.mu.Lock()
	c := d.cli
	d.cli = nil
	d.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

// Stats returns live telemetry for the WhyTLS pool and WhyUDP lane.
func (d *Dialer) Stats() (tlsStats, udpStats transport.LaneStats, connected bool) {
	d.mu.Lock()
	c := d.cli
	d.mu.Unlock()
	if c == nil {
		return transport.LaneStats{Kind: transport.LaneTLS}, transport.LaneStats{Kind: transport.LaneUDP}, false
	}
	ts, us := c.Session().LaneSnapshot()
	return ts, us, ts.Healthy || us.Healthy
}

// Close shuts down the WhyNet Dialer and all active lanes/streams.
func (d *Dialer) Close() error {
	d.mu.Lock()
	d.closed = true
	c := d.cli
	d.cli = nil
	d.mu.Unlock()
	if c != nil {
		return c.Close()
	}
	return nil
}

type boundUDPConn struct {
	net.PacketConn
	remote net.Addr
}

func (b *boundUDPConn) Read(p []byte) (int, error) {
	n, _, err := b.PacketConn.ReadFrom(p)
	return n, err
}

func (b *boundUDPConn) Write(p []byte) (int, error) {
	return b.PacketConn.WriteTo(p, b.remote)
}

func (b *boundUDPConn) RemoteAddr() net.Addr {
	return b.remote
}

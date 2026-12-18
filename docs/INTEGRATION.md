# Integrating WhyNet into Proxy Kernels & Clients

`github.com/whypuss/whynet` is designed as a drop-in Go SDK so proxy kernels (**sing-box**, **mihomo / Clash.Meta**, **Xray-core**) and GUI/mobile clients (**Android VpnService**, **iOS NetworkExtension**, desktop clients) can add native WhyNet support with minimal glue code.

---

## 1. Install the Go SDK

```bash
go get github.com/whypuss/whynet@latest
```

---

## 2. Minimal Outbound Integration (20 Lines)

`whynet.Dialer` manages lazy connection setup, RTT-aware **WhyTLS-Vision (0-RTT Direct Splice) ↔ WhyUDP (0-Extra-RTT Pipelined QUIC)** smart hybrid scheduling & instant failover, optional dual-plane bonding (`mode=bond`), and automatic session recovery:

```go
package main

import (
	"context"
	"net/http"

	"github.com/whypuss/whynet"
)

func main() {
	d, err := whynet.NewDialerFromURI(
		"whynet://ef41770e39655ae1b1876df8921112b0@203.0.113.10:8433?mode=hybrid&insecure=1&pinSHA256=ab178952...",
	)
	if err != nil {
		panic(err)
	}
	defer d.Close()

	// Plug directly into any Go net.Conn consumer (http.Transport, core router, etc.)
	hc := &http.Client{
		Transport: &http.Transport{DialContext: d.DialContext},
	}
	resp, _ := hc.Get("https://www.cloudflare.com/cdn-cgi/trace")
	defer resp.Body.Close()

	// Full-cone UDP relay (net.PacketConn):
	pc, _ := d.ListenPacket(context.Background())
	defer pc.Close()
}
```

---

## 3. `sing-box` Outbound Adapter Template

Drop this file into `protocol/whynet/outbound.go` inside a `sing-box` fork and register `whynet.RegisterOutbound(registry)`:

```go
package whynet

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	singbufio "github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	whynetsdk "github.com/whypuss/whynet"
)

const Type = "whynet"

type Options struct {
	option.DialerOptions
	option.ServerOptions
	UDPPort   uint16 `json:"udp_port,omitempty"`
	Token     string `json:"token"`
	Mode      string `json:"mode,omitempty"`
	SNI       string `json:"sni,omitempty"`
	Insecure  bool   `json:"insecure,omitempty"`
	PinSHA256 string `json:"pin_sha256,omitempty"`
	UpMbps    uint32 `json:"up_mbps,omitempty"`
	DownMbps  uint32 `json:"down_mbps,omitempty"`
}

type Outbound struct {
	outbound.Adapter
	sdk *whynetsdk.Dialer
}

var _ adapter.InterfaceUpdateListener = (*Outbound)(nil)

func NewOutbound(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts Options) (adapter.Outbound, error) {
	baseDialer, err := dialer.New(ctx, opts.DialerOptions, opts.ServerIsDomain())
	if err != nil {
		return nil, err
	}
	srv := opts.ServerOptions.Build()
	udpSrv := srv
	if opts.UDPPort > 0 {
		udpSrv.Port = opts.UDPPort
	}

	sdk, err := whynetsdk.NewDialer(whynetsdk.DialerOptions{
		Server:    srv.String(),
		UDPServer: udpSrv.String(),
		Token:     opts.Token,
		Mode:      whynetsdk.Mode(opts.Mode),
		SNI:       opts.SNI,
		Insecure:  opts.Insecure,
		PinSHA256: opts.PinSHA256,
		UpMbps:    opts.UpMbps,
		DownMbps:  opts.DownMbps,
		// Route outer TCP & UDP sockets through sing-box dialer (VpnService.protect + detour):
		DialTCP: func(ctx context.Context, _ string, _ string) (net.Conn, error) {
			return baseDialer.DialContext(ctx, N.NetworkTCP, srv)
		},
		ListenUDP: func(ctx context.Context, _ string) (net.PacketConn, net.Addr, error) {
			uc, err := baseDialer.DialContext(ctx, N.NetworkUDP, udpSrv)
			if err != nil {
				return nil, nil, err
			}
			return singbufio.NewUnbindPacketConn(uc), uc.RemoteAddr(), nil
		},
	})
	if err != nil {
		return nil, err
	}

	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(Type, tag, []string{N.NetworkTCP, N.NetworkUDP}, opts.DialerOptions),
		sdk:     sdk,
	}, nil
}

// InterfaceUpdated resets stale sockets immediately on Android/iOS Wi-Fi <-> 5G transitions.
func (o *Outbound) InterfaceUpdated() { o.sdk.Reset() }

func (o *Outbound) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) == N.NetworkUDP {
		pc, err := o.ListenPacket(ctx, dst)
		if err != nil {
			return nil, err
		}
		return singbufio.NewBindPacketConn(pc, dst), nil
	}
	return o.sdk.DialContext(ctx, "tcp", dst.String())
}

func (o *Outbound) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return o.sdk.ListenPacket(ctx)
}

func (o *Outbound) Close() error { return o.sdk.Close() }
```

---

## 4. `mihomo` (Clash.Meta) Outbound Adapter Pattern

In `adapter/outbound/whynet.go`:

- Call `whynetsdk.NewDialer(...)`, hooking `DialTCP` to `dialer.DialContext` so `dialer-proxy`, interface binding, and routing marks work automatically.
- In `DialContext(ctx, metadata)`: return `w.sdk.DialContext(ctx, "tcp", metadata.RemoteAddress())`.
- In `ListenPacketContext(ctx, metadata)`: wrap `w.sdk.ListenPacket(ctx)` into `C.PacketConn`.

---

## 5. Embedding WhyNet as a Core Inbound Server

To embed WhyNet as an **inbound** inside `sing-box` or `mihomo` (routing accepted streams through your core's sniffer and rule engine instead of direct `net.Dial`):

```go
srv, err := whynet.NewServer(&proto.ServerConfig{
	Listen:    ":8433",
	UDPListen: ":8433", // or separate ":8434"
	Token:     "your-32-char-secret",
	Mode:      whynet.ModeHybrid,
}, nil)
if err != nil {
	panic(err)
}

srv.SetTCPStreamHandler(func(ctx context.Context, stream net.Conn, targetAddr string) {
	// Pass `stream` and `targetAddr` directly into sing-box / mihomo inbound router!
	myCoreRouter.RouteTCP(ctx, stream, targetAddr)
})

_ = srv.Start()
```

---

## 6. Configuration & Subscription Standards

### 6.1 Share Link (`whynet://`)
```text
whynet://<token>@<host>:<port>?mode=hybrid&insecure=1&pinSHA256=<sha256_hex>[&udpPort=<udp_port>][&sni=<optional_sni>][&up=<mbps>][&down=<mbps>]#<name>
```

### 6.2 `sing-box` Outbound JSON
```json
{
  "type": "whynet",
  "tag": "whynet-out",
  "server": "203.0.113.10",
  "server_port": 8433,
  "udp_port": 0,
  "token": "ef41770e39655ae1b1876df8921112b0",
  "mode": "hybrid",
  "insecure": true,
  "pin_sha256": "ab1789526aaeb3dc13014c931bdf9f682af06a8716332ff2b58a15e4373d6494"
}
```

### 6.3 Clash / Mihomo YAML
```yaml
proxies:
  - name: "WhyNet-Hybrid"
    type: whynet
    server: 203.0.113.10
    port: 8433
    # udp-port: 8434        # optional separate UDP port
    token: ef41770e39655ae1b1876df8921112b0
    mode: hybrid            # hybrid | bond | race | udp | tls
    skip-cert-verify: true
    fingerprint: ab1789526aaeb3dc13014c931bdf9f682af06a8716332ff2b58a15e4373d6494
    udp: true
```

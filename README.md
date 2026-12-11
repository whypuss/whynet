# WhyNet (`WhyTLS` + `Stealth-UDP`)

**WhyNet** 是一套從零自研的**雙平面抗審查加密代理協議與可嵌入 Go SDK**，把 **WhyTLS（零 SNI、幽靈前門零證書洩漏、1–4 條並行 TLS 1.3 連線池、每會話動態隨機填充曲線）** 與 **Stealth-UDP（1-RTT 掩碼偽裝 + 100% 靜默防探測 QUIC）** 綁定在同一個會話之下，原生支援**同端口或獨立端口的 TCP ↔ UDP 雙向毫秒級互備**。

**WhyNet** is a next-generation dual-plane censorship-resistant proxy protocol and embeddable Go SDK combining **WhyTLS (Zero-SNI Ghost-TCP with 1–4 parallel TLS 1.3 connection pooling & per-session dynamic padding curves)** and **Stealth-UDP (QUIC-1RTT header masking + zero-response silent-drop anti-probing)** with instant bidirectional **TCP ↔ UDP failover**.

[![Go Reference](https://pkg.go.dev/badge/github.com/whypuss/whynet.svg)](https://pkg.go.dev/github.com/whypuss/whynet)
[![CI](https://github.com/whypuss/whynet/actions/workflows/ci.yml/badge.svg)](https://github.com/whypuss/whynet/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## 核心特性 / Key Features

- **零域名、零第三方 SNI 依賴（Zero-Domain & Zero-SNI）**：像 AnyTLS / Hysteria2 一樣裸 IP 一鍵出節點（無需購買域名、不依賴 REALITY 借用第三方網站、無 SNI 黑名單與機房 ASN 撞車風險，完美適配普通 VPS 與 LXC/NAT 小雞）。
- **雙向 TCP ↔ UDP 零等待互備（Instant Bidirectional Failover）**：
  - TCP 端口被封 / 丟包 → **0ms 自動走 Stealth-UDP (QUIC)**；
  - UDP 端口被封 / 晚高峰 ISP QoS 限速 → **0ms 自動切回並行 WhyTLS (TCP) 連線池**；
  - 支援 **同端口（TCP+UDP 共用同一端口）** 或 **獨立端口（`?udpPort=` 分開端口）**。
- **抗主動探測與重放攻擊（Anti-Probing & Anti-Replay）**：
  - **WhyTLS 幽靈前門（Ghost Gate）**：在 TLS 1.3 `ClientHello.legacy_session_id` 嵌入 32 位元組不可區分隨機 HMAC + 10 分鐘 Nonce 防重放快取 + LXC 記憶體內虛擬 UTC 時鐘校準；未授權探測與重放包**絕不回傳 `ServerHello` 與自簽證書**（0 bytes 幽靈黑洞）。
  - **Stealth-UDP 靜默防探測**：QUIC Initial/Handshake 全包掩碼 + 隨機尾填充（隱藏 SNI/ALPN/證書），1-RTT 數據包僅掩碼前 30 位元組頭部（零二次加密損耗）；未授權 UDP 探測包 **100% 靜默丟棄**。
- **抗 TLS-in-TLS 且不掉速（Dynamic Padding + Gigabit Bulk Path）**：
  - 每次會話由 `HMAC(Token, SessionID)` 派生獨一無二的隨機填充曲線與首包不等長切片（僅作用於每條新流前 6–10 個握手包）；後續大流量幀 **0 Padding 全速直通**（Loopback 雙工實測 `hybrid` **2450+ Mbps**、`whytls` **1670+ Mbps**）。
- **極簡嵌入第三方內核與客戶端（Drop-in Core & Mobile SDK）**：
  - 頂層 `github.com/whypuss/whynet` 提供標準 `net.Conn` (`DialContext`)、`net.PacketConn` (`ListenPacket`)、自訂底層 Socket Hook（支援 Android `VpnService.protect` / iOS `NetworkExtension` / `sing-box` detour / `mihomo` 代理鏈）以及行動網路切換重置 `Reset()`。

---

## 架構圖 / Architecture

```mermaid
flowchart LR
    App["Core / App\n(sing-box, mihomo, Mobile VPN)"] --> Dialer["whynet.Dialer\n(ReorderBuffer + QoS Scheduler)"]
    Dialer -->|"WhyTLS Pool (1..4 TCP)\nChrome uTLS + Zero-SNI\n32B SessionID Ghost HMAC"| Gate["WhyTLS Ghost Gate\n(0-Cert-Leak + Anti-Replay)"]
    Dialer -->|"Stealth-UDP (QUIC)\n19B 1-RTT Mask + 8B MAC"| UDPGate["StealthPacketConn\n(100% Silent Drop Probers)"]
    Gate --> Sess["Server Unified Session"]
    UDPGate --> Sess
    Sess --> Target["Target TCP / Full-Cone UDP\n(or Core Inbound Router)"]
```

---

## 1. 快速嵌入內核或客戶端 / Embed in Go Cores & Clients

```bash
go get github.com/whypuss/whynet@latest
```

### 出站接入（Outbound `net.Conn` + `net.PacketConn`）

```go
package main

import (
	"context"
	"net"
	"net/http"

	"github.com/whypuss/whynet"
)

func main() {
	// 直接從 whynet:// 分享連結建立自動重連雙通道 Dialer
	d, err := whynet.NewDialerFromURI(
		"whynet://ef41770e39655ae1b1876df8921112b0@203.0.113.10:8433?mode=hybrid&insecure=1&pinSHA256=ab178952...",
	)
	if err != nil {
		panic(err)
	}
	defer d.Close()

	// 可選：掛載底層 Socket 保護（如 Android VpnService.protect(fd) 或前置代理鏈）
	// d.SetSocketHooks(customDialTCP, customListenUDP)

	// 1. 代理任意 TCP 連線（自動走 Stealth-UDP <-> WhyTLS 並行池互備）
	hc := &http.Client{
		Transport: &http.Transport{DialContext: d.DialContext},
	}
	_, _ = hc.Get("https://www.cloudflare.com/cdn-cgi/trace")

	// 2. 代理 Full-Cone UDP（直接對接 sing-box ListenPacket / mihomo PacketConn）
	pc, _ := d.ListenPacket(context.Background())
	defer pc.Close()
	_, _ = pc.WriteTo([]byte("ping"), &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53})

	// 3. 手機 Wi-Fi <-> 5G 切換時一鍵清理舊 Socket：
	// d.Reset()
}
```

### 入站接入（Embed as Core Inbound）

```go
srv, _ := whynet.NewServer(&proto.ServerConfig{
	Listen:    ":8433",
	UDPListen: ":8433", // 可同端口或填 ":8434" 獨立 UDP 端口
	Token:     "ef41770e39655ae1b1876df8921112b0",
	Mode:      whynet.ModeHybrid,
}, nil)

// 將解密後的入站串流交給 sing-box / mihomo 自身路由規則引擎處理：
srv.SetTCPStreamHandler(func(ctx context.Context, stream net.Conn, targetAddr string) {
	myCoreRouter.RouteTCP(ctx, stream, targetAddr)
})
_ = srv.Start()
```

完整 **`sing-box`** / **`mihomo` (Clash.Meta)** 適配器範本與協議規範請參閱：
- **[內核與客戶端接入指南 (`docs/INTEGRATION.md`)](docs/INTEGRATION.md)**
- **[WhyNet v2.1 線格式協議規範 (`docs/PROTOCOL_SPEC.md`)](docs/PROTOCOL_SPEC.md)**

---

## 2. 獨立命令行工具 / Standalone CLI Quickstart

也可直接下載 [GitHub Releases](https://github.com/whypuss/whynet/releases) 預編譯二進位（或使用一鍵部署腳本 [whypuss/why666](https://github.com/whypuss/why666)）：

```bash
# 編譯 CLI
go install github.com/whypuss/whynet/cmd/whynet@latest

# 1. 生成密鑰、自簽證書與 Pin 指紋
whynet keygen --cert server.cer --key server.key --json

# 2. 啟動伺服端
cat > server.json << 'EOF'
{
  "listen": ":8433",
  "token": "ef41770e39655ae1b1876df8921112b0",
  "cert": "server.cer",
  "key": "server.key",
  "mode": "hybrid"
}
EOF
whynet server -c server.json

# 3. 客戶端一鍵啟動本地 SOCKS5 (TCP+UDP) 與 HTTP 代理
whynet client \
  --url 'whynet://ef41770e39655ae1b1876df8921112b0@203.0.113.10:8433?mode=hybrid&insecure=1&pinSHA256=<pin>' \
  --socks 127.0.0.1:1080 \
  --http 127.0.0.1:1081

# 4. 運行本機四模式雙工吞吐壓測
whynet bench --mb 8
```

---

## 3. 標準分享連結與配置格式 / URI, JSON & YAML Specs

### Share URI (`whynet://`)
```text
whynet://<token>@<host>:<tcp_port>?mode=hybrid&insecure=1&pinSHA256=<sha256_hex>[&udpPort=<udp_port>][&sni=<optional_sni>][&up=<mbps>][&down=<mbps>]#<remark>
```

| 參數 | 說明 |
|---|---|
| `mode` | `hybrid`（預設，智慧主備 + QoS 避讓 + 秒切互備）、`race`（雙通道冗餘競速）、`udp`（UDP 優先）、`tls`（純 WhyTLS 多連線池） |
| `pinSHA256` | 伺服器證書 SHA-256 指紋（零域名下防中間人攻擊） |
| `insecure` | `1`（允許自簽證書並配合 `pinSHA256` 校驗） |
| `udpPort` | 選填；當 TCP 與 UDP 使用不同端口時指定外部 UDP 端口（預設與 TCP 同端口） |
| `sni` | 選填；預設留空即啟用 **WhyTLS 零 SNI 模式** |

---

## 生態項目 / Ecosystem

- **核心協議與 Go SDK**：[whypuss/whynet](https://github.com/whypuss/whynet)（本倉庫）
- **Linux 一鍵安裝管理腳本（支援 Ubuntu/Debian/Alpine/NAT 機）**：[whypuss/why666](https://github.com/whypuss/why666)
- **Android 客戶端（基於 NekoBoxForAndroid 內建 WhyNet 核心）**：[whypuss/NekoBoxForAndroid-WhyNet](https://github.com/whypuss/NekoBoxForAndroid-WhyNet)

## License

MIT License — see [LICENSE](LICENSE).

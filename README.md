# WhyNet (`WhyTLS-Vision` + `WhyUDP / WhyBBRv3`)

> **Protocol Core**: `v3.8.1` · **Go SDK Module**: `v1.3.10`（遵循 Go Module SemVer 規範，`github.com/whypuss/whynet` 維持 `v1.x` 無破壞性導入路徑）

**WhyNet** 是一套從零自研的**雙平面抗審查加密代理協議與可嵌入 Go SDK**，把 **WhyTLS-Vision（零 SNI、幽靈前門零證書洩漏、前 6 塊動態填充後切換零幀頭 Raw Direct Splice）** 與 **WhyUDP（單次 BLAKE2b-256 掩碼偽裝、100% 靜默防探測、原生 QUIC 多流 + RFC 9221 Datagram、自研 WhyBBRv3 擁塞控制）** 綁定在統一架構下，原生支援**同端口或獨立端口的 TCP ↔ UDP 雙向毫秒級互備**與可選雙平面聚合（`mode=bond`）。

**WhyNet** is a dual-plane censorship-resistant proxy protocol and embeddable Go SDK combining **WhyTLS-Vision (Zero-SNI Ghost-TCP with 0-RTT pre-warmed pooling & 6-chunk shaping → zero-framing raw TLS splice)** and **WhyUDP (single-pass BLAKE2b-256 QUIC-1RTT header masking, 100% silent-drop anti-probing, native QUIC multi-stream + RFC 9221 Datagrams, and custom WhyBBRv3 congestion control)** with instant bidirectional **TCP ↔ UDP failover**.

[![Go Reference](https://pkg.go.dev/badge/github.com/whypuss/whynet.svg)](https://pkg.go.dev/github.com/whypuss/whynet)
[![CI](https://github.com/whypuss/whynet/actions/workflows/ci.yml/badge.svg)](https://github.com/whypuss/whynet/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/whypuss/whynet?label=SDK)](https://github.com/whypuss/whynet/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## 核心特性 / Key Features (v3.7.0)

- **零域名、零第三方 SNI 依賴（Zero-Domain & Zero-SNI）**：像 AnyTLS / Hysteria2 一樣裸 IP 一鍵出節點（無需購買域名、不依賴 REALITY 借用第三方網站、無 SNI 黑名單與機房 ASN 撞車風險，完美適配普通 VPS 與 LXC/NAT 小雞）。
- **WhyBBRv3.5 + 極端線路自癒全棧增強（v3.7.0 預設）**：基於 Google QUICHE 帶寬採樣器與 QUIC 傳輸層深度改造，正常線路零開銷、極端線路自動覺醒：
  - **16-RTT 平滑巡航 + 1.50×BDP 淺佇列防溢流 + 無斷崖 `0.5×BDP` ProbeRTT**：徹底消除舊版 BBRv1 鋸齒震盪與 10 秒掉速谷底；
  - **Loss Fate 隨機丟包辨別與 `1/(1-p)` 補償**：在 10% 晚高峰高丟包下維持 99.7% 理論吞吐天花板，真擁塞時自動撤銷；
  - **RFC 9959 Careful Resume 秒起速 + RFC 9406 HyStart++ / 硬限速器防衝爆**：跨重連與 Wi-Fi↔5G 切換 1 RTT 直跳 `0.5×BW`，首 1.5 秒交付快 **5.2×**；
  - **ECMP 三源端口智慧擇優（v3.6）**：建連時以認證隱蔽探針並發測試 3 個本地源端口，挑出丟包最低、RTT 最短的骨幹鏈路並立刻關閉其餘端口（平時仍僅 1 條連線，零多流指紋、零亂序）；
  - **自適應 QUIC 尾包/小包防護（v3.6）**：由 WhyBBRv3.5 即時回饋丟包率，乾淨鏈路（`<3%`）0% 開銷；丟包 `≥3%` 時僅對 `≤380B` 小包（握手、ACK、DNS、突發尾包）以全新隨機 Salt 雙發，不碰 1320B 大下載包，消滅高丟包 QUIC PTO 卡頓；
  - **自適應 GF(256) Datagram FEC（v3.6）**：透過 `FlagDatagramFEC` 雙端向下相容協商，僅對 **RFC 9221 UDP 遊戲/語音/DNS** 在丟包 `≥1%` 時動態啟用 1–2 塊 GF(256) 校驗包（10% 丟包下殘餘丟包從 10% 壓至 **0.90%**），TCP 下載 0% 額外開銷；
  - **極端丟包自覺醒 QUIC 封包級 FEC（v3.7 新增）**：透過 `FlagPacketFEC` 向下相容協商，僅在 WhyBBRv3.5 確認**非擁塞隨機丟包 ≥10%** 時於 `StealthPacketConn` 自動喚醒（`<6%` 休眠，0–9% 線路 **0% 流量與記憶體開銷**；10–15% `K=5,R=1` XOR、≥15% `K=4,R=2` GF(256)），不加重排緩衝（0ms 延遲），20% 爛線路殘餘丟包直降 **4×**（`20% → 5.1%`），且撞限速絕不盲目灌包；
  - **被動觸發型「包長黑洞自癒」（v3.7 新增）**：正常線路 **0 掃描包**（無 DPI 探測指紋）；僅在「小包 ECMP 探針通、但 1320B 大包連續黑洞」時低調探測 3 個加密階梯尺寸（`1220 / 1020 / 720B`），透過 `StealthCtrlMTUHint` 雙端同步安全上限並透明執行次 MTU 認證分片重組，連 1200B QUIC Initial 都能無縫穿透特定包長黑洞與窄 MTU 鏈路；
  - **1320B 安全 MSS**：`1320B QUIC + 19B Stealth Header = 1339B`（嚴格低於 1350B 4G/5G/PPPoE 安全 MTU，不分片、不黑洞）。
- **WhyTLS-Vision 0-RTT 零幀頭直通（v3.2+）**：
  - 預熱閒置的 Ghost-Gate Chrome uTLS 1.3 連線池，首包 0-RTT 合併 `TypeVisionOpenTCP` (`0x12`) 與第一段有效載荷；
  - 前 6 次寫入使用動態隨機長度填充打散內層 HTTPS 握手長度指紋（防 TLS-in-TLS DPI）；
  - 第 6 塊結束自動送出 4-byte `[0x00, 0x00, 0xFF, 0xFF]` 標記，立即切換為 **100% 無幀頭 Raw Direct Splice**（零 15B 幀頭、零重排緩衝、直跑 Linux TCP BBR 滿速）。
- **WhyUDP 原生多流 + 單次 BLAKE2b-256 掩碼（v3.0+）**：
  - 每條代理 TCP 連線獨佔獨立原生 QUIC Stream（0-RTT `NativeOpenTCP` + 合併式 `NativeOpenAckWithData`），徹底消除跨流隊頭阻塞；UDP 代理流量優先走 **RFC 9221 QUIC Datagrams**；
  - `StealthPacketConn` 單次 **BLAKE2b-256** 計算同時導出長度掩碼 + 22B 頭部掩碼 + 8B MAC；Initial/Handshake 全包掩碼 + 隨機尾填充隱藏 SNI/ALPN/證書，1-RTT 數據包僅遮蔽前 22B 頭部（零雙重加密損耗），未授權 UDP 探測包 **100% 靜默丟棄**。
- **抗主動探測與重放攻擊（Ghost Gate + Anti-Replay）**：
  - WhyTLS 在 TLS 1.3 `ClientHello.legacy_session_id` 嵌入 32 位元組不可區分隨機 HMAC + 10 分鐘 Nonce 防重放快取 + LXC 記憶體內虛擬 UTC 時鐘校準；未授權探測與重放包**絕不回傳 `ServerHello` 與自簽證書**（0 bytes 幽靈黑洞）。
- **雙向 TCP ↔ UDP 零等待互備 & 雙平面聚合**：
  - `hybrid`（預設）：單主通道 WhyUDP + 靜默 WhyTLS-Vision 熱備；UDP 被封或嚴重 QoS 熔斷時 0ms 秒切 WhyTLS-Vision；
  - `bond`（可選）：針對 TCP/UDP 獨立限速線路，同時聚合 WhyUDP + WhyTLS-Vision 並發分流；
  - 支援 **同端口（TCP+UDP 共用同一端口）** 或 **獨立端口（`?udpPort=` 分開端口）**。
- **小記憶體 NAT / OpenWrt 友好（v3.3+ 自適應記憶體保護）**：
  - 自動偵測主機 RAM：`<640 MiB` 啟用低記憶體配置；`<2 GiB` VPS 自動限制 QUIC 接收窗上限（16/24 MiB）與 Go `GOMEMLIMIT`，避免長時間測速 OOM 或 GC 抖動。

---

## 模擬跨國 5G 基準測試 / WhyBBRv3 Benchmark

確定性 5G 跨國鏈路模擬（`320 Mbps / 140ms RTT / 1.2 MB 淺佇列 / 1.5% 隨機丟包`）：

| 指標 | 舊版 BBRv1 (`1280B`) | WhyNet v3.4.0 WhyBBRv3 (`1320B`) | 改善幅度 |
|---|---:|---:|---:|
| 平均下載吞吐 | 281.3 Mbps | **299.4 Mbps** | **+18.1 Mbps** |
| 最低谷底速度 | 98.0 Mbps | **234.6 Mbps** | **+136.6 Mbps** |
| 速度波動係數 (CV) | 23.6% | **7.4%** | **波動縮小 3.2 倍** |
| 佇列溢流丟包數 | 2,713 | **1,647** | **-40%** |
| 最大延遲 (MaxRTT) | 189 ms | **162 ms** | **-27 ms** |

---

## 架構圖 / Architecture

```mermaid
flowchart LR
    App["Core / App\n(sing-box, mihomo, NekoBox)"] --> Dialer["whynet.Dialer\n(Hybrid / Bond / Failover Scheduler)"]
    Dialer -->|"WhyTLS-Vision (0-RTT Pool)\nChrome uTLS + Zero-SNI + Ghost HMAC\n6 Shaped Chunks -> Raw Direct Splice"| Gate["WhyTLS Ghost Gate\n(0-Cert-Leak + Anti-Replay)"]
    Dialer -->|"WhyUDP (Native QUIC Multi-Stream)\nWhyBBRv3 + 1320B MSS\nSingle-Pass BLAKE2b-256 (19B Hdr)"| UDPGate["StealthPacketConn\n(100% Silent Drop Probers)"]
    Gate --> Sess["WhyNet Server v3.4\n(Vision Splice + QUIC Native + Datagram)"]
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

	// 1. 代理任意 TCP 連線（WhyUDP WhyBBRv3 原生多流 <-> WhyTLS-Vision 0-RTT 直通）
	hc := &http.Client{
		Transport: &http.Transport{DialContext: d.DialContext},
	}
	_, _ = hc.Get("https://www.cloudflare.com/cdn-cgi/trace")

	// 2. 代理 Full-Cone UDP（RFC 9221 QUIC Datagram，直接對接 sing-box / mihomo）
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

// 將解密後的入站串流（含 WhyUDP 原生流與 WhyTLS-Vision 直通流）交給內核路由引擎：
srv.SetTCPStreamHandler(func(ctx context.Context, stream net.Conn, targetAddr string) {
	myCoreRouter.RouteTCP(ctx, stream, targetAddr)
})
_ = srv.Start()
```

完整 **`sing-box`** / **`mihomo` (Clash.Meta)** 適配器範本與協議規範請參閱：
- **[內核與客戶端接入指南 (`docs/INTEGRATION.md`)](docs/INTEGRATION.md)**
- **[WhyNet v3.4 線格式協議規範 (`docs/PROTOCOL_SPEC.md`)](docs/PROTOCOL_SPEC.md)**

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

# 4. 運行本機多模式雙工吞吐壓測
whynet bench --mb 8
```

---

## 3. 標準分享連結與模式參數 / Share URI & Modes

```text
whynet://<token>@<host>:<tcp_port>?mode=hybrid&insecure=1&pinSHA256=<sha256_hex>[&udpPort=<udp_port>][&sni=<optional_sni>][&up=<mbps>][&down=<mbps>]#<remark>
```

| 參數 | 說明 |
|---|---|
| `mode` | `hybrid`（預設：單主 WhyUDP + 0ms WhyTLS-Vision 互備，低關聯高穩定）<br>`bond`（雙平面聚合：同時分流 WhyUDP + WhyTLS-Vision，適合 TCP/UDP 獨立限速線路）<br>`udp`（純 WhyUDP 優先 + 斷線回退 WhyTLS-Vision）<br>`tls`（純 WhyTLS-Vision 0-RTT 直通）<br>`race`（雙通道冗餘競速，極致抗丟包） |
| `pinSHA256` | 伺服器證書 SHA-256 指紋（零域名下防中間人攻擊） |
| `insecure` | `1`（允許自簽證書並配合 `pinSHA256` 校驗） |
| `udpPort` | 選填；當 TCP 與 UDP 使用不同端口時指定外部 UDP 端口（預設與 TCP 同端口） |
| `sni` | 選填；預設留空即啟用 **WhyTLS 零 SNI 模式** |
| `up` / `down` | 選填；頻寬提示（Mbps，0 = 由 WhyBBRv3 自動探測） |

---

## 4. 進階環境變數調優 / Tuning Environment Variables

WhyNet 會根據系統總記憶體自動選擇標準（`≥2 GiB`）、輕量 VPS（`640 MiB–2 GiB`）或低記憶體 NAT/路由器（`<640 MiB`）設定檔，亦可透過環境變數微調：

```bash
WHYNET_CC=bbr3            # 擁塞控制：bbr3 (預設 WhyBBRv3) | bbr2 (舊版) | cubic | brutal
WHYNET_LOW_MEM=1          # 強制低記憶體設定檔（512MB NAT VPS / OpenWrt 推薦）
WHYNET_SOCKBUF_KB=2048    # 單個 UDP socket 核心收發緩衝（預設 7168 / 低記憶體 2048）
WHYNET_QUIC_STREAM_MB=2   # 初始 QUIC 單流接收窗（預設 8MB / 低記憶體 2MB）
WHYNET_QUIC_CONN_MB=4     # 初始 QUIC 連線接收窗（預設 16MB / 低記憶體 4MB）
WHYNET_REORDER_KB=256     # Legacy mux 單流亂序重排預算（預設 1024 / 低記憶體 256）
WHYNET_OOB=1              # 實驗性啟用 Linux UDP GSO/OOB 批次發包（預設關閉以確保跨系統相容）
```

> 在 1GB AWS/VPS 跑高速下載時，如遇到 `tc -s qdisc` 顯示 `fq` 佇列 `flows_plimit` 丟包，可執行 `tc qdisc replace dev <nic> root fq flow_limit 1000` 進一步提升單連線發包平滑度。

---

## 生態項目 / Ecosystem

- **核心協議與 Go SDK**：[whypuss/whynet](https://github.com/whypuss/whynet)（本倉庫）
- **Linux 一鍵安裝管理腳本（支援 Ubuntu / Debian / Alpine / NAT 機）**：[whypuss/why666](https://github.com/whypuss/why666)
- **全平台客戶端（Android APK / macOS / Windows / OpenWrt）**：[whypuss/nekobox](https://github.com/whypuss/nekobox)

## License

MIT License — see [LICENSE](LICENSE).

# WhyNet (`WhyTLS-Vision` + `WhyUDP`)

> **Protocol Core**: `v4.1.0` · **Go SDK Module**: `v1.4.2`（遵循 Go Module SemVer 規範，`github.com/whypuss/whynet` 維持 `v1.x` 無破壞性導入路徑）

**WhyNet** 是一套從零自研的**雙平面抗審查加密代理協議與可嵌入 Go SDK**，將 **WhyTLS-Vision（零 SNI、幽靈前門零證書洩漏、前 6 塊動態填充後切換零幀頭 Raw Direct Splice）** 與 **WhyUDP（單次 BLAKE2b-256 掩碼偽裝、100% 靜默防探測、0-Extra-RTT 管線化原生 QUIC 多流 + RFC 9221 Datagram）** 整合在 **RTT 感知智慧雙平面調度引擎** 下，原生支援**同端口或獨立端口的 TCP ↔ UDP 雙向毫秒級互備**與雙平面聚合（`mode=bond`）。

**WhyNet** is a dual-plane censorship-resistant proxy protocol and embeddable Go SDK combining **WhyTLS-Vision (Zero-SNI Ghost-TCP with 0-RTT pre-warmed pooling & 6-chunk shaping → zero-framing raw TCP BBR splice)** and **WhyUDP (single-pass BLAKE2b-256 QUIC masking, 100% silent-drop anti-probing, 0-Extra-RTT pipelined native QUIC multi-stream + RFC 9221 Datagrams, and DPLPMTUD 1432B)** under an **RTT-aware Smart Hybrid scheduler** with instant bidirectional **TCP ↔ UDP failover**.

[![Go Reference](https://pkg.go.dev/badge/github.com/whypuss/whynet.svg)](https://pkg.go.dev/github.com/whypuss/whynet)
[![CI](https://github.com/whypuss/whynet/actions/workflows/ci.yml/badge.svg)](https://github.com/whypuss/whynet/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/whypuss/whynet?label=SDK)](https://github.com/whypuss/whynet/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## 核心特性 / Key Features (v4.1.0)

- **零域名、零第三方 SNI 依賴（Zero-Domain & Zero-SNI）**：像 AnyTLS / Hysteria2 一樣裸 IP 一鍵出節點（無需購買域名、不依賴 REALITY 借用第三方網站、無 SNI 黑名單與機房 ASN 撞車風險，完美適配普通 VPS 與 LXC/NAT 小雞）。
- **RTT 感知智慧混合調度（v4.1.0 `mode=hybrid` 預設）**：
  - **低延遲近程鏈路（`minRTT < 65ms`，如區域網 / 港澳台 / 日韓新）**：自動將 **0-RTT `WhyTLS-Vision`（Linux 核心 TCP BBR + 硬體 TSO/GRO + 100% 無幀頭直通）** 提升為主力 TCP 通道，在低延遲環境下吞吐超越用戶態 QUIC 並降低延遲；`WhyUDP` 同步保持活躍，負責 Full-Cone UDP Datagram 與 TCP 受阻時毫秒級容災。
  - **高延遲跨國鏈路（`minRTT >= 65ms`，如跨洲長距離 WAN）**：以 **`WhyUDP`（QUIC + BBR）** 為主力通道，並在非低記憶體主機預熱最多 **4 條** `WhyTLS-Vision` 備援池，當 UDP 遇封鎖或嚴重 QoS 劣化時 0ms 秒切 `WhyTLS-Vision`。
- **WhyUDP v4.0 傳輸與高吞吐引擎**：
  - **RFC 8899 DPLPMTUD 動態擴容（`1252B → 1420B`）**：Initial 握手維持 `1252B`（外層封裝後 `<= 1350B`，不觸發 4G/5G/PPPoE 分片）；進入 1-RTT 後自動探測並收斂至 **`1420B` 內層 QUIC Payload（`1439B` 裸包 / `1447B` FEC 校驗包）**，嚴格貼合 `quic-go` `1452B` 接收緩衝與 `1500B` 以太網 MTU。
  - **0-Extra-RTT Pipelined WhyUDP**：客戶端發出 `TypeHello` 後免等待 `TypeHelloAck` 即刻掛載車道並管線化發起業務流（Server 端嚴格閘控未完成 `verifyHello` 的 early streams），建連首波節省 1 個完整 RTT。
  - **Linux `recvmmsg` 批次收包（v4.0 預設啟用）**：透過 `batchStealthPacketConn` 單次系統呼叫最多批次讀取 **32 個 UDP 封包**（支援 IPv4 與雙棧 `[::]:port`），並自動設定 `IP_PMTUDISC_DO` / `IPV6_PMTUDISC_DO` DF 位元；同時不對外暴露 `SyscallConn()`，防止 `quic-go` 繞過 `StealthPacketConn` 掩碼，可用 `WHYNET_OOB=0` 關閉。
  - **預設 `bbr2` 丟包觀測器 + 自動多檔小 NAT FEC**：預設採用穩健的 QUICHE BBR（`bbr2`）並包裝零分配 `lossObservingCC` 丟包觀測器，乾淨鏈路（`<2%` 丟包）維持 **0% 頻寬稅與 0 探針**；當小 NAT 出現弱網丟包時自動分檔保護（`>=2%` 啟用 `K=10,R=1` 僅 +10% 冗餘、`>=5%` 切 `K=6,R=1`、`>=10%` 切 `K=4,R=2` 抗雙包突發丟包；`>=2.5%` 啟用 `TailDup` 小包護航；`>=35%` 觸發執行期黑洞自癒；可用 `WHYNET_FEC=0` 關閉，或選開 `WHYNET_CC=bbr3` / `WHYNET_ECMP=3`）。
  - **被動觸發型「包長黑洞自癒」**：正常鏈路 **0 掃描包**；僅在 `1252B` QUIC Initial 連續超時或執行期持續高丟包（`>=35%`）時低調探測 3 個加密階梯尺寸（`1220 / 1020 / 720B`），透過 `StealthCtrlMTUHint` 同步安全上限並透明執行次 MTU 認證分片重組。
- **StealthPacketConn 全雪崩隨機 Salt + 單次 BLAKE2b-256 掩碼 & Encrypt-then-MAC**：
  - 每包透過金鑰化 `SplitMix64` 雙射置換產生 64-bit 全雪崩均勻隨機 `salt`（零固定前綴、零線性計數器），單次 **BLAKE2b-256** 計算同時導出長度掩碼 + 22B 頭部掩碼 + 8B MAC；Initial/Handshake 全包掩碼 + 隨機尾填充隱藏 SNI/ALPN/證書，1-RTT 數據包僅遮蔽前 22B 頭部（零雙重加密損耗），未授權 UDP 探測包 **100% 靜默丟棄**。
  - 所有 `0x00` 內部控制/分片/FEC 幀採用全載荷 **Encrypt-then-MAC**（`ctrlPayloadTag`）驗證，並對 `ECMPReq` / `SizeReq` / `MTUHint` / `Frag` 首片強制執行 10 分鐘 `ReplayCache` 防重放，消除 Replay Oracle 與位元翻轉篡改風險。
  - 伺服器端 `stealthPeer` 狀態表設有 `4096` 上限與 **2 分鐘空閒 TTL 自動清理**，避免移動端 NAT 重綁造成記憶體緩慢增長。
- **WhyTLS 長連線熱池復用 + WhyTLS-Vision 記錄拆分 & 零域名 Decoy TLS 防探測**：
  - **裸 IP 零 SNI 合規 TLS 1.3**：無 SNI 時自動移除 `ALPN(h2)` / `ALPS(h2)` / `ECH GREASE`，消除 Chrome 無 SNI 卻帶 `h2`/`ALPS` 的 JA4 矛盾指紋；設定具體 SNI 時保留完整 Chrome uTLS。
  - **預設零域名 Decoy TLS 回落（消除主動探測行為分裂）**：未認證或重放的 TCP ClientHello 預設進入一致的本地 TLS 1.3 握手並回傳標準 `nginx 404` / HTTP/2 `GOAWAY`（亦可設定 `"masquerade": "blackhole"` 啟用 0-byte 幽靈黑洞，或填寫外部站點位址透明轉發）。
  - **小 NAT 長連線 TCP 熱池復用 & Vision 動態記錄拆分**：`tls` 模式或 UDP 受阻時優先復用長壽命多路 `WhyTLS` 連線池（零反覆握手、零 conntrack 消耗、內建 `WhyTLSPadProfile` `SplitFirst` + `ChaffProb`）；`<65ms` 近程或熱池就緒時使用 0-RTT `WhyTLS-Vision`（前 6–10 塊動態拆分填充後切換 100% 無幀頭 Raw Direct Splice），取消開機 4 條靜默 Prewarm 爆發並將閒置心跳放寬至 `30–60s` 隨機抖動。
- **雙向 TCP ↔ UDP 互備 & 雙平面聚合**：
  - 支援 `hybrid`（預設 RTT 智慧調度）、`bond`（雙平面聚合：同時分流 WhyUDP + WhyTLS-Vision）、`udp`、`tls`、`race`（雙通道冗餘競速），並支援 **同端口（TCP+UDP 共用）** 或 **獨立端口（`?udpPort=`）**。
- **小記憶體 NAT / OpenWrt 友好（自適應記憶體保護）**：
  - 自動偵測主機 RAM：`<640 MiB` 啟用低記憶體配置（`2 MiB` UDP 緩衝、`2/4 MiB` QUIC 接收窗、Vision 預熱上限 `1`）；一般主機預設 `16 MiB` UDP 緩衝；`<2 GiB` VPS 自動限制 QUIC 最大接收窗（`16 / 24 MiB`）與 `GOMEMLIMIT`。

---

## WhyNet v4.1 vs Tsubasa 對比 / Protocol Comparison

| 對比維度 | **WhyNet v4.1** | **Tsubasa** |
|---|---|---|
| **傳輸平面與容災** | **雙平面異構引擎**：`WhyUDP (QUIC)` + `WhyTLS-Vision (Chrome uTLS 1.3 TCP BBR)`，支援同端口或分端口、TCP ↔ UDP 毫秒級互備與雙平面聚合（`mode=bond`） | 單一 UDP 協議（無 TCP 回落），營運商封鎖或嚴格限速 UDP 時直接斷連 |
| **低延遲與高吞吐調度** | **RTT 感知智慧調度**：`<65ms` 低延遲鏈路自動優先走 0-RTT `WhyTLS-Vision`（Linux 核心 TCP BBR + TSO/GRO + 零幀頭直通）；`>=65ms` 以 `WhyUDP`（DPLPMTUD `1252→1432B` + Linux `recvmmsg`）為主並保留 Vision 熱備／`bond` 分流 | 依賴單一 UDP 路徑與激進擁塞控制，受限於單路 UDP QoS 令牌桶與用戶態加解密開銷 |
| **擁塞控制策略** | 預設採用穩健的 **`bbr2`（QUICHE BBR）**，低抖動不自震盪；可按需選開 `WHYNET_CC=bbr3`（WhyBBRv3.5）或 `brutal` | 預設啟用激進擁塞控制（Careful Resume / Loss Fate / Policer Guard），無線淺佇列下較吃調參 |
| **冷啟動與建連指紋** | **0-Extra-RTT Pipelined WhyUDP + 0-RTT Vision TCP**：預設 1 條直連（0 前置掃描包），多端口 ECMP 改為 `WHYNET_ECMP=3` 選開 | 建連前主動執行多端口 / 包長探測，首連耗時與行為指紋較顯眼 |
| **抗審查與防重放** | 零域名自簽 + `pinSHA256`、Chrome uTLS + 32B SessionID HMAC 幽靈黑洞 + 6 塊動態填充；WhyUDP `0x00` 控制幀全載荷 **Encrypt-then-MAC + 時間窗防重放** | 側重 UDP 層偽裝與隨機化，缺少 TCP TLS 1.3 備援與雙平面隱蔽切換 |
| **高丟包與黑洞自癒** | 正常線路 **0 額外開銷**；撞黑洞時被動觸發階梯尺寸自癒（`1220 / 1020 / 720B`），高丟包可選開 `WHYNET_FEC=1`（GF(256) Datagram + Packet FEC） | 預設常駐 FEC、Tail-Loss 重傳與路徑探測，極端持續高丟包開箱表現強但常態資源開銷較高 |
| **低配與跨平台生態** | `<640 MiB` 自動低記憶體配置、`stealthPeer` 2 分鐘 TTL 回收；配套 `why666` 一鍵腳本、Go SDK 與 `NekoBox` 全平台客戶端 | 以獨立核心／實驗工具為主，低配 NAT 機自適應與主流客戶端整合較有限 |

---

## 架構圖 / Architecture

```mermaid
flowchart LR
    App["Core / App\n(sing-box, mihomo, NekoBox)"] --> Dialer["whynet.Dialer\n(RTT-Aware Hybrid / Bond / Failover)"]
    Dialer -->|"WhyTLS-Vision (0-RTT Pool, Primary on <65ms)\nChrome uTLS + Zero-SNI + Ghost HMAC\n6 Shaped Chunks -> Raw Direct Splice"| Gate["WhyTLS Ghost Gate\n(0-Cert-Leak + Anti-Replay)"]
    Dialer -->|"WhyUDP (0-Extra-RTT Pipelined QUIC)\nDPLPMTUD 1252->1432B + recvmmsg\nBLAKE2b-256 + Encrypt-then-MAC Ctrl"| UDPGate["StealthPacketConn\n(100% Silent Drop Probers)"]
    Gate --> Sess["WhyNet Server v4.1\n(Vision Splice + QUIC Native + Datagram)"]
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

	// 1. 代理任意 TCP 連線（RTT 智慧調度 WhyTLS-Vision 0-RTT 直通 <-> WhyUDP 原生多流）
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
- **[WhyNet v4.1 線格式協議規範 (`docs/PROTOCOL_SPEC.md`)](docs/PROTOCOL_SPEC.md)**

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
| `mode` | `hybrid`（預設：RTT 感知智慧雙平面 — `<65ms` 優先 0-RTT `WhyTLS-Vision`，`>=65ms` 以 `WhyUDP` 為主並保留 0ms 雙向互備）<br>`bond`（雙平面聚合：同時分流 WhyUDP + WhyTLS-Vision，適合 TCP/UDP 獨立限速線路）<br>`udp`（純 WhyUDP 優先 + 斷線回退 WhyTLS-Vision）<br>`tls`（純 WhyTLS-Vision 0-RTT 直通）<br>`race`（雙通道冗餘競速，極致抗丟包） |
| `pinSHA256` | 伺服器證書 SHA-256 指紋（零域名下防中間人攻擊） |
| `insecure` | `1`（允許自簽證書並配合 `pinSHA256` 校驗） |
| `udpPort` | 選填；當 TCP 與 UDP 使用不同端口時指定外部 UDP 端口（預設與 TCP 同端口） |
| `sni` | 選填；預設留空即啟用 **WhyTLS 零 SNI 模式** |
| `up` / `down` | 選填；頻寬提示（Mbps，0 = 由 BBR 自動探測） |

---

## 4. 進階環境變數調優 / Tuning Environment Variables

WhyNet 會根據系統總記憶體自動選擇標準（`≥2 GiB`）、輕量 VPS（`640 MiB–2 GiB`）或低記憶體 NAT/路由器（`<640 MiB`）設定檔，亦可透過環境變數微調：

```bash
WHYNET_CC=bbr2                 # 擁塞控制：bbr2 (預設 QUICHE BBR) | bbr3 (WhyBBRv3.5) | cubic | brutal
WHYNET_BBR_PROFILE=standard    # bbr2 設定檔：standard | conservative | aggressive
WHYNET_ECMP=3                  # 選開 3 源端口 ECMP 擇優（預設 1 條直連，0 額外探針）
WHYNET_FEC=0                   # 關閉預設自動開啟的自適應 Datagram/Packet FEC（預設 >=2% 丟包自動啟用，<2% 零開銷）
WHYNET_OOB=0                   # 關閉 Linux recvmmsg 批次收包（預設啟用；DF 位元仍保留給 DPLPMTUD）
WHYNET_LOW_MEM=1               # 強制低記憶體設定檔（512MB NAT VPS / OpenWrt 推薦）
WHYNET_SOCKBUF_KB=16384        # 單個 UDP socket 核心收發緩衝（預設 16384 KB / 低記憶體 2048 KB）
WHYNET_QUIC_STREAM_MB=8        # 初始 QUIC 單流接收窗（預設 8MB / 低記憶體 2MB）
WHYNET_QUIC_CONN_MB=16         # 初始 QUIC 連線接收窗（預設 16MB / 低記憶體 4MB）
WHYNET_REORDER_KB=1024         # Legacy mux 單流亂序重排預算（預設 1024 KB / 低記憶體 256 KB）
```

> 在 1GB AWS/VPS 跑高速下載時，如遇到 `tc -s qdisc` 顯示 `fq` 佇列 `flows_plimit` 丟包，可執行 `tc qdisc replace dev <nic> root fq flow_limit 1000` 進一步提升單連線發包平滑度。

---

## 生態項目 / Ecosystem

- **核心協議與 Go SDK**：[whypuss/whynet](https://github.com/whypuss/whynet)（本倉庫）
- **Linux 一鍵安裝管理腳本（支援 Ubuntu / Debian / Alpine / NAT 機）**：[whypuss/why666](https://github.com/whypuss/why666)
- **全平台客戶端（Android APK / macOS / Windows / OpenWrt）**：[whypuss/nekobox](https://github.com/whypuss/nekobox)

## License

MIT License — see [LICENSE](LICENSE).

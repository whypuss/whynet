# WhyNet v4.1 Wire Protocol Specification (`WhyTLS-Vision` + `WhyUDP`)

This document specifies the complete wire format of **WhyNet v4.1**, enabling clean-room implementations in Go, Rust, C/C++, Swift, or Kotlin.

---

## 1. Architectural Overview

WhyNet combines two independent encrypted transport planes sharing the same pre-shared `token` and certificate pin (`pinSHA256`), runnable on either a **single shared port** (TCP `:P` + UDP `:P`) or **separate ports** (TCP `:P1` + UDP `:P2`):

1. **WhyTLS-Vision Plane (TCP — v3.2–v4.1)**:
   - **Zero-SNI by default**: No domain name and no third-party SNI borrowing (eliminates SNI blacklists and ASN-mismatch fingerprints).
   - **Ghost Gate Pre-TLS Authentication**: Embeds an IND-CPA indistinguishable 32-byte anti-replay HMAC inside TLS 1.3 `ClientHello.legacy_session_id`. Unauthorized probes or replayed handshakes hit the **Ghost Blackhole** (0 bytes returned — zero `ServerHello` and zero self-signed certificate exposure).
   - **Chrome uTLS Fingerprint**: Standard Chrome TLS 1.3 cipher suites, GREASE, extensions, and standard ALPN (`http/1.1`), with `server_name` omitted per RFC 6066 when SNI is empty.
   - **0-RTT Vision Direct Splice (`TypeVisionOpenTCP = 0x12`)**: Pre-warmed authenticated TLS 1.3 sockets send `TypeVisionOpenTCP` coalesced with the first shaped payload chunk in one write, pad only the first 6 chunks (anti-TLS-in-TLS), then emit a 4-byte `[0x00, 0x00, 0xFF, 0xFF]` marker to enter **100% raw zero-framing TCP BBR direct splice**.
   - **RTT-Aware Smart Hybrid (`v4.1`)**: In `mode=hybrid`, links with measured `RTT < 65ms` promote pre-warmed `WhyTLS-Vision` (up to 4 pooled lanes on non-low-memory hosts) as primary TCP plane to leverage kernel TCP BBR + hardware TSO/GRO, while keeping `WhyUDP` active for UDP datagrams and instant failover.
   - **Legacy Multiplexed Fallback (`TypeHello = 0x01`)**: Supported on the same listener for session heartbeats, `race` mode duplicate streaming, and backwards compatibility with WhyNet v2 clients.

2. **WhyUDP Plane (QUIC — v3.0–v4.1)**:
   - Wraps the raw UDP socket in **`StealthPacketConn`** (19-byte outer header mimicking QUIC 1-RTT Short Header packets `01xxxxxx`), using **single-pass BLAKE2b-256** (`whynet-v3-udp:` key derivation). On Linux, `batchStealthPacketConn` enables `recvmmsg` batching (up to 32 packets/syscall) and `IP_PMTUDISC_DO` / `IPV6_PMTUDISC_DO` by default (`WHYNET_OOB=0` to disable).
   - **Full Long-Header Masking + Random Tail Padding**: QUIC `Initial` / `Handshake` packets (`firstByte & 0x80 != 0`) are 100% XOR-masked and tail-padded (+16..64B, strictly capped at `MaxStealthUDPPacketSize = 1350` bytes), preventing passive DPI from decrypting RFC 9001 Initial keys.
   - **DPLPMTUD `1252B → 1432B` (`v4.0`)**: Starts with `InitialPacketSize = 1252` (`<= 1350B` outer wire) and discovers up to `MaxInnerQUICPacketSize = 1432` bytes (`MaxOuterUDPPacketSize = 1451B` on wire, fitting both `quic-go`'s `1452B` receive buffer and `1500B` Ethernet MTU).
   - **Zero-Double-Encryption Bulk Path + Encrypt-then-MAC Control Frames**: QUIC 1-RTT data packets (`firstByte & 0x80 == 0`) mask only their first **22 header bytes**; payloads remain single-encrypted by QUIC's native TLS 1.3 AEAD. Internal `0x00` control/frag/FEC datagrams (`StealthCtrlPrefix = 0x00`) use a full-payload keyed BLAKE2b-256 Encrypt-then-MAC (`ctrlPayloadTag`).
   - **100% Silent Drop on Active Probing & Peer Reaper**: Any UDP packet failing the 8-byte MAC or 10-minute `ReplayCache` check (Long-Header `salt` plus `ECMPReq`, `SizeReq`, `MTUHint`, and `Frag` seq=0) is silently discarded before reaching QUIC. Server per-peer states are bounded to `4096` entries with a 2-minute idle TTL reaper.
   - **0-Extra-RTT Pipelined WhyUDP + RFC 9221 Datagrams (`v4.0`)**: Client attaches the UDP lane immediately after sending `TypeHello` on Stream 0 without waiting for `TypeHelloAck`, and opens per-TCP-connection independent QUIC bidirectional streams (`0-RTT` coalesced `NativeOpenTCP`); proxied UDP datagrams (`<= 1150B`) travel unframed over QUIC Datagrams.
   - **Congestion Control & Opt-In Loss Enhancements**: Defaults to proven QUICHE `bbr2` (`ProfileStandard`, or `ProfileConservative` on `<640 MiB` hosts); `WhyBBRv3.5` (`WHYNET_CC=bbr3`), 3-port ECMP racing (`WHYNET_ECMP=3`), and adaptive GF(256) Datagram/Packet FEC (`WHYNET_FEC=1`) remain opt-in for zero clean-link overhead.

---

## 2. Cryptographic Primitives & Time Buckets

- Pre-shared key: UTF-8 string `token`.
- Time bucket: `bucket = floor(unix_utc_seconds / 30)` (64-bit signed integer).
- **Session Auth Digest** (32 bytes, used by `TypeHello` control streams):
  ```text
  AuthDigest = SHA256(token || ":" || lowercase_hex(SessionID[16]) || ":" || decimal_ascii(bucket))
  ```

---

## 3. WhyTLS (TCP) Pre-Handshake Ghost Gate

### 3.1 32-Byte Stealth `legacy_session_id`

Before sending a TLS 1.3 `ClientHello`:
1. Generate 16 cryptographically random bytes `nonce = sid[0..15]`.
2. Derive gate key:
   ```text
   gateKey = SHA256("whynet-v2-tcp-gate:" || token)
   ```
3. Compute 16-byte truncated HMAC:
   ```text
   tag = HMAC-SHA256(key = gateKey, msg = nonce[16] || uint64_be(bucket))[0..15]
   sid[16..31] = tag
   ```
4. Place `sid[0..31]` into `ClientHello.legacy_session_id` (length `32`).

### 3.2 Server Verification & Ghost Blackhole

1. Server peeks the raw initial TLS record (`0x16, 0x03, 0x01..0x03, uint16_be(recLen)`).
2. Verifies `raw[5] == 0x01` (`ClientHello`) and `raw[43] == 32`, extracting `sid = raw[44..76]`.
3. Verifies `sid[16..32]` against `curBucket ± 8` (±4 minutes when virtual UTC clock is calibrated) and checks `sid[0..16]` (`nonce`) against a 10-minute TTL **Replay Cache**.
4. **On failure or replay**: Enter **Ghost Blackhole** — silently drain up to 4 KiB over a randomized `1.5s..5.5s` hold timer and close the TCP socket without writing a single byte.
5. **On success**: Replay the buffered `ClientHello` bytes into the TLS 1.3 server (`ALPN = "http/1.1"`).

---

## 4. WhyUDP (`StealthPacketConn` v3 Turbo) Wire Framing

Derive key once per process using **BLAKE2b-256**:
```text
udpKey = BLAKE2b-256("whynet-v3-udp:" || token)
keystreamBlock(hdrByte, salt[8], totalLen, blockIdx) =
    BLAKE2b-256(udpKey[32] || salt[8] || hdrByte[1] || uint16_be(totalLen) || uint32_be(blockIdx))
```

### 4.1 Outer Packet Layout (`19 + L + padLen` bytes; `<= 1350B` Initial / `<= 1451B` 1-RTT via DPLPMTUD)

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|0|1|  rand(6)  |                    Salt                       |
+-+-+-+-+-+-+-+-+                  (8 bytes)                    +
|                                               +-+-+-+-+-+-+-+-+
|                                               |               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+               +
|                           MAC Tag                             |
+                          (8 bytes)            +-+-+-+-+-+-+-+-+
|                                               |   encLen (2B) |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Masked QUIC Packet (L bytes)                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Optional Random Tail Padding (0..64 bytes)            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- `hdrByte = 0x40 | (salt[0] & 0x3F)` (Fixed Bit = 1, Short Header Bit = 0).
- Single-pass `ks0 = keystreamBlock(hdrByte, salt, totalLen, 0)` derives all 3 fields in **one BLAKE2b-256 call**:
  - `encLen = uint16(L) ^ uint16_be(ks0[0..2])`
  - `headerMask = ks0[2..24]` (22 bytes)
  - `macTag = ks0[24..32]` (8 bytes, placed in outer bytes `9..17`)
- **Masking & Authentication**:
  - If `quicPkt[0] & 0x80 != 0` (QUIC Long Header): XOR bytes `0..min(22,L)` with `ks0[2..24]`, XOR remaining bytes with `keystreamBlock(..., 1..)`, and append `16..64` keystream padding bytes (capped so `totalLen <= MaxStealthUDPPacketSize = 1350` bytes).
  - If `quicPkt[0] == 0x00` (`StealthCtrlPrefix`, internal control/frag/FEC datagram): XOR the entire payload with `ks0[2..24]` + `keystreamBlock(..., 1..)`, and overwrite `macTag` with the 8-byte full-payload Encrypt-then-MAC `BLAKE2b-256(key, 'C' || hdrByte || salt[8] || uint16_be(totalLen) || uint16_be(encLen) || maskedPayload)[0..8]`.
  - If `quicPkt[0] & 0x80 == 0` (QUIC 1-RTT Short Header): XOR only bytes `0..min(22,L)` with `ks0[2..24]`; `padLen = 0`.
- **Server Verification**: Any datagram failing constant-time `macTag` check, length bounds check, or 10-minute `ReplayCache` check (Long-Header `salt`, `StealthCtrlECMPReq`, `StealthCtrlSizeReq`, `StealthCtrlMTUHint`, and `StealthCtrlFrag` seq=0) is **silently dropped**.

---

## 5. WhyUDP Native QUIC Multi-Stream & Datagram Framing

After opening QUIC (`ALPN = "h3"`, `InitialPacketSize = 1252` with DPLPMTUD up to `1432B` inner / `1451B` outer, `EnableDatagrams = true`):

1. **Control Stream (Stream #0 — Pipelined 0-Extra-RTT)**: Client opens Stream 0 and writes a padded `TypeHello` (`0x01`) frame (with `FlagDatagramFEC | FlagPacketFEC` enabled when `WHYNET_FEC=1` or `WHYNET_CC=bbr3`), then attaches the UDP lane immediately without blocking on `TypeHelloAck`. Server accepts streams into a bounded early queue until Stream 0 arrives and `verifyHello` succeeds, applies the configured CC, replies with a padded `TypeHelloAck` (`0x02`), and then dispatches any pipelined proxy streams.
2. **Proxied TCP Streams (Independent Bidirectional QUIC Streams — 0-RTT)**:
   - Client opens a fresh QUIC stream per TCP connection and coalesces `NativeOpenTCP` + initial application bytes in a single write:
     ```text
     [1B magic = 0x57 ('W')] [EncodedAddr (SOCKS5 format)] [2B padLen] [padLen random bytes] [raw TCP stream bytes...]
     ```
   - Server dials target and coalesces `NativeOpenAck` + first response bytes (`WriteNativeOpenAckWithData`):
     - On success: `[1B status = 0x00] [2B padLen] [padLen random bytes] [raw TCP response bytes...]`
     - On error: `[1B status = 0x01] [2B msgLen] [utf8_err_msg]`
   - After the open header/ack, the QUIC stream carries **100% raw unframed bytes** with zero framing overhead.
3. **Proxied UDP Relay (RFC 9221 QUIC Datagrams)**:
   - Datagrams `<= 1150` bytes are sent directly over QUIC Datagrams as:
     ```text
     [4B assocID (uint32_be)] [EncodedAddr] [UDP payload bytes]
     ```
   - Larger datagrams or fallback lanes use `TypeUDPData` (`0x0A`) frames on the control stream.

---

## 6. WhyTLS-Vision 0-RTT Direct Splice (`TypeVisionOpenTCP = 0x12`)

After passing the WhyTLS Ghost Gate and completing TLS 1.3 handshake, the server reads the first v2 frame header:
- If `Type == 0x01` (`TypeHello`): attaches the connection to the multiplexed WhyTLS pool.
- If `Type == 0x12` (`TypeVisionOpenTCP`): enters **WhyTLS-Vision 1-to-1 Direct Splice**:

1. **0-RTT Open Frame**:
   - Standard 15-byte v2 frame (`Version=0x02, Type=0x12, Flags=FlagHighPrio|FlagPadded, StreamID=0, Seq=0`) carrying padded `EncodedAddr` (`32..128` bytes random pad).
   - Client coalesces this open frame and the first shaped data chunk into **one TLS write** (0-RTT).
2. **Shaped Handshake Phase (First `VisionStopFrames = 6` Writes per Direction)**:
   - Each write is split to `<= 15800` bytes (fitting cleanly within a single 16,384B TLS 1.3 record) and framed as:
     ```text
     [2B dataLen (uint16_be)] [2B padLen (uint16_be)] [data[dataLen]] [randomPad[padLen]]
     ```
   - Chunks with `32 <= dataLen <= 6144` receive `32..224` bytes of random padding to flatten inner TLS ClientHello/ServerHello/Certificate length signatures.
3. **Zero-Framing Raw Splice Transition**:
   - Immediately after chunk #6, the sender appends the 4-byte sentinel `[0x00, 0x00, 0xFF, 0xFF]` (`dataLen = 0, padLen = 0xFFFF`).
   - Both endpoints switch that direction to **100% raw unframed TLS 1.3 I/O** (`64 KiB` pooled `io.CopyBuffer`) for full TCP BBR line rate.

---

## 7. Congestion Control Profiles (`bbr2` Default & Opt-In `WhyBBRv3.5`)

Since `v3.8.2` / `v4.0`, WhyUDP defaults to proven QUICHE `bbr2` (`ProfileStandard`, or `ProfileConservative` on `<640 MiB` low-memory hosts) with `InitialPacketSize = 1252` + DPLPMTUD up to `1432B` (`1451B` outer). Opt in to `WhyBBRv3.5` via `WHYNET_CC=bbr3` (`pkg/transport/whybbr`, `ProfileWhyNet`):

| Parameter | Value (`WHYNET_CC=bbr3`) | Purpose |
|---|---|---|
| `InitialPacketSize` / Max 1-RTT | `1252 B` → `1432 B` (`1451 B` wire) | Safe Initial handshake + DPLPMTUD Ethernet MTU convergence |
| `initialCongestionWindow` | `32` packets (~42 KB) | Fast start without triggering ISP token-bucket burst drops |
| `highGain` / `highCwndGain` | `2.77` / `1.85` | Quick Startup ramp without saturating shallow buffers |
| `drainGain` | `0.75` | Smooth post-Startup drain (replaces harsh `0.35×` cliff) |
| `ProbeBW` pacing cycle | 16-RTT `{1.15, 0.90, 1.0×14}` | Eliminates 8-RTT `{1.25, 0.75}` 1.04s sawtooth |
| `congestionWindowGain` | `1.35` + `0.15` ACK-height cap | Hard `1.50×BDP` inflight ceiling for shallow 5G queues |
| `ProbeRTT` | Every `15s`, `150ms`, `max(0.5×BDP, 4 MSS)` | Eliminates 10s 4-packet (`0 Mbps`) stalls |
| Wireless micro-loss immunity | Ignore isolated `<= 2 MSS` loss | Prevents random 5G wireless drops from throttling steady throughput |

---

## 8. Multiplexed Control Frame Format (`v2`)

Used by `TypeHello`, `TypeHelloAck`, `TypePing`/`TypePong` heartbeats, `mode=race` duplicate racing, and legacy WhyTLS streams:

```text
+---------+---------+---------+------------+------------+---------------+------------------+
| Version |  Type   |  Flags  |  StreamID  |    Seq     |    Length     |     Payload      |
| 1 byte  | 1 byte  | 1 byte  |  4 bytes   |  4 bytes   |   4 bytes     |  Length bytes    |
+---------+---------+---------+------------+------------+---------------+------------------+
```

- `Version`: `0x02` (`0x01` accepted for backwards compatibility).
- `Type`:
  - `0x01` `HELLO` — 65-byte `HelloPayload`: `SessionID[16] || int64_be(TimeBucket) || AuthDigest[32] || Mode(1) || uint32_be(UpMbps) || uint32_be(DownMbps)`
  - `0x02` `HELLO_ACK` — `0x00` on success
  - `0x03` `OPEN_TCP` — SOCKS5-encoded target address (`0x01` IPv4+port, `0x03` len+domain+port, `0x04` IPv6+port)
  - `0x04` `OPEN_ACK` — `0x00` on success, `0x01 || utf8_err` on failure
  - `0x05` `DATA` — ordered stream chunk (`Seq = 1, 2, 3, ...`)
  - `0x06` `FIN` — clean half-close carrying final `Seq`
  - `0x07` `RST` — abrupt stream abort
  - `0x08` `PING` — 8-byte `uint64_be(unix_nano)`
  - `0x09` `PONG` — echoes `PING` payload
  - `0x0A` `UDP_DATA` — `uint32_be(AssocID) || EncodedAddr || DatagramBytes`
  - `0x0B` `PAD` — decoy chaff frame (silently discarded)
  - `0x12` `VISION_OPEN_TCP` — 0-RTT WhyTLS-Vision direct splice open frame (Section 6)
- `Flags`:
  - `0x01` `FlagDup` — redundant duplicate frame (`race` mode)
  - `0x02` `FlagHighPrio` — control/latency-sensitive frame
  - `0x04` `FlagEOF` — stream EOF marker
  - `0x08` `FlagPadded` — payload layout is `uint16_be(padLen) || realPayload || randomPad[padLen]`

---

## 9. Standardized Share URI Format

```text
whynet://<token>@<host>:<tcp_port>?mode=hybrid&insecure=1&pinSHA256=<hex64>[&udpPort=<udp_port>][&sni=<optional_sni>][&up=<mbps>][&down=<mbps>]#<remark>
```

Supported `mode` values: `hybrid` (default), `bond`, `udp`, `tls`, `race`.

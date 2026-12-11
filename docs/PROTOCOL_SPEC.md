# WhyNet v2.1 Wire Protocol Specification (`WhyTLS` + `Stealth-UDP`)

This document specifies the complete wire format of **WhyNet v2.1**, enabling clean-room implementations in Go, Rust, C/C++, Swift, or Kotlin.

---

## 1. Architectural Overview

WhyNet binds two independent encrypted transport planes under a single 16-byte **`SessionID`**:

1. **WhyTLS Plane (TCP)**:
   - **Zero-SNI by default**: No domain name and no third-party SNI borrowing (eliminates SNI blacklists and ASN-mismatch fingerprints).
   - **Ghost Gate Pre-TLS Authentication**: Embeds an IND-CPA indistinguishable 32-byte anti-replay HMAC inside TLS 1.3 `ClientHello.legacy_session_id`. Unauthorized probes or replayed handshakes hit the **Ghost Blackhole** (0 bytes returned — zero `ServerHello` and zero self-signed certificate exposure).
   - **Chrome uTLS Fingerprint**: Standard Chrome TLS 1.3 cipher suites, GREASE, extensions, and standard ALPN (`h2`, `http/1.1`), with `server_name` omitted per RFC 6066 when SNI is empty.
   - **Zero-Extra-RTT Pipelined Handshake**: Immediately sends a padded binary `TypeHello` frame inside TLS 1.3 and pipelines `TypeOpenTCP` without waiting for an HTTP Upgrade round-trip.
   - **Dynamic 1–4 Parallel Connection Pool**: Multiple WhyTLS TCP connections attach to the same `SessionID`, eliminating single-TCP Head-of-Line (HoL) blocking.

2. **Stealth-UDP Plane (QUIC)**:
   - Wraps the raw UDP socket in **`StealthPacketConn`** (19-byte outer header mimicking QUIC 1-RTT Short Header packets `01xxxxxx`).
   - **Full Long-Header Masking + Random Tail Padding**: QUIC `Initial` / `Handshake` packets (`firstByte & 0x80 != 0`) are 100% XOR-masked and padded (+16..64B), preventing passive DPI from decrypting RFC 9001 Initial keys to inspect SNI, ALPN, or certificates.
   - **Zero-Double-Encryption Bulk Path**: QUIC 1-RTT data packets (`firstByte & 0x80 == 0`) mask only their first 30 header bytes; payloads remain single-encrypted by QUIC's native TLS 1.3 AEAD.
   - **100% Silent Drop on Active Probing**: Any UDP packet failing the 8-byte per-packet MAC or Long-Header replay cache is silently discarded before reaching QUIC.

Both planes can share the **same port number** (TCP `:P` + UDP `:P`) or run on **separate ports** (TCP `:P1` + UDP `:P2`).

---

## 2. Cryptographic Primitives & Time Buckets

- Pre-shared key: UTF-8 string `token`.
- Time bucket: `bucket = floor(unix_utc_seconds / 30)` (64-bit signed integer).
- **Session Auth Digest** (32 bytes):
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

1. Server reads the raw initial TLS record (`0x16, 0x03, 0x01..0x03, uint16_be(recLen)`).
2. Verifies `raw[5] == 0x01` (`ClientHello`) and `raw[43] == 32`, extracting `sid = raw[44..76]`.
3. Verifies `sid[16..32]` against `curBucket ± 6` (±3 minutes when virtual UTC clock is calibrated) and checks `sid[0..16]` (`nonce`) against a 10-minute TTL **Replay Cache**.
4. **On failure or replay**: Enter **Ghost Blackhole** — silently drain up to 4 KiB over a randomized `1.5s..5.5s` hold timer and close the TCP socket without writing a single byte.
5. **On success**: Replay the buffered `ClientHello` bytes into the TLS 1.3 server (`ALPN = "http/1.1"`).

---

## 4. Stealth-UDP (`StealthPacketConn`) Wire Framing

Derive key once per process:
```text
udpKey = SHA256("whynet-v2-udp-v1:" || token)
keystreamBlock(salt[8], idx) = SHA256(udpKey[32] || salt[8] || uint32_be(idx))
```

### 4.1 Outer Packet Layout (`19 + L + padLen` bytes)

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
- `ks0 = keystreamBlock(salt, 0)`.
- `encLen = uint16(L) ^ uint16_be(ks0[0..2])`.
- **Masking**:
  - If `quicPkt[0] & 0x80 != 0` (QUIC Long Header): XOR bytes `0..min(30,L)` with `ks0[2..32]`, XOR remaining bytes with `keystreamBlock(salt, 1..)`, and append `16..64` keystream padding bytes (capped so outer datagram `<= 1320` bytes).
  - If `quicPkt[0] & 0x80 == 0` (QUIC 1-RTT Short Header): XOR only bytes `0..min(30,L)` with `ks0[2..32]`; `padLen = 0`.
- **MAC Tag** (8 bytes):
  ```text
  tag = SHA256(udpKey[32] || 'M' || hdrByte || salt[8] || uint16_be(encLen) || uint16_be(totalLen) || maskedPayload[0..min(48,L)])[0..8]
  ```
- **Server Verification**: Any datagram failing `tag` check or Long-Header `salt` Replay Cache check is **silently dropped**.

---

## 5. Inner Multiplexed Frame Format (v2)

Both WhyTLS streams and the primary QUIC control/data stream exchange 15-byte big-endian frames:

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
  - `0x06` `FIN` — clean half-close carrying final `Seq` (`EOF` delivered once all `< Seq` chunks are read)
  - `0x07` `RST` — abrupt stream abort
  - `0x08` `PING` — 8-byte `uint64_be(unix_nano)`
  - `0x09` `PONG` — echoes `PING` payload
  - `0x0A` `UDP_DATA` — `uint32_be(AssocID) || EncodedAddr || DatagramBytes` (also sent unframed over RFC 9221 QUIC Datagrams when `<= 1150` bytes)
  - `0x0B` `PAD` — decoy chaff frame (silently discarded by receiver)
- `Flags`:
  - `0x01` `FlagDup` — redundant duplicate frame (`race` mode)
  - `0x02` `FlagHighPrio` — control/latency-sensitive frame
  - `0x04` `FlagEOF` — stream EOF marker
  - `0x08` `FlagPadded` — payload layout is `uint16_be(padLen) || realPayload || randomPad[padLen]`

---

## 6. Per-Session Dynamic Anti-TLS-in-TLS Padding Curve

Seeded deterministically per session:
```text
seed = SHA256("whytls-pad-curve:" || token || ":" || SessionID[16])
StopFrames = 6 + (seed[0] % 5)          // 6..10 initial frames
MinPad     = 48 + (seed[1] % 80)        // 48..127 bytes
MaxPad     = MinPad + 160 + (seed[2] % 240)
SplitFirst = (seed[3] & 1) == 1
ChaffProb  = 15 + (seed[4] % 26)        // 15%..40%
```

- Only frames `0 .. StopFrames-1` (within handshake payload range `80..2048` bytes) are padded/split.
- All subsequent bulk frames (`>= StopFrames`) carry **0 bytes of padding** (`FlagPadded = 0`, up to `32 KiB` per frame) for maximum wire throughput and minimal mobile CPU usage.

---

## 7. Standardized Share URI Format

```text
whynet://<token>@<host>:<tcp_port>?mode=hybrid&insecure=1&pinSHA256=<hex64>[&udpPort=<udp_port>][&sni=<optional_sni>][&up=<mbps>][&down=<mbps>]#<remark>
```

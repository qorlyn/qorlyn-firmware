# Status

Current status of the Qorlyn firmware, verified on actual hardware.
Last update: 10/10/2026.

## Test hardware

- 2× Heltec LoRa 32 V3.2 (ESP32-S3 + SX1262 + SSD1306)
- Power supply: USB (external charger recommended to avoid brownouts)
- Toolchain: Arduino IDE 2.x, ESP32 core 3.x

## Summary

| Area | Status |
|---|---|
| Compilation | ✅ Working |
| Clean boot (no WDT, no crash) | ✅ Working |
| SX1262 LoRa radio | ✅ Working |
| SSD1306 OLED | ✅ Working |
| WiFi AP + Web UI | ✅ Working |
| WiFi STA discovery | ⚠️ Asynchronous scan implemented, hardware verification pending |
| BLE peripheral | ✅ Working |
| BLE central | ✅ Working |
| Kyber-512 handshake | ✅ Working |
| AES-256-GCM encrypted chat | ✅ Working |
| X25519 pk exchange | ✅ Working |
| Encrypted SOS | ⚠️ Fixed, needs re-testing |
| Onion loopback | ⚠️ Fixed, needs re-testing |
| Onion multi-hop (3+) | ❌ Not tested |
| Deep sleep | ❌ Not tested |
| 24h stability | ❌ Not tested | ## What works (verified on hardware)

### Initialization
- Clean boot on both boards
- LoRa radio initialized and receiving
- Kyber-512 keypair generated
- X25519 keypair generated
- WiFi AP active with SSID `QORLYN-XXXXXXXX`
- Web UI accessible at the node's AP address. Current builds report the address at boot and via `W`.
- BLE peripheral advertising
- BLE central connected to peer

### Kyber-512 handshake via BLE
- 7 public key frames transmitted and received correctly
- 6 ciphertext frames transmitted and received correctly
- Peer state machine transitions correctly
- `manual` policy requires explicit approval
- X25519 public key exchanged in both directions

### Encrypted chat
- Message encrypted with AES-256-GCM
- AAD binds ciphertext to the header
- Successful decryption on the receiving end
- No plaintext warning when session is active

### Peer management
- Peer list showing status, protocol, and X25519 status
- Persistent blocklist and whitelist
- Policy toggle (`M`)
- Forget peer (`F`)
- Block peer (`X`)
- Full reset (`Z`)

## What needs hardware verification

### WiFi STA discovery
The main task starts a bounded passive scan on channel 1 and continues its normal work while scanning and associating. On expiry it cleans up the STA attempt and retries later. AP and BLE stay enabled in the firmware. Hardware verification of AP responsiveness, association and recovery is pending.

### BLE + WiFi coexistence
BLE central and WiFi STA share the ESP32-S3's 2.4 GHz radio. Previous bench tests observed STA disconnects during BLE activity. Check concurrent operation and recovery on the current build using the procedure below.

### Multi-hop onion routing
Never tested. Requires 3+ boards with pre-established Kyber sessions between all pairs along the path.

### Deep sleep
The `enterSleep()` code is present but untested following recent fixes.

### Long-term stability
All tests were short (minutes). No continuous 24-hour test has been performed.

## Tests performed

| # | Test | Outcome |
|---|---|---|
| 1 | Clean boot on 2 boards | ✅ |
| 2 | LoRa + Kyber + X25519 initialization | ✅ |
| 3 | WiFi AP + Web UI | ✅ |
| 4 | BLE peripheral + central | ✅ |
| 5 | Mutual detection via BLE | ✅ |
| 6 | Kyber-512 handshake (7 PK frames + 6 CT frames) | ✅ |
| 7 | X25519 PK exchange | ✅ |
| 8 | End-to-end encrypted chat | ✅ |
| 9 | Peer list (`p`) | ✅ |
| 10 | Encrypted SOS | ⚠️ Fixed, needs re-testing |
| 11 | Onion loopback | ⚠️ Fixed, needs re-testing |
| 12 | WiFi STA discovery with AP, BLE and LoRa active | ⚠️ Hardware test pending |
| 13 | Multi-hop onion | ❌ Untested |
| 14 | Deep sleep | ❌ Untested |

## Known issues (open)

| # | Issue | Severity | Proposed fix |
|---|---|---|---|
| 1 | STA disconnects observed during BLE activity on earlier builds | High | Verify coexistence and reconnect behavior on the current build |
| 2 | Synchronous WiFi scan previously overflowed the task stack | Medium | Measure stack high-water marks with asynchronous discovery |
| 3 | `lastSeenProto` can be stale | Low | Periodic reset (already implemented, untested) |
| 4 | Fragile BLE election | Low | More robust logic with tie-breaker |
| 5 | Brownout with PC USB | Medium | External charger |

## Resolved issues

| # | Issue | Fix |
|---|---|---|
| 1 | WDT reset loop | OLED_PWR from GPIO 32 to 36 |
| 2 | `assert tcp_alloc` | WiFi in pure AP mode |
| 3 | Missing `mbedtls_md5_starts_ret` | Replaced with `mbedtls_md5_starts` |
| 4 | AsyncTCP crash | ESP32Async fork ≥ 3.3.3 |
| 5 | loopTask stack overflow | `mainTask` 16 KB |
| 6 | Unreliable multi-frame handshake | Multi-proto broadcast |
| 7 | ACK on wrong proto | `sendAckBitmap` via `g_lastRxProto` |
| 8 | nimble_host stack overflow | `bleRxQueue` + mainTask queue |
| 9 | Plaintext SOS | Pass `&empty` instead of `nullptr` |
| 10 | Onion self-loop | Skip check for `path[i]==myID` |
| 11 | SOS not on OLED | Warning on serial only |

## WiFi STA coexistence bench check

1. Flash the same commit on two Heltec LoRa 32 V3.2 boards, attach the 868 MHz antennas, and record both serial consoles at 115200 baud. Label the higher-ID board A and the lower-ID board B. On each, use `W` to record the AP address and transport state. Connect a browser to A's AP and repeatedly load the Web UI during scanning, association and recovery. Record any stalled requests or disconnects and their duration.
2. Leave BLE scanning enabled. Capture BLE connection logs and the selected WiFi peer, RSSI, channel, and STA address. Expect A to associate with a lower-ID peer on channel 1. With more than one eligible peer, compare the selected RSSI with the other candidates. Record at least one actual BLE receive and one LoRa receive during the run from the transport shown in the receiver logs. A BLE connection or a `LoRa:1` readiness flag alone does not establish packet delivery. When testing WiFi payload delivery, capture an actual `[RX] WiFi` line separately from association.
3. Remove B's AP during an established STA session, then restore it. Record the loss, backoff, new scan and reassociation on A while keeping the browser connected to A. To keep an independent BLE link active through the outage, use a third board with an ID above A, or disable only B's AP in a bench build. Check that AP access and LoRa traffic recover or continue throughout the exercise.
4. Use `W` and the STA association log to capture the main task stack high-water mark in bytes. In a bench build, log `uxTaskGetStackHighWaterMark(nullptr)` from `radioTask` and `bleCentralScanTask` at a low rate. Sample before discovery and during scanning, association, BLE traffic, web requests and reconnects. Record the lowest free-stack value for each task. Attach timestamped serial logs, observed AP and STA addresses, Web UI timing, board revisions and the firmware commit. Hardware results remain pending.

## Serial commands

Connection: 115200 baud, line ending `NL and CR`.

| Command | Effect |
|---|---|
| `H <id>` | Kyber handshake to id |
| `a` / `r` | Accept / reject first pending |
| `A` | List pending-in |
| `C <id> <msg>` | Encrypted chat |
| `S <id>` | Medical SOS |
| `B <msg>` | Broadcast | | `O <id> <hops> <msg>` | Onion routing |
| `M` | Toggle policy |
| `p` / `P` | Peer List / Policy |
| `W` | Transport state, AP Web UI address and main stack high-water mark |
| `i` | Interference info |
| `F <id>` | Forget peer |
| `X <id>` | Block peers |
| `Z` | Reset peers and pending |
| `Y` | Toggle BLE central scan |
| `R` | Re-init LoRa radio |
| `h` | Hello broadcast |
| `k` / `x` | Kyber / X25519 keypair |
| `?` | Help |

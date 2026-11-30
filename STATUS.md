# Status

Current firmware status, including prior hardware results and checks still pending.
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
| WiFi AP + Web UI | ✅ Earlier bench result |
| Per-device AP and Web credentials | ⚠️ Hardware verification pending |
| WiFi STA discovery | ⚠️ Asynchronous scan implemented, hardware verification pending |
| BLE peripheral | ✅ Working |
| BLE central | ✅ Working |
| Signed Kyber-512 handshake | ⚠️ Implemented, hardware verification pending |
| AES-256-GCM encrypted chat | ✅ Earlier bench result, authenticated flow pending |
| Signed X25519 routing key exchange | ⚠️ Implemented, hardware verification pending |
| Encrypted SOS and 10-second OLED alert | ⚠️ Hardware verification pending |
| Onion loopback | ⚠️ Fixed, needs re-testing |
| Onion multi-hop (3+) | ❌ Not tested |
| Deep sleep and RTC recovery | ⚠️ Hardware verification pending |
| 24h stability | ❌ Not tested |

## Earlier hardware results

### Initialization
- Clean boot on both boards
- LoRa radio initialized and receiving
- Kyber-512 keypair generated
- X25519 keypair generated
- WiFi AP active with SSID `QORLYN-XXXXXXXX`
- Web UI accessible at the node's AP address. Current builds report the address at boot and via `W`.
- BLE peripheral advertising
- BLE central connected to peer

### Earlier unsigned Kyber-512 handshake via BLE
- 7 public key frames transmitted and received correctly
- 6 ciphertext frames transmitted and received correctly
- Peer state machine transitions correctly
- `manual` policy requires explicit approval
- X25519 public key exchanged in both directions

### Earlier encrypted chat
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
- Clear session and pending tables (`Z`)

## What needs hardware verification

### WiFi STA discovery
The main task starts a bounded passive scan on channel 1 and continues its normal work while scanning and associating. On expiry it cleans up the STA attempt and retries later. AP and BLE stay enabled in the firmware. Hardware verification of AP responsiveness, association and recovery is pending.

### BLE + WiFi coexistence
BLE central and WiFi STA share the ESP32-S3's 2.4 GHz radio. Previous bench tests observed STA disconnects during BLE activity. Check concurrent operation and recovery on the current build using the procedure below.

### Multi-hop onion routing
Never tested. Requires 3+ boards with pre-established Kyber sessions between all pairs along the path.

### Deep sleep
Deep sleep and RTC recovery await the [Heltec hardware acceptance run](docs/DEEP_SLEEP_TEST_PLAN.md).

### Long-term stability
All tests were short (minutes). No continuous 24-hour test has been performed.

## Authenticated handshake bench check

Flash the same authenticated-handshake firmware on two Heltec LoRa 32 V3.2 boards. Save the commit and timestamped serial logs from both. Record full public fingerprints and the observed transport for each run.

1. Start with no pins. Try first contact under each acceptance policy, including a receiver with the remote node ID already whitelisted. Verify both peers require explicit fingerprint enrollment and that a mismatched fingerprint cannot create a pin.
2. Follow the [enrollment procedure](SECURITY.md#peer-identity-and-enrollment). Verify both peers establish an encrypted session and exchange the signed X25519 routing keys. Reboot both devices and re-establish the session with the same identities. Verify the pins persist and observe the expected known-peer approval behavior for the selected policy.
3. In a bench fixture, replace one test identity while keeping its node ID. Test both handshake roles. Verify the other device refuses the changed key until its operator explicitly removes the pin and enrolls the independently checked replacement fingerprint.
4. Try a corrupted signed fixture and a peer running the earlier unsigned protocol. Verify that the handshake creates neither a pin nor a session. Record any mixed-version result separately from compatible firmware.

Physical handshake exchange, transport and NVS persistence remain unverified on this build.

## Tests performed

| # | Test | Outcome |
|---|---|---|
| 1 | Clean boot on 2 boards | ✅ |
| 2 | LoRa + Kyber + X25519 initialization | ✅ |
| 3 | WiFi AP + Web UI | ✅ |
| 4 | BLE peripheral + central | ✅ |
| 5 | Mutual detection via BLE | ✅ |
| 6 | Earlier unsigned Kyber-512 handshake (7 PK frames + 6 CT frames) | ✅ |
| | Signed Kyber-512 handshake and peer enrollment | ⚠️ Hardware test pending |
| 7 | Earlier X25519 PK exchange | ✅ |
| 8 | Earlier end-to-end encrypted chat | ✅ |
| 9 | Peer list (`p`) | ✅ |
| 10 | Encrypted SOS and 10-second OLED alert | ⚠️ Hardware verification pending |
| 11 | Onion loopback | ⚠️ Hardware retest pending |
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
| 11 | Routine redraws could hide a received SOS | Priority OLED alert with a 10-second hold |

## OLED SOS bench check

Use two boards with an established session. Start a continuous recording of the receiver OLED and note the send time in both serial logs. Send `S <receiver_id>` from the sender. Expect `SOS` and `SOS MEDICO` as soon as the receiver handles the alert, followed by at least 10 seconds of visibility even while other traffic arrives.

During the hold, send ordinary chat and keep recording through the return to `READY` or `PENDING`. Send a second SOS before the first hold ends and verify the 10 seconds start again from the latest alert. Repeat with a terminal onion SOS addressed to the receiver using a bench build that calls the onion send helper with `MSG_SOS_MEDIC`. The standard onion chat action sends chat. Expect `SOS (onion)` with the same priority, duration and return to normal status.

Record the firmware commit, board revisions, receive transport, alert and restoration times, and the video and serial logs. Physical OLED confirmation is pending.

## WiFi STA coexistence bench check

1. Flash the same commit on two Heltec LoRa 32 V3.2 boards, attach the 868 MHz antennas, and record both serial consoles at 115200 baud. Label the higher-ID board A and the lower-ID board B. Pause serial capture before reading B's AP password with `CREDENTIALS` and entering `STA-TRUST <B_ID> <peer_ap_password>` on A. Reboot A to activate the peer credential and resume capture. On each board, use `W` to record the AP address and transport state. Connect a browser to A's AP and repeatedly load the Web UI during scanning, association and recovery. Record any stalled requests or disconnects and their duration.
2. Leave BLE scanning enabled. Capture BLE connection logs and the selected WiFi peer, RSSI, channel, and STA address. Expect A to associate with a lower-ID peer on channel 1. With more than one eligible peer, compare the selected RSSI with the other candidates. Record at least one actual BLE receive and one LoRa receive during the run from the transport shown in the receiver logs. A BLE connection or a `LoRa:1` readiness flag alone does not establish packet delivery. When testing WiFi payload delivery, capture an actual `[RX] WiFi` line separately from association.
3. Remove B's AP during an established STA session, then restore it. Record the loss, backoff, new scan and reassociation on A while keeping the browser connected to A. To keep an independent BLE link active through the outage, use a third board with an ID above A, or disable only B's AP in a bench build. Check that AP access and LoRa traffic recover or continue throughout the exercise.
4. Use `W` and the STA association log to capture the main task stack high-water mark in bytes. In a bench build, log `uxTaskGetStackHighWaterMark(nullptr)` from `radioTask` and `bleCentralScanTask` at a low rate. Sample before discovery and during scanning, association, BLE traffic, web requests and reconnects. Record the lowest free-stack value for each task. Attach timestamped serial logs, observed AP and STA addresses, Web UI timing, board revisions and the firmware commit. Hardware results remain pending.

## Per-device credential bench check

Flash the same commit on two boards and use the [local setup and recovery procedure](SECURITY.md#local-credential-setup-and-recovery). Record outcomes and timestamps only. Pause serial capture while reading or entering any password, and redact all passwords and CSRF tokens from logs, screenshots and reports.

| Check | Expected result |
| --- | --- |
| First boot on two devices | Each board provides two distinct passwords. The AP and Web password on one board differ from the corresponding values on the other. Only the current AP password joins its network and only the current Web password signs in. |
| Warm reboot, then rotation and reboot | A normal reboot preserves the pair. Local rotation activates a new pair on the next boot. Both old passwords are refused and the new pair persists across another reboot. |
| Local credential reset | After reboot, a fresh pair works and previously saved STA peer credentials are gone. Reprovision the peer's AP password and verify discovery and association resume. |
| Web actions | A normal authenticated UI action succeeds; an unauthenticated request, a GET to a mutation route, and a POST with an absent or invalid token leave the state unchanged. A token from an earlier boot is rejected. Verify the resulting state separately from the HTTP response. |
| Unavailable credential storage | In a disposable bench fixture, a failed credential read or write leaves the access point and Web UI unavailable. Verify that previously configured credentials are retained if a staged rotation cannot be persisted. |

Physical provisioning, browser session behavior and flash persistence remain pending on this build.

## Serial commands

See [Direct chat and SOS regression checks](docs/DIRECT_MESSAGE_TESTS.md) for the two-board fixture and expected results.

Connection: 115200 baud, line ending `NL and CR`.

| Command | Effect |
|---|---|
| `H <id>` | Start authenticated Kyber handshake |
| `IDENTITY` | Show this device's signing-key fingerprint |
| `TRUST <id> <fingerprint>` | Enroll the pending signing key after independent comparison |
| `UNTRUST <id>` | Remove a persisted peer pin before deliberate re-enrollment |
| `a` / `r` | Approve a pending request with a matching pin / cancel the first pending exchange |
| `A` | List pending fingerprints |
| `C <id> <msg>` | Direct encrypted chat, up to 100 bytes of text |
| `S <id>` | Direct encrypted medical SOS |
| `EMERGENCY-PLAINTEXT CHAT <id> <msg>` | Explicitly send direct chat in the clear |
| `EMERGENCY-PLAINTEXT SOS <id>` | Explicitly send direct medical SOS in the clear |
| `B <msg>` | Public broadcast chat |
| `O <id> <hops> <msg>` | Onion routing |
| `M` | Toggle policy |
| `p` / `P` | Peer List / Policy |
| `CREDENTIALS` | Locally show the active AP and Web passwords |
| `ROTATE-CREDENTIALS` | Stage a new local password pair for reboot |
| `RESET-CREDENTIALS` | Stage fresh local passwords and clear saved peer AP passwords |
| `STA-TRUST <id> <passphrase>` | Stage a peer AP password for STA association |
| `STA-FORGET <id>` | Remove a saved peer AP password for the next boot |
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

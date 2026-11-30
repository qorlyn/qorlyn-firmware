# Qorlyn firmware hardware test plan

Use two Heltec LoRa 32 V3.2 boards for the main run. Add a third board for the relay and end-to-end acknowledgment test. The checks below give expected results. Record actual results for the firmware commit and hardware under test.

## Prepare the bench

1. From a clean checkout, follow the pinned build and upload instructions in [CONTRIBUTING.md](../CONTRIBUTING.md). Build once, then flash that firmware on every participating board. Save the build and upload output and record `git rev-parse HEAD` and `git status --short`.
2. Label the two boards **A** and **B**. Attach matched LoRa antennas before powering the boards. Use a bench setup suitable for the firmware's 868 MHz radio settings (125 kHz bandwidth, spreading factor 9, 10 dBm configured power). Record the board revision, radio settings, separation, power source and any transport changes.
3. Use a separate terminal and timestamped log for each board at **115200 baud**, with LF or CRLF line endings. Start capture before each boot where the terminal supports reconnecting. Use the same time source across the logs and record the time of each power action and command.
4. Copy each board's eight-digit hexadecimal `myID` into the run record. Substitute the recorded IDs for `<A_ID>`, `<B_ID>` and later `<C_ID>`, omitting angle brackets. Commands are case-sensitive. Use only synthetic messages. Pause serial capture before reading or typing credentials, and redact passwords and anti-CSRF tokens from all evidence.

## Two-board run

### 1. Cold boot and idle OLED

- Disconnect all power from both boards, including any batteries. Restore power and capture each boot. Send `?`, `P`, `p` and `W` on both.
- Expect `[BOOT] RTC cold`, distinct IDs, `policy=manual wl=0 bl=0`, and `nessun peer`. Expect `[RADIO] ready`, `[KYBER] ready`, `[X25519] ready`, `[BLE] peripheral ready` and `[BOOT] pronto. digita '?' per i comandi`. Record the Wi-Fi AP and STA states and the actual `W` output.
- Observe the OLED on both boards from power-up. Expect `Qorlyn boot...` followed by a readable screen with the correct node ID, `Pol: manual`, `Est:0 Pend:0` and `READY`. Capture a photo or video. Record any blank display, corruption, brownout or repeated reset.
- Connect the bench computer to each board's `QORLYN-<ID>` access point in turn. Open the AP URL from `W` or the boot log and sign in with the separate Web credentials from `CREDENTIALS` and verify that the Web UI displays the same node ID and policy as the serial console. Record each result and disconnect the client before testing idle sleep.

### 2. BLE connection and authenticated Kyber handshake

1. Keep both boards within BLE range and scanning enabled. Allow up to 60 seconds for the BLE link. The higher-ID board should log `[BLE] central linked to <lower_ID>` and the lower-ID board should log `[BLE] central connected`. Save `W` from both boards.
2. Use the [identity enrollment procedure](../SECURITY.md#peer-identity-and-enrollment). With no pins, capture each node's full fingerprint using `IDENTITY` and set manual policy. Send `H <B_ID>` on A. Use `A` on B to inspect the pending fingerprint. Compare B's candidate for A against A's local fingerprint through an independent channel. Verify ordinary `a` does not enroll an unknown key, then enter `TRUST <A_ID> <A_FINGERPRINT>` on B.
3. Inspect A's pending response with `A`. Compare its displayed fingerprint for B independently, then enter `TRUST <B_ID> <B_FINGERPRINT>` on A. Expect `[AUTH] ESTABLISHED with <peer_ID>` after key confirmation on each node and `p` listing the authenticated session and X25519 route key. Capture the settled OLED condition.
4. Group receive logs by message type and frame index. The signed exchange uses HELLO (`0x26`), OFFER (`0x27`), FINISH (`0x28`) and DONE (`0x29`), respectively 8, 8, 2 and 2 frames. Record each first-observed fragment's transport, with `BT` meaning BLE. Report an entirely BLE-observed handshake only when all four flights' fragments were received over BLE. Record a mixed transport or link-only result as observed.

### 3. Encrypted direct chat

- With both sessions established, send `C <B_ID> bench-chat-ab-01` on A, then `C <A_ID> bench-chat-ba-01` on B after observing the first result. The short ASCII messages fit the firmware's single-frame encryption limit.
- Expect each receiver to log the peer ID, one direct chat receive frame (`type=0x1C`) and the exact text in `[RX] Chat`. Record each receive transport. Check both logs for the absence of `*** PLAINTEXT` warnings for these sends.
- Record whether each receiver's OLED briefly shows `CHAT` and the text before returning to `READY`. Continuous video is useful because the OLED refresh is rate-limited and status text can be brief. Score OLED observations independently of serial delivery.

### 4. Encrypted SOS

- Confirm both `p` outputs still show the established peer. Start continuous video of B's OLED and send `S <B_ID>` on A.
- Expect a single SOS receive frame on B (`type=0x03`), a receiver OLED indication of `SOS` and `SOS MEDICO`, and no `*** PLAINTEXT` warnings for the send on either board. Send ordinary traffic during the alert, confirm the OLED holds SOS for 10 seconds and returns to normal status. Capture the receive transport, serial interval and OLED video.
- The receive-frame line precedes decryption, and direct SOS has no separate successful-delivery serial line. If only the frame is visible, record it as received and mark authenticated SOS delivery unconfirmed. If the display indication is missing, record the OLED observation as a failure with the video and timestamps.

### 5. Onion loopback via the second board

- Confirm A lists B with `x25519=1` and B lists A as established. From A send `O <A_ID> <B_ID> bench-loop-01`. The outbound path is A → B → A, with B as the explicit onion relay and A as the destination.
- Expect `[ONION] send path=2 target=<A_ID>` and `[ONION] queued` on A. On B expect a receive line for `type=0x22` from A and `[ONION] relay -> <A_ID>`. On A expect a receive line for `type=0x22` from B and `[ONION] Chat <A_ID>: bench-loop-01`. Record the actual receive transport on each leg and check for exactly one delivery.
- The serial onion command requests an end-to-end ACK. This loopback uses the origin as the destination, where an ACK normally has no separate origin peer entry. Record relay and delivery as the loopback result, and verify the end-to-end ACK with distinct nodes in the three-board run.

### 6. Warm reset, wake and session retention

Use the [sleep, wake and RTC acceptance plan](DEEP_SLEEP_TEST_PLAN.md) for GPIO0, LoRa DIO1 and timer wakes, pending-work guard, retained chat, expiry, cold comparison and the 24-hour run. Use a software restart in the bench build for a controlled warm reset. Record the `[BOOT] RTC warm` or `[BOOT] RTC cold` banner, session age and post-reset encrypted chat evidence.

For additional cases, follow the [direct-message and retry fixtures](DIRECT_MESSAGE_TESTS.md) and the [credential and Wi-Fi STA bench checks](../STATUS.md#wifi-sta-coexistence-bench-check). Account separately for credential provisioning, cold-boot pin persistence and RTC session retention.

## Three-board relay and end-to-end ACK

1. Add **C** as the destination and start a third timestamped serial log. Flash the same firmware. Start with clean peer tables and manual policy on all three boards. Establish A–B, B–C and A–C sequentially using authenticated handshakes and compared fingerprints. Use receiver `a` under manual policy for an already pinned peer. Capture `p` and `W` on each board. Confirm A has the X25519 public keys for B and C and that C has A's public key for the ACK.
2. Send `O <C_ID> <B_ID> bench-relay-01` on A. Record the configured path A → B → C and A's `[ONION] send path=2 target=<C_ID> ... ack=1`.
3. On B, expect a receive line for `type=0x22` from A and `[ONION] relay -> <C_ID>`. On C, expect a receive line for `type=0x22` from B and exactly one `[ONION] Chat <A_ID>: bench-relay-01`. Write down the observed transport for each leg from the receiver log.
4. Confirm C logs `[ONION] ACK queued -> <A_ID>`. On A, expect `type=0x23` from C and a `[DELIVERY]` event of `Onion (end-to-end)` with `ACK ricevuto` before the tracker expires. Record the receive transport at A and any observed bridging lines. The ACK is addressed from C to A, and the inbound line at A alone does not identify intermediate ACK hops. Record unknown portions of the ACK path as unknown.
5. Record relay delivery and verified ACK reception as separate outcomes. A queued-send line, a relay line or a per-frame ACK cannot establish the end-to-end result.

## Record and publish the result

Save a dated run record with the full commit SHA, clean/dirty tree status, build profile and toolchain versions, board count and revisions, per-board serial port and node ID, actual transport/policy states, radio and bench configuration, reset methods, and the evidence paths. Include the redacted serial capture from each board and photos or video for display checks. Use a fresh message marker for any retry and keep the first result.

| Check | Result | Actual outcome and evidence |
| --- | --- | --- |
| Cold boot and idle OLED, A and B | | |
| Wi-Fi access point and Web UI, A and B | | |
| BLE link and handshake frames by transport | | |
| Fingerprint enrollment, peer state and signed X25519 exchange | | |
| Direct chat both ways and OLED behavior | | |
| Encrypted SOS and OLED indication | | |
| Onion loopback A → B → A, by-transport receive logs | | |
| Wake sources, warm reset, retained-session chat and expiry | | |
| Credential provisioning, rotation, recovery and Web authorization | | |
| Provisioned Wi-Fi STA with Web UI, BLE and LoRa | | |
| Three-board relay delivery A → B → C, by-transport receive logs | | |
| End-to-end ACK C → A and observed transport | | |

Use `pass`, `fail`, `inconclusive` or `not run` for each row. Include timestamps or log line references and the actual outcomes for subchecks that differ. For a test that requires three boards, record `not run` when only two boards were available. Link the evidence when updating [STATUS.md](../STATUS.md) with hardware results.

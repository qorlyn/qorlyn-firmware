# Qorlyn firmware hardware test plan

Use two Heltec LoRa 32 V3.2 boards for the main run. Add a third board for the relay and end-to-end acknowledgment test. The checks below give expected results. Record actual results for the firmware commit and hardware under test.

## Prepare the bench

1. From a clean checkout, follow the pinned build and upload instructions in [CONTRIBUTING.md](../CONTRIBUTING.md). Build once, then flash that firmware on every participating board. Save the build and upload output and record `git rev-parse HEAD` and `git status --short`.
2. Label the two boards **A** and **B**. Attach matched LoRa antennas before powering the boards. Use a bench setup suitable for the firmware's 868 MHz radio settings (125 kHz bandwidth, spreading factor 9, 10 dBm configured power). Record the board revision, radio settings, separation, power source and any transport changes.
3. Use a separate terminal and timestamped log for each board at **115200 baud**, with LF or CRLF line endings. Start capture before each boot where the terminal supports reconnecting. Use the same time source across the logs and record the time of each power action and command.
4. Copy each board's eight-digit hexadecimal `myID` into the run record. Substitute the recorded IDs for `<A_ID>`, `<B_ID>` and later `<C_ID>`, omitting angle brackets. Commands are case-sensitive. Use only synthetic messages and perform the SOS check as a bench test.

## Two-board run

### 1. Cold boot and idle OLED

- Disconnect all power from both boards, including any batteries. Restore power and capture each boot. Send `?`, `P`, `p` and `W` on both.
- Expect `[BOOT] cold boot: reset completo RTC`, distinct IDs, `policy=manual wl=0 bl=0`, and `nessun peer`. Expect `[RADIO] ready`, `[KYBER] ready`, `[X25519] ready`, `[BLE] peripheral ready` and `[BOOT] pronto. digita '?' per i comandi`. Record the Wi-Fi AP and STA states and the actual `W` output.
- Observe the OLED on both boards from power-up. Expect `Qorlyn boot...` followed by a readable screen with the correct node ID, `Pol: manual`, `Est:0 Pend:0` and `READY`. Capture a photo or video. Record any blank display, corruption, brownout or repeated reset.
- Connect the bench computer to each board's `QORLYN-<ID>` access point in turn. Open `http://192.168.4.1`, sign in with the configured bench credentials and verify that the Web UI displays the same node ID and policy as the serial console. Record each result and disconnect the client before testing idle sleep.

### 2. BLE connection and manual Kyber handshake

1. Keep the boards within BLE range and scanning enabled. Allow up to 60 seconds for the BLE connection. The higher-ID board should log `[BLE] central linked to <lower_ID>` and the lower-ID board should log `[BLE] central connected`. Save `W` from both boards to show the link and transport state.
2. Confirm `P` reports `manual` on B, then send `H <B_ID>` on A. Expect A to log `[KYBER] init -> <B_ID>` and B to log `[KYBER] PENDING <A_ID>`. Confirm B's `A` lists A as pending. Before approval, verify that B's OLED shows `PENDING` with one pending peer.
3. Send lowercase `a` on B to approve the single pending request. Expect `[KYBER] ACCEPT <A_ID>` on B and `[KYBER] ESTABLISHED with <B_ID>` on A. Run `p` on both. Within 60 seconds expect both lists to show the other node as `[established]` and `x25519=1`. Capture any `[X25519] got pk from` lines and check that the OLED returns to `READY` with `Est:1 Pend:0`.
4. Group the receive logs by message type and frame number. Expect seven public-key frames (`type=0x20`) on B and six ciphertext frames (`type=0x21`) on A. Each line includes the receive transport. The firmware transmits handshake frames over the available transports and deduplicates on receive. Record each fragment's observed transport, with `BT` meaning BLE in the logs. Report a fully BLE-observed handshake when all seven public-key frames and all six ciphertext frames show `BT`. Record mixed-transport completion separately when the two boards receive frames over more than one transport.

### 3. Encrypted direct chat

- With both sessions established, send `C <B_ID> bench-chat-ab-01` on A, then `C <A_ID> bench-chat-ba-01` on B after observing the first result. The short ASCII messages fit the firmware's single-frame encryption limit.
- Expect each receiver to log the peer ID, one direct chat receive frame (`type=0x1C`) and the exact text in `[RX] Chat`. Record each receive transport. Check both logs for the absence of `*** PLAINTEXT` warnings for these sends.
- Record whether each receiver's OLED briefly shows `CHAT` and the text before returning to `READY`. Continuous video is useful because the OLED refresh is rate-limited and status text can be brief. Score OLED observations independently of serial delivery.

### 4. Encrypted SOS

- Confirm both `p` outputs still show the established peer. Start continuous video of B's OLED and send `S <B_ID>` on A.
- Expect a single SOS receive frame on B (`type=0x03`), a receiver OLED indication of `SOS` and `SOS MEDICO`, and no `*** PLAINTEXT` warnings for the send on either board. Record the receive transport and preserve the sender and receiver log interval plus the OLED video.
- The receive-frame line precedes decryption, and direct SOS has no separate successful-delivery serial line. If only the frame is visible, record it as received and mark authenticated SOS delivery unconfirmed. If the display indication is missing, record the OLED observation as a failure with the video and timestamps.

### 5. Onion loopback via the second board

- Confirm A lists B with `x25519=1` and B lists A as established. From A send `O <A_ID> <B_ID> bench-loop-01`. The outbound path is A → B → A, with B as the explicit onion relay and A as the destination.
- Expect `[ONION] send path=2 target=<A_ID>` and `[ONION] queued` on A. On B expect a receive line for `type=0x22` from A and `[ONION] relay -> <A_ID>`. On A expect a receive line for `type=0x22` from B, `[ONION] Chat <A_ID>: bench-loop-01` and `[ONION] delivered from <A_ID>`. Record the actual receive transport on each leg and check for exactly one delivery.
- The serial onion command requests an end-to-end ACK. This loopback uses the origin as the destination, where an ACK normally has no separate origin peer entry. Record relay and delivery as the loopback result, and verify the end-to-end ACK with distinct nodes in the three-board run.

### 6. Warm reset and session retention

1. On A, record `P` and `p`, then use `M` once to set a visible nondefault policy (`whitelist` after `manual`). Record `P` again. Leave B powered and capture both serial logs.
2. Reset A using its reset control while keeping power connected. Record the exact reset method and boot banner. The warm path is identified by `[BOOT] warm reset: stato RTC preservato`. Expect A to retain its ID, selected policy and established session with B if RTC state survives this reset. Check `P`, `p`, `W` and the OLED. A warm banner and peer retention are separate observations, so record both. If the reset reports a cold boot, retry by powering off B and letting A reach its 10-minute inactivity sleep while still powered. Keep A disconnected from web clients and nearby Qorlyn traffic, capture a timer or user-button wake, and record the new boot banner. If neither method produces the warm banner, leave the warm path unverified.
3. If B stayed powered and both sides retained their session, wait for the link to return and send `C <B_ID> bench-warm-ab-01` from A without another handshake. Expect exact delivery on B with no plaintext warnings. If either session is absent, skip the send and record which side lost it. For a cold-reset comparison, fully remove power from A and confirm manual policy and an empty peer list at the next cold boot.

## Three-board relay and end-to-end ACK

1. Add **C** as the destination and start a third timestamped serial log. Flash the same firmware. Start with clean peer tables and manual policy on all three boards. Establish A–B, B–C and A–C sequentially using `H <peer_ID>` and receiver `a`. Capture `p` and `W` on each board. Confirm A has the X25519 public keys for B and C and that C has A's public key for the ACK.
2. Send `O <C_ID> <B_ID> bench-relay-01` on A. Record the configured path A → B → C and A's `[ONION] send path=2 target=<C_ID> ... ack=1`.
3. On B, expect a receive line for `type=0x22` from A and `[ONION] relay -> <C_ID>`. On C, expect a receive line for `type=0x22` from B, exactly one `[ONION] Chat <A_ID>: bench-relay-01` and `[ONION] delivered from <A_ID>`. Write down the observed transport for each leg from the receiver log.
4. Confirm that C logs `[ONION] ACK -> <A_ID>` and that A receives `type=0x23` from C and logs `[ONION] *** ACK E2E da <C_ID> ***` within 60 seconds of sending. Record the receive transport at A and any observed bridging lines. The ACK is addressed from C to A, and the inbound line at A alone does not identify intermediate ACK hops. Record unknown portions of the ACK path as unknown.
5. Record relay delivery and verified ACK reception as separate outcomes. A queued-send line, a relay line or a per-frame ACK cannot establish the end-to-end result.

## Record and publish the result

Save a dated run record with the full commit SHA, clean/dirty tree status, build profile and toolchain versions, board count and revisions, per-board serial port and node ID, actual transport/policy states, radio and bench configuration, reset methods, and the evidence paths. Include the full serial capture from each board and photos or video for display checks. Use a fresh message marker for any retry and keep the first result.

| Check | Result | Actual outcome and evidence |
| --- | --- | --- |
| Cold boot and idle OLED, A and B | | |
| Wi-Fi access point and Web UI, A and B | | |
| BLE link and handshake frames by transport | | |
| Manual approval, peer state and X25519 exchange | | |
| Direct chat both ways and OLED behavior | | |
| Encrypted SOS and OLED indication | | |
| Onion loopback A → B → A, by-transport receive logs | | |
| Warm reset and retained-session chat | | |
| Three-board relay delivery A → B → C, by-transport receive logs | | |
| End-to-end ACK C → A and observed transport | | |

Use `pass`, `fail`, `inconclusive` or `not run` for each row. Include timestamps or log line references and the actual outcomes for subchecks that differ. For a test that requires three boards, record `not run` when only two boards were available. Link the evidence when updating [STATUS.md](../STATUS.md) with hardware results.

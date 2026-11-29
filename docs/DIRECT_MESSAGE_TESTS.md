# Direct chat and SOS regression checks

These are bench fixtures and expected results. For each run, record the commit, build configuration, board revisions, node IDs, transport, exact input, serial logs from both boards and the actual result. Capture the Web UI response or browser Network entry for each Web action.

## Fixture

Flash the same firmware on two Heltec LoRa 32 V3.2 test boards, A and B. Open a serial capture for each at 115200 baud. Connect the test browser to A's Qorlyn access point and open A's Web UI at the AP address reported on boot. Use B's actual hexadecimal ID as `<B_ID>` and send only synthetic test messages.

Start the no-session cases with empty peer tables on both boards and verify with `p`. For the established-session cases, use `H <B_ID>` on A, then `a` on B under manual policy. Verify `[established]` with `p` on both boards. Keep A as the sender for all cases and timestamp actions so B's receive logs can be matched to the sender.

## Default direct sends

Run each row through A's serial terminal and Web UI. Use `C <B_ID> <text>` and `S <B_ID>` over serial and **CHAT CIFRATA** and **SOS CIFRATO** in the browser.

| Fixture | Expected result |
| --- | --- |
| No session, short chat and SOS | Serial reports no established session. Web returns HTTP 409. B receives no matching chat or SOS frame. |
| Established session, short chat and SOS | Web returns HTTP 200 and serial reports `Invio accettato`. B prints the exact chat text and shows the SOS indication. Neither board emits a plaintext warning for either send. |
| Established session, chat with 99, 100 and 101 bytes | The 99- and 100-byte messages arrive intact. The 101-byte message produces a length error, Web returns HTTP 413, and B receives no matching frame. Repeat with 50 copies of `é` in UTF-8 (100 bytes), then append one ASCII byte (101 bytes). |
| Established session, injected encryption failure, short chat and SOS | Serial reports encryption failure. Web returns HTTP 500. B receives no matching frame and A offers no automatic plaintext retry. |
| Broadcast ID `FFFFFFFF` used as the ordinary chat or SOS target | The direct send is rejected. Web returns HTTP 400. |

Use unique markers for chat messages and check B's receive-frame log for `type=0x1C` (chat) or `type=0x03` (SOS). An SOS receive-frame log appears before decryption. Capture B's OLED during the successful SOS test, or use a temporary bench trace after successful receive-side decryption and replay checking. Record authenticated SOS delivery as unconfirmed if the only evidence is a receive-frame line.

For the fault-injection row, use a disposable bench build on A that returns failure from the direct-message `encryptGCM_AAD` helper while leaving the handshake and other packet handling active. Establish and verify the session again before sending. To independently confirm rejected sends create no outgoing packet, trace chat and SOS packet dispatch in the disposable sender build as well as recording B's logs. Restore the unmodified build after these checks and keep the fault-build evidence labeled separately.

## Explicit plaintext and public broadcast

- On A, send `EMERGENCY-PLAINTEXT CHAT <B_ID> bench-clear-chat` and `EMERGENCY-PLAINTEXT SOS <B_ID>`. In the browser, use **CHAT IN CHIARO (EMERGENZA)** and **SOS IN CHIARO (EMERGENZA)** and confirm the warning. Repeat with and without an established session. Expect B to receive the messages and both devices to log a plaintext warning. Verify the browser shows the warning before sending.
- Cancel each browser emergency action and verify the browser sends no request. In the authenticated bench session, send the emergency action without its confirmation parameter and expect HTTP 400. For the ordinary CHAT and SOS actions without a session, repeat with the legacy `force=1` field and expect HTTP 409 with no matching receive frame.
- Send `B bench-public-chat` over serial and use **CHAT BROADCAST** and **SOS BROADCAST** in the browser. Verify B receives these explicit public broadcasts without a session. Use different chat markers to distinguish the two chat sends in the logs.

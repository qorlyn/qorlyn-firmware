# Direct chat and SOS regression checks

These are bench fixtures and expected results. For each run, record the commit, build configuration, board revisions, node IDs, transport, exact input, serial logs from both boards and the actual result. Capture the Web UI response or browser Network entry for each Web action.

## Fixture

Flash the same firmware on two Heltec LoRa 32 V3.2 test boards, A and B. Open a serial capture for each at 115200 baud. Connect the test browser using A's per-device AP password and sign in with its separate Web password at the AP URL reported on boot. Pause capture for credential entry and redact authentication headers and anti-CSRF tokens from network evidence. Use B's actual hexadecimal ID as `<B_ID>` and send only synthetic test messages.

Start the no-session cases with empty peer tables on both boards and verify with `p`. For the established-session cases follow the [signed handshake and enrollment procedure](../SECURITY.md#peer-identity-and-enrollment). With existing matching pins and manual policy, use `H <B_ID>` on A and `a` on B. Verify `[established]` with `p` on both boards. Keep A as the sender for all cases and timestamp actions so B's receive logs can be matched to the sender.

## Default direct sends

Run each row through A's serial terminal and Web UI. Use `C <B_ID> <text>` and `S <B_ID>` over serial and **CHAT CIFRATA** and **SOS CIFRATO** in the browser.

| Fixture | Expected result |
| --- | --- |
| No session, short chat and SOS | Serial reports no established session. Web returns HTTP 409. B receives no matching chat or SOS frame. |
| Established session, short chat and SOS | Web returns HTTP 202 and serial reports `Messaggio in coda`. Watch for a separate delivery ACK. B prints the exact chat text and shows the SOS indication. Neither board emits a plaintext warning for either send. |
| Established session, chat with 99, 100 and 101 bytes | The 99- and 100-byte messages arrive intact. The 101-byte message produces a length error, Web returns HTTP 413, and B receives no matching frame. Repeat with 50 copies of `é` in UTF-8 (100 bytes), then append one ASCII byte (101 bytes). |
| Established session, injected encryption failure, short chat and SOS | Serial reports encryption failure. Web returns HTTP 500. B receives no matching frame and A offers no automatic plaintext retry. |
| Broadcast ID `FFFFFFFF` used as the ordinary chat or SOS target | The direct send is rejected. Web returns HTTP 400. |

Use unique markers for chat messages and check B's receive-frame log for `type=0x1C` (chat) or `type=0x03` (SOS). An SOS receive-frame log appears before decryption. Capture B's OLED during the successful SOS test, or use a temporary bench trace after successful receive-side decryption and replay checking. Record authenticated SOS delivery as unconfirmed if the only evidence is a receive-frame line.

For the fault-injection row, use a disposable bench build on A that returns failure from the direct-message `encryptGCM_AAD` helper while leaving the handshake and other packet handling active. Establish and verify the session again before sending. To independently confirm rejected sends create no outgoing packet, trace chat and SOS packet dispatch in the disposable sender build as well as recording B's logs. Restore the unmodified build after these checks and keep the fault-build evidence labeled separately.

## Explicit plaintext and public broadcast

- On A, send `EMERGENCY-PLAINTEXT CHAT <B_ID> bench-clear-chat` and `EMERGENCY-PLAINTEXT SOS <B_ID>`. In the browser, use **CHAT IN CHIARO (EMERGENZA)** and **SOS IN CHIARO (EMERGENZA)** and confirm the warning. Repeat with and without an established session. Expect B to receive the messages and both devices to log a plaintext warning. Verify the browser shows the warning before sending.
- Cancel each browser emergency action and verify the browser sends no request. In the authenticated bench session, include the active anti-CSRF token and send the emergency action without its explicit emergency confirmation parameter and expect HTTP 400. For the ordinary CHAT and SOS actions without a session, repeat with the legacy `force=1` field and expect HTTP 409 with no matching receive frame.
- Send `B bench-public-chat` over serial and use **CHAT BROADCAST** and **SOS BROADCAST** in the browser. Verify B receives these explicit public broadcasts without a session. Use different chat markers to distinguish the two chat sends in the logs.

## Delivery and retry fixtures

Check the `[DELIVERY]` serial lines and the authenticated Web delivery history. HTTP 202 means the send was accepted. The history distinguishes a failed handoff to the transport from a timeout while waiting for an ACK. A transport unavailable at submission returns HTTP 503 and a full outgoing queue returns HTTP 429. An asynchronous LoRa radio error appears in `[TX-LoRa]` with target, session and frame. A broadcast can report that it was passed to the transport. Broadcasts do not receive delivery ACKs.

Use a bench fault fixture that drops a selected frame or ACK while logging what it dropped. Record the send ID, fragment indices, result events and application deliveries at B. Let `ACK_TIMEOUT_MS` elapse between retry attempts.

| Fixture | Expected result |
| --- | --- |
| Drop B's first final ACK for a direct encrypted chat | A retries the same frame. B ACKs the retry and delivers the chat once in total. A records one direct ACK. |
| Drop one data fragment of a multi-frame message | The receiver's ACK bitmap identifies the fragments it holds. The sender retries only the missing fragment and the receiver delivers the assembled message once. |
| Hold all outgoing slots by suppressing ACKs, then send again | The queue-full result is visible immediately. Let the held messages finish or time out and verify acceptance resumes. |
| Reject every lower-layer submission for one queued message | The retry budget ends with a transport handoff failure and the outgoing slot is released. |
| Drop every attempt for one queued message | A exhausts its retry budget, reports timeout and releases the slot. |
| Send an onion message from A via B to a third node C | A's next-hop ACK and A's end-to-end ACK appear as separate events. Confirm C delivers the message once. Suppress C's end-to-end ACK and verify A never reports end-to-end confirmation for that run. |
| Fill B's outgoing queue before the A → B → C onion send, then free a slot before A's retry budget ends | B withholds its completion ACK until it can queue the onward hop. C delivers the message once after recovery. |

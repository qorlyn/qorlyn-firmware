# Heltec sleep, wake and RTC acceptance checks

Use two Heltec LoRa 32 V3.2 boards, A (device under test) and B (peer), with matching firmware and antennas attached. Use stable power and a timestamped serial capture at 115200 baud for each board. Record the full commit SHA, build profile, board IDs and revisions, power and radio setup, and any test-only settings. Keep the serial collector receiving throughout the run. Close Web UI clients and make no serial requests when measuring inactivity.

Establish new authenticated sessions after upgrading from the previous RTC layout. The first boot initializes the new retained state. Enrolled signing identities, peer pins and provisioned access credentials use flash storage.

## Prepare and verify the sleep guard

1. Starting with clean peer tables, establish A–B using the [identity enrollment procedure](../SECURITY.md#peer-identity-and-enrollment). If both identities have matching pins, use `H <B_ID>` on A and `a` on B under manual policy. Record `p`, `P` and `W` on both. Send a short private chat in each direction and confirm exact receive text and transport. Use only synthetic text.
2. For ordinary idle sleep, isolate A from other Qorlyn traffic while maintaining power. Observe its OLED and serial output through the normal 10-minute idle interval. Record when `[SLEEP] armed: GPIO0 LOW, GPIO14 HIGH, timer 60s` appears and the OLED goes dark. Keep B powered if you are testing session retention after wake.
3. For the pending-work case, use a disposable build with the idle threshold below the outgoing retry window, or schedule one normal unicast immediately before the idle check in a bench build. Keep a retry entry outstanding by withholding the matching ACK. Confirm A stays awake past the eligible idle deadline while the message is pending. Repeat with the ACK allowed and with retries exhausting. Capture the queue and sleep evidence. Once pending work clears, verify A can sleep when idle again. Restore the normal build before the wake-source and endurance runs.

## Wake-source matrix

Run each case from confirmed deep sleep. Allow the receive radio and transports to reinitialize after the boot log. For each row, repeat the common recovery checks below.

| Wake source | Bench action and expected evidence |
| --- | --- |
| GPIO0 user button | Press and release the board button wired to GPIO0 before the wake timer expires. Use a short press, and use the board's pin labels to distinguish GPIO0 from RESET or EN. Expect the button wake reason in A's serial log. |
| SX1262 DIO1 | Before the timer expires, restore radio proximity and send one LoRa broadcast from B with a unique message, for example `B wake-trigger-01`. Expect A to report LoRa DIO1 as the wake source. After A reports radio ready, send a different LoRa broadcast and confirm A prints the exact new message. Log whether the trigger frame also appeared. The trigger frame can wake the device before the MCU can receive that frame. |
| Timer | Keep GPIO0 released and A isolated from B's radio. Leave A powered in deep sleep. Expect a timer wake after 60 seconds. Record measured elapsed time and the timer wake reason. |

After **each** wake, run these checks on A.

- Record wake reason, RTC retention result, node ID, boot readiness and `W`. Send a fresh LoRa broadcast from B and confirm receipt on A.
- Connect a test browser to A's AP and load the Web UI using the AP address shown in `W` or the boot log, and verify the current device credentials work. Pause serial capture when reading passwords and redact them from evidence. Record response and any disconnect.
- Confirm BLE advertising and reconnect logs. Record at least one received packet over BLE with `BT` in the receiver's transport log. If the selected transport stays on LoRa, record BLE packet delivery as unconfirmed.
- Before the peer session expires, capture `p` on both boards and send a short private chat in each direction using the existing session. Expect exact delivery with no plaintext warning. Record expiry separately if the boards were idle long enough to cross the session limit.

## Warm reset, age and cold comparison

- With both sides listing an established session and B still powered, record A's ID, policy and peer state. Use `esp_restart()` in a bench build for a controlled warm reset. An EN or RESET press is a separate action. If tried, record the observed boot classification for that action. Expect `[BOOT] RTC warm`, matching ID and policy, and established-session chat without a new handshake when the session can be retained.
- Repeat after letting the session age past its 30-minute inactivity limit. Keep A powered and avoid authenticated chat during the wait. Record when the peer last had activity, the elapsed time through wake or restart, and the resulting `p` list. Expect the expired peer to be removed. Establish a fresh session and send another short chat.
- Fully remove A's power, including any battery, and restore it. Expect `[BOOT] RTC cold`, the same hardware-derived ID, default policy and an empty peer list. Confirm a fresh handshake works. Save pre- and post-reset logs.

## 24-hour run

Use the normal build and a shared clock for both serial captures. Keep the boards under continuous observation for at least 24 hours, alternating logged idle intervals with planned checks of LoRa receive, AP Web UI and BLE. Record every expected and unexpected reset or wake, wake reason, time to transport recovery, and any unexpected disconnect with its duration. Include observation gaps if a logger reconnects or stops. Record the number of successful checks per transport and link each anomaly to a timestamp in the complete logs.

For each row or check, record `pass`, `fail`, `inconclusive` or `not run` with its evidence. Record separate build identifiers for the shortened idle-threshold fixture and any software restart instrumentation. Hardware validation remains pending.

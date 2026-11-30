# Security Policy

## Project Status

Qorlyn is experimental firmware currently under active development. **It has not undergone an independent security audit.** The code is publicly available, but no professional cryptographer has reviewed it to date.

Anyone requiring guaranteed security for critical communications **should not use Qorlyn in production** without first:
- reading the source code
- understanding the threat model
- evaluating the limitations stated below
- potentially conducting an independent audit

## Supported Versions

| Version | Supported | Notes |
|---|---|---|
| v0.1.x | ✅ Yes | Initial public release |
| Previous (prototype) | ❌ No | No longer maintained |

Only the latest release receives security updates.

## How to Report a Vulnerability

**Do not open a public issue for security problems.**

Contact directly:

- 📧 Email: `security@qorlyn.org`
- 🔐 PGP: public key available on [keys.openpgp.org](https://keys.openpgp.org) (fingerprint: to be published)

In your report, please include:
- description of the issue
- steps to reproduce it
- estimated impact
- any PoC (handle with care)
- whether you wish to be mentioned in the credits

**Expected response times:**
- Acknowledgement of receipt: within 72 hours
- Initial assessment: within 7 days
- Fix or mitigation: depends on severity; typically within 30 days for critical issues

We do not currently have a bug bounty program. Contributors are mentioned in the release credits if they wish. ## Scope

### In scope

- Qorlyn firmware for Heltec LoRa 32 V3.2
- Network protocol (handshake, encryption, routing)
- Web UI
- Serial interface
- Transports: LoRa, WiFi, BLE
- RTC persistence
- PQClean

### Out of scope

- Hardware (Heltec, Espressif, Semtech): report to manufacturers
- Third-party libraries (mbedTLS, RadioLib, ESPAsyncWebServer): report to their maintainers
- Physical attacks (side-channel, fault injection, direct flash reading)
- Attacks requiring unmitigated physical access
- Generic DoS via radio jamming (inherent to any radio)
- Security issues already known and documented in `STATUS.md`
- Theoretical weaknesses without a demonstrable practical exploit

## Cryptographic model

### Algorithms used

| Role | Algorithm | Quantum-resistant |
|---|---|---|
| Key encapsulation | ML-KEM Kyber-512 | ✅ Yes (NIST cat. 1) |
| Symmetric encryption | AES-256-GCM | ✅ Yes (128-bit post-quantum via Grover) |
| Message authentication | AES-GCM tag | ✅ Yes |
| Peer identity signatures | ECDSA P-256 with SHA-256 | ❌ No (vulnerable to Shor) |
| Session key confirmation | HMAC-SHA-256 | — |
| Onion layer keys | Ephemeral per-hop X25519 | ❌ No (vulnerable to Shor) |
| RNG | `esp_fill_random` (hardware) | — |

### Rationale for this combination

Kyber-512 is a post-quantum KEM. The handshake establishes a 32-byte KEM shared secret. Transcript-bound HMAC-SHA-256 derives the AES-256-GCM session key and separate outputs for mutual key confirmation. The firmware uses each primitive for a different part of the exchange:

- PQC is used where needed (key exchange)
- Symmetric encryption is used where speed is required (data)
- AES-256 with hardware acceleration comes at virtually no cost

### What is NOT quantum-resistant

**Onion routing uses X25519** and **peer identity signatures use ECDSA P-256**. Both rely on elliptic curves vulnerable to Shor's algorithm. A future fault-tolerant quantum computer could decrypt recorded onion layers or impersonate a peer in a new handshake.

This is a **conscious trade-off**: using Kyber for every onion layer would increase packet size by 10–20× and latency beyond what LoRa can support. The alternative is to document the limitation and accept it.

If you require long-term anonymity against quantum adversaries, **do not use Qorlyn's onion routing**.

### Local credential setup and recovery

On first boot, a device generates separate 32-character hexadecimal passwords for its Wi-Fi access point and Web UI and stores them in flash (NVS). Restarting or removing power preserves the credentials. If the store cannot be read or provisioned, the device leaves Wi-Fi access unavailable.

1. Connect the device by USB to a trusted computer. Open its serial console at 115200 baud and pause any transcript capture. Enter `CREDENTIALS` to display the active passwords. Keep the output private.
2. Join the device's `QORLYN-XXXXXXXX` network using its AP password. Open the AP URL from the boot log or `W`. Sign in as `admin` using the separate Web UI password.
3. To rotate both passwords, enter `ROTATE-CREDENTIALS` on the local serial console. Reboot after the firmware confirms the change. Read the active passwords with `CREDENTIALS` and reconnect using the new pair.
4. To recover access or reset credential provisioning, use `RESET-CREDENTIALS` on the local serial console and reboot after confirmation. This regenerates both passwords and clears the saved AP passwords for other nodes. Rotation preserves that peer configuration.

To connect to an eligible lower-ID peer's AP, enter `STA-TRUST <peer_id> <peer_ap_password>` on the joining node and reboot. Use the AP password from the peer operator over a private channel. `STA-FORGET <peer_id>` removes that saved password after reboot. After rotating a peer's AP password, provision the new value on each node that joins it.

### Peer identity and enrollment

The authenticated handshake signs the protocol version, initiator and responder IDs, fresh challenges and handshake transcript, including the Kyber exchange and the peer's X25519 routing key. Both peers demonstrate possession of the resulting session secret. The signed X25519 key belongs to the authenticated peer and is used for subsequent onion routing. Authenticated sessions require compatible firmware on both peers. The first boot with this firmware discards older unsigned RTC sessions. Re-establish them using the signed handshake and explicit enrollment.

1. Use serial `IDENTITY` on each device to display its identity fingerprint. The fingerprint is the full SHA-256 hash of the device's signing public key, shown as 64 hexadecimal characters.
2. Start a handshake with `H <peer_id>` or the Web UI. Compare the pending fingerprint for the remote peer against the full fingerprint obtained independently from that peer, for example in person or through an authenticated channel. Check the peer ID and all 64 digits.
3. After comparison, enroll the remote identity on the device's serial console with `TRUST <peer_id> <fingerprint>`. The first handshake requires enrollment on both devices. Routine Web and serial approval apply to pending requests whose signing key matches an existing pin.

Every acceptance policy requires explicit enrollment of an unknown identity. `manual` requires approval for an incoming known peer. `auto` can accept incoming known peers automatically. `whitelist` can auto-accept a known peer only when its ID is on the whitelist. `hybrid` can auto-accept known peers while its existing session threshold permits. A whitelist entry controls automatic approval for a matching pin. Entering a node ID on the whitelist does not enroll a signing key.

The local identity key and enrolled peer pins persist in flash (NVS) across cold boots. Forgetting a session leaves its pin in place. If a peer presents a different signing key for a pinned ID, the handshake is refused. If the peer genuinely changed keys, confirm its new fingerprint independently, run `UNTRUST <peer_id>` over serial, and repeat first-contact enrollment. A flash erase can remove the local identity and peer pins.

## Known security limitations

These limitations are **consciously accepted** in this version. They are listed here so that anyone evaluating Qorlyn is aware of them before use.

### 1. No forward secrecy

Established direct session keys and the device's long-term X25519 routing key can persist in RTC memory across warm resets. Pending handshake material lives in ordinary RAM. A later compromise of the relevant Kyber or routing private key can put recorded traffic at risk.

**Planned mitigation (roadmap):** periodic key rotation (every 24 hours or every N sessions).

### 2. First-contact identity depends on fingerprint comparison

The signed handshake proves possession of the signing key. On first contact, independently checking the fingerprint binds that key to the intended device. Enrolling a fingerprint obtained solely from the pending handshake skips that independent check.

### 3. Onion routing is not PQC

As explained above: X25519 is classical.

### 4. `lastSeenProto` can be manipulated

A nearby attacker can send packets on a specific proto to make the device believe a peer is reachable via that proto, causing a DoS (waiting on the wrong proto).

**Severity:** Low. The system has timeouts and fallbacks.

### 5. Public broadcasts and emergency plaintext

Direct chat and SOS require an established session and successful encryption. The serial interface and Web UI refuse the send when a session is missing, its payload exceeds the 100-byte encrypted limit, or encryption fails.

The explicit emergency plaintext action sends in the clear. Broadcast chat and SOS are also public. Anyone able to receive the transmission can read its contents.

### 6. Basic rate limiting

Handshake rate limiting is set to 2 seconds per peer, with a global limit of 4 pending requests. There is no protection against an attacker sending public keys from multiple fake IDs.

**Severity:** Low. The system operates on LoRa, which is inherently bandwidth-constrained.

### 7. Web UI uses HTTP authentication without TLS

The Web UI authenticates with the device's active Web password and uses a Digest challenge for browser sign-in. State-changing actions require an authenticated POST with the anti-CSRF token from the current boot. A reboot replaces the token. The HTTP connection has no TLS, so use the Web UI on a trusted local network.

### 8. No secure boot / flash encryption

The firmware is unsigned. An attacker with physical access could load modified firmware without the bootloader detecting it.

**Out of scope** for this version. This requires ESP32 eFuse configuration, which is a one-time, irreversible operation. ## User Best Practices

If you use Qorlyn for actual communication:

1. **Keep the AP and Web UI passwords private** and rotate them after suspected exposure.
2. **Update frequently** when new releases are available
3. **Do not use broadcast for sensitive messages** (they are sent in the clear)
4. **Compare the full peer fingerprint over an independent channel** before enrolling it.
5. **Investigate a changed peer fingerprint** before removing the existing pin or enrolling a new key.
6. **Assume the device is compromised** if you lose it or if someone has had physical access to it for more than a few minutes
7. **Do not use onion routing for content that must remain sensitive for decades** against a long-term quantum adversary

## Critical Dependencies

The firmware relies on:

- **mbedTLS** (part of the ESP32 core) — AES-GCM, X25519, ECDSA P-256, SHA-256 and HMAC
- **pqc_kyber** — PQClean reference implementation of Kyber-512
- **RadioLib** — SX1262 driver
- **ESPAsyncWebServer** — HTTP server
- **Adafruit SSD1306 / GFX** — display driver

Vulnerabilities in these dependencies affect Qorlyn. Update regularly.

## Related Documents

- `STATUS.md` — current status and open issues
- `ROADMAP.md` — planned security fixes
- `CHANGELOG.md` — change history

## Acknowledgments

Individuals who responsibly report security issues will be publicly acknowledged in the release containing the fix, if they so desire. Anonymous reports are accepted.

The current version of Qorlyn is in Alpha (0.1.0). The firmware is subject to change.

Last update: 11/10/2026 12:12 PM - Italian time
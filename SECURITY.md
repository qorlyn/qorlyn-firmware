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

### 5. The message in plaintext transmission is silent
Plaintext transmission is silent

If a session is not established, or if the payload exceeds 100 bytes, the message is sent in plaintext. The user is notified (via OLED and Web UI), but the message is **sent regardless**. This is by design (broadcasts and emergency messages must go through even without a session), but it is something to keep in mind.

### 6. Basic rate limiting

Handshake rate limiting is set to 2 seconds per peer, with a global limit of 4 pending requests. There is no protection against an attacker sending public keys from multiple fake IDs.

**Severity:** Low. The system operates on LoRa, which is inherently bandwidth-constrained.

### 7. Web UI uses HTTP Basic Auth

Default username: `admin`; default password: `gmesh2026`. Anyone connected to the device's AP network can attempt to log in.

**Planned mitigation:** Configurable password on first boot; enforcing a change from the default.

### 8. No secure boot / flash encryption

The firmware is unsigned. An attacker with physical access could load modified firmware without the bootloader detecting it.

**Out of scope** for this version. This requires ESP32 eFuse configuration, which is a one-time, irreversible operation. ## User Best Practices

If you use Qorlyn for actual communication:

1. **Change the Web UI password** from the default (`admin`/`gmesh2026`)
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
# Changelog

## 0.1.2 - 2026-12-19

- A guest that closes its connection because the host sent an invalid frame now ends with `End::Lost`. It used to report `End::Left`, as if the guest had left the room.

## 0.1.1 - 2026-12-18

- Respect Unicode character boundaries when reading pasted short codes.
- Bound room queues and tighten checks on admission frames.

## 0.1.0

First release.

- Star-topology P2P QUIC rooms built on `iroh` (`Node`, `HostRoom`, `GuestRoom`).
- Sealed six-symbol short codes (`K7M-2QX`) backed by pkarr TXT records (PBKDF2-HMAC-SHA256 + HKDF-SHA256 + ChaCha20-Poly1305) and full Crockford base32 + CRC-16 room codes (`SR1-...`).
- Constant-time HMAC-SHA256 admission proofs, compatibility manifest checks (`Compat`), slot reservation on reconnect, connection replacement, and kick/ban handling.
- Source-slot-authenticated datagram routing with automatic control-stream fallback when payloads exceed path MTU.
- Generation-scoped JSON request/reply (`RequestToken`) and host push notices.

# Cryptography — Null Triple Ratchet (NTR)

This is the plain-spoken cryptographic specification of `crates/null-crypto`.
It mirrors the Tamarin models (`model/`) and the unit tests that pin the
correspondence. Every label, parameter, and equation below is the actual
string or constant used by the code.

## 1. Primitives

| Use | Algorithm | Notes |
|---|---|---|
| Key agreement (classical) | X25519 (RFC 7748) | `x25519-dalek`, static-secret mode |
| Key agreement (post-quantum) | ML-KEM-1024 (Kyber-1024, FIPS 203) | ek 1568 B, ct 1568 B, shared secret 32 B |
| Symmetric ratchet, KDF | HKDF-SHA384 (RFC 5869) | salt always `0³⁴⁸`, output 48 B except message-key |
| Message AEAD | ChaCha20-Poly1305 (RFC 8439) | 256-bit key, 12-byte nonce, 16-byte tag |
| Identity signatures | ML-DSA-65 (FIPS 204), deterministic | vk 1952 B, sig 3309 B, context `"Null-v2.0-handshake"` |
| Hashing | SHA3-256 | fingerprints, transparency leaves/nodes, manifest digests |
| Release signatures | Ed25519 + SLH-DSA-SHA2-128s (FIPS 205) | both mandatory; `null-update`, not `null-crypto` |
| RNG | `OsRng` every session | deterministic RNGs exist only for KATs and tree node keys |

Host functions from `null-core`: `PROTOCOL_VERSION = 0x0003`,
`FRAME_SIZE = 2048`, `FRAME_HEADER_SIZE = 32`, `MAX_PAYLOAD_SIZE = 1984`,
`TAG_SIZE = 16`, `KYBER_REKEY_INTERVAL_MSGS = 50`,
`KYBER_REKEY_INTERVAL_SECS = 604800`.

## 2. Handshake (establishment)

### 2.1 Deniable mode (default)

| Step | Operation |
|---|---|
| A | `EK_A = X25519.generate()`; `(ct, k_kyber) = ML-KEM-1024 encapsulate(ek_B)` |
| A→B | `HandshakeInit = EK_A.pub ‖ ek_A ‖ ct ‖ device_id` (no identity fields) |
| B | `k_kyber = decapsulate(ct)`; `EK_B = X25519.generate()` |
| B→A | `HandshakeResponse = EK_B.pub ‖ ek_B ‖ device_id` (echo of advertised ek) |
| both | `shared = X25519(EK.priv, peer.EK.pub)` — a single ECDH (the "DH3" of 3DH; long-term-key DH1/DH2 are omitted for deniability) |
| both | `root = HKDF-SHA384(ikm = shared ‖ k_kyber, salt = 0³⁴⁸, info = "Null-v2.0-initial-root-key")` → 48 B |

This is exactly what `model/handshake.spthy` proves under Dolev-Yao:
`root_secrecy` (neither side's KEM key, nor the root, is derivable without
compromise of a party) and, in verified mode, `mutual_agreement`.

### 2.2 Verified mode (`--verified`)

Adds, on both sides: `identity_vk = ML-DSA-65 verifying key`, `signature =
ML-DSA-65 sign(signing_msg)`.

- `HandshakeInit::signing_msg()` covers `eph ‖ ct ‖ ek ‖ vk? ‖ device_id`.
- `HandshakeResponse::signing_msg(init_eph, init_ct)` covers
  `init_eph ‖ resp_eph ‖ init_ct ‖ vk? ‖ resp_ek ‖ device_id ‖ vk_echo?` —
  note it includes the responder's *current* long-term Kyber ek, so a stale
  `null://` directory key fails at finalize instead of producing a session.
- **Unknown-key-share guard**: the responder must echo the initiator's
  exact vk (`vk_echo`); `finalize_verified` aborts on mismatch. This is
  what makes `mutual_agreement` hold in the model.
- **Pinning**: `i=<ml-dsa:fingerprint>` in `null://` + `expected_fp`
  compares `fingerprint = "ml-dsa:" ‖ hex(sha3_256(vk))`. TOFU
  (`expected_fp = None`) accepts any vk and yields **no agreement claim**.
- `device_id` (16 B, derived `SHA3-256(seed ‖ "Null-v2.0-device:" ‖
  slot)[..16]`) is bound into both transcripts for multi-device safety.

### 2.3 Degenerate-input rejection

`EphemeralKey::diffie_hellman` returns `Result` and rejects, in order:

1. `peer == basepoint_bytes` (a basepoint peer would make DH output equal
   our own public key — surfaced by the `root_secrecy` model),
2. non-curve points (`to_edwards` `None`),
3. small-order (twist) points,
4. all-zero DH outputs.

Every rejection is a loud `NullError::Crypto`, not a silent fallback.

## 3. Session state and the three ratchets

`Session` holds: `send_counter`, `recv_counter`, `msgs_since_kyber`,
`root_key [u8;48]`, `send_chain [u8;48]`, `recv_chain [u8;48]`,
`ecdh_ratchet` (current X25519 ephemeral) + `eph_history` (bounded
previous local ephemerals, `MAX_EPH_HISTORY = 200`, wiped on drop),
`peer_ecdh_pub`, `kyber_longterm` + `peer_kyber_ek`, `kyber_generation`,
`retained_rekeys` (≤ 8), and `skipped` (receive-chain key cache bounded by
`MAX_SKIP = 200`, wiped on drop).

### 3.1 Direction-separated symmetric chains

- Init (v3): `send_chain`/`recv_chain` are separate HKDF outputs from the
  root, using direction labels. The initiator's send chain and the
  responder's receive chain both use `"Null-v3.0-chain-init-a2b"`; the
  reverse direction uses `"Null-v3.0-chain-init-b2a"`. Role comes from the
  handshake (`finalize` is initiator, `respond` is responder), so both
  sides agree without sharing one chain.
- Step: `chain' = HKDF(chain, 0³⁴⁸, "Null-v3.0-chain-step")` → 48 B.
- Message key: `HKDF(root ‖ chain ‖ counter(8 BE) ‖ ecdh(32) ‖
  kyber_shared, 0³⁴⁸, "Null-v3.0-message-key")` → 32 B. (`counter` is the
  8-byte big-endian send or hop counter.) Keys are derived on the stack for
  `kyber_shared.len() <= 64`; larger inputs use a heap buffer — either
  path is zeroized.
- Because send and receive chains are independent, simultaneous sends
  advance only their own direction and cannot desynchronize the other.

### 3.2 ECDH ratchet (hint + bounded history)

Fresh X25519 ephemeral per sent message, **rotate-before-send**. Each
message carries:

- `ecdh_pub` — the sender's new ephemeral public key, and
- `ecdh_hint` — the receiver ephemeral public key the sender combined
  with (`peer_ecdh_pub` at send time).

The receiver looks up `ecdh_hint` among its current ephemeral and
`eph_history` (`MAX_EPH_HISTORY = 200`), derives
`DH(local_secret_named_by_hint, ecdh_pub)`, and adopts `ecdh_pub` as
`peer_ecdh_pub` only after the AEAD tag verifies. This is exact for
crossed/simultaneous sends (both peers may have rotated before seeing each
other) and for late frames, as long as the hinted secret is still in the
bounded history. Failure to resolve a hint is a loud `Crypto` error.

### 3.3 Kyber (PQ) re-encapsulation

- Trigger (`needs_kyber_rekey`): `msgs_since_kyber >= 50` **or**
  `last_kyber_rekey.elapsed() >= 604800 s (7 days)`. **Both** the sender
  (`encrypt`) and the receiver (`decrypt`) count toward this — a mostly
  silent peer will still rekey on its own next send.
- Send side: emit a `KyberRekey` frame with the fresh ciphertext *first*,
  then the data frame. Payload is an authenticated envelope
  `tag(16) ‖ ct(1568)`: `tag` is a ChaCha20-Poly1305 tag over empty
  plaintext with `ct` as associated data, keyed by
  `HKDF(current_root, 0³⁴⁸, "Null-v3.0-rekey-auth")` (derived *before*
  mixing `k_new`). Receive side verifies the tag against its current root
  **before** decapsulation or any mutation, then `mix_kyber_shared`:
  `root' = HKDF(root ‖ k_new, 0³⁴⁸, "kyber-ratchet")` → 48 B; increments
  `kyber_generation` and retains the envelope+secret for replay
  (`RETAINED_REKEYS = 8`).
- Forged, tampered, or replayed rekey envelopes fail the tag check and
  leave the root/generation untouched; the session fails loud (re-handshake
  demand) via the Inbox resync state machine (`docs/wire-protocol.md` §8).
  Note: if *both* peers initiate a rekey before receiving the other's,
  each mixes its own `k_new` first and the tags no longer verify on the
  crossed rekey — the session fails loud rather than silently diverging.
- Quantum PCS: after one successful rekey, an adversary who compromised
  everything before it no longer knows the root. Classical PCS after one
  message (ECDH ratchet).

## 4. Message AEAD

- Key: per-message (above). Nonce: `n = [0u8;4] ‖ counter.to_be_bytes()`
  (12 B total).
- Associated data: opaque to `null-crypto`; the session layer supplies
  `"{sender}|{receiver}|{PROTOCOL_VERSION}"` (onion labels, `ad_for`) or
  `hex(ek_sender)|hex(ek_receiver)|{PROTOCOL_VERSION}` (long-term Kyber
  eks, `ad_for_bytes` — identical on both sides, direction-bound).
- Wire: `EncryptedMessage = counter(8 BE) ‖ kyber_generation(8 BE) ‖
  ecdh_pub(32) ‖ ecdh_hint(32) ‖ ciphertext` — minimum 80 B before the
  payload; decode rejects anything shorter.
- The `kyber_generation` field rides every message, so missed rekeys are
  *detected* (never silently diverged): receiver older than the message's
  generation buffers + requests a replay
  (`MissedRekey`), sender older than the receiver's
  (`PeerBehind`) is healed by pushing retained rekeys.

## 5. Out-of-order and loss behavior

- `skipped` maps `u64` counters → **receive-chain keys** (48 B), bounded by
  `MAX_SKIP = 200` in both jump size and total entries; message keys are
  re-derived per frame from the cached chain key, the frame's `ecdh_pub`,
  and the local secret selected by `ecdh_hint` (current or in the
  `MAX_EPH_HISTORY = 200` history). Replays and oversized forward jumps are
  rejected before any state mutation.
- Four bounded mechanisms are *deliberately distinct*: `MAX_SKIP`
  (out-of-order jumps), `MAX_EPH_HISTORY` (receive-side ECDH catch-up
  history), `RETAINED_REKEYS` (rekey replay), and the Inbox's
  `MAX_PENDING = 16` / `MAX_REKEY_ROUNDS = 3` (pending undecryptable
  buffer and resync cap). Conflating them in a review is a common error —
  `docs/audit-scope.md` calls this out.

## 6. Identity layer (`null_identity`)

- `safety_number(ik_a, ik_b, session_id) = 12×5-digit groups of
  SHA3-256(canonical(vkA,vkB) ‖ session_id)`; inputs sorted canonically so
  both sides agree.
- Key-transparency log: in-RAM append-only Merkle log of peer vk hashes
  (`observe` fails closed on change with a possible-MITM error; checkpoints
  export as `null-kt-v1:<contact>:<leaves>:<hex root>` and verify back).
- Device sets: `member_id = SHA3-256("Null-v2.0-device-member:" ‖ fp ‖
  device_id)`; `DeviceSet` tracks ek/revoked/added_epoch per device;
  unknown ids count as revoked (fail closed). See `docs/multidevice.md`.

## 7. Domain-separation reference

| Label | Used for |
|---|---|
| `Null-v2.0-initial-root-key` | handshake root KDF |
| `Null-v3.0-chain-init-a2b` / `Null-v3.0-chain-init-b2a` | direction-separated symmetric chains |
| `Null-v3.0-chain-step` | symmetric chain step |
| `Null-v3.0-message-key` | per-message AEAD key |
| `Null-v3.0-rekey-auth` | KyberRekey envelope authentication key |
| `kyber-ratchet` | rekey root mix |
| `Null-v2.0-handshake` | ML-DSA signature context |
| `Null-v2.0-device:` / `Null-v2.0-device-member:` | device id / member id |
| `Null-v2.0-hsm-bind:` | Tier-1 device-bound local secret |
| `null-mls-node` / `null-mls-path` / `null-mls-root` | TreeKEM node/path/root KDFs |
| `null-mls-welcome-wrap` | join welcome sealing |

Changing a label is a protocol change: regenerate KATs, re-run the
prover, update this table.

## 8. What is and is not claimed

Proven (Tamarin, CI-enforced): establishment secrecy, initiator KCI
resistance, verified-PINNED mutual agreement, honest-run executability —
all under Dolev-Yao with compromise.

In progress: ratchet message secrecy, forward secrecy, and PQ-PCS after
rekey (`model/ratchet.spthy`; tests + KATs today).

Not claimed: deniable-responder KCI (false by construction — anyone can
encapsulate to B and compute the root), formal observational-equivalence
deniability, side-channel resistance beyond a local dudect measurement
(2026-12-17, below threshold — see `docs/security-posture.md`), and post-quantum
security of the *classical* ECDH component itself (the 50-message/7-day
Kyber rekey cadence is what bounds Harvest-now-decrypt-later exposure).

## 9. Files

- Implementation: `crates/null-crypto/src/lib.rs` (21 tests; incl. crossed-send,
  forged-frame, and rekey-forgery/replay regressions).
- Models: `model/handshake.spthy` (5/5 proven), `model/ratchet.spthy`
  (modelled, proofs in progress).
- Vectors: `vectors/{x25519,kdf,kyber,mldsa,handshake,frame}.json`.
- Anomaly notes for reviewers: `docs/audit-scope.md` §4.
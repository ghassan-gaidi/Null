# Changelog

All notable changes to Null are listed below. The format follows
[Keep a Changelog](https://keepachangelog.com/); versioning follows
[SemVer](https://semver.org/) loosely (single-binary messenger, one release line).

## [Unreleased]

### Changed

- Protocol v3 ratchet and wire format (`PROTOCOL_VERSION = 0x0003`):
  direction-separated send/receive chains; messages carry an `ecdh_hint`
  resolved against bounded local-ephemeral history (`MAX_EPH_HISTORY = 200`)
  so crossed/simultaneous sends and late frames decrypt; KyberRekey
  payloads are authenticated envelopes (`tag(16) ‖ ct`) keyed by the
  pre-rekey root, rejecting forged/tampered/replayed rekeys before state
  mutation. KAT vectors regenerated; docs and `model/ratchet.spthy` updated
  (Tamarin parse/prove still pending). Old `0x0002` peers are rejected at
  frame decode by design.

### Fixed

- `Session::decrypt` now verifies everything (counter/skipped-key lookup,
  ECDH hint selection, AEAD tag) before mutating state, so one forged frame
  no longer consumes a counter or skipped key and kills the next genuine
  message. Regression tests cover crossed sends, crossed bursts, and
  rekey forgery/replay.
- Ephemeral onion provisioning (`--control-port`), found live against
  Tor 0.4.9.11 (2026-12-18/19): explicit listen-port target instead of
  the invalid `"auto"` (was `512 Invalid VIRTPORT/TARGET`); the Tor
  control connection is now held for the listener's lifetime (Tor
  deletes ephemeral services when it closes — dropping it made every
  ephemeral onion unreachable); removed a vestigial initiator-mode
  provisioning block that forwarded nowhere. Ephemeral services still
  did not become reachable cross-instance in live tests (descriptor
  uploads 200, same-instance connects OK, other-instance SOCKS rep=0x04)
  — static hidden services are the verified live path (see
  `docs/operations.md` §2).
- Live Tor dial sent the bare 56-char onion label without `.onion`,
  which Tor treats as DNS (rep=0x04); the initiator now dials the full
  name. Live two-process chat over a static hidden service verified
  both directions 2026-12-19.
- Dalek ecosystem migration (2026-12-19): curve25519-dalek 4→5.1,
  ed25519-dalek 2→3, x25519-dalek 2→3. KAT outputs byte-identical;
  retires the RUSTSEC-2026-0620 advisory exception — `cargo audit` is
  clean with zero ignores. Declared MSRV raised 1.75→1.88 to match the
  already-required floor (ratatui/ctutils/dalek-5 all need ≥1.85–1.88;
  the old claim had also rotted via the v4 lockfile).

### Added

- Wycheproof-style cross-implementation checks (2026-12-19):
  `vectors/crosscheck.py` (Python `cryptography` 51.0.1, isolated
  venv) reproduces ML-KEM/ML-DSA public keys from the KAT seeds
  byte-for-byte and verifies the committed deterministic signatures;
  `cargo xtask kat` now also decapsulates/verifies the committed
  Python-generated ct (including a bit-flipped ct whose implicitly
  rejected shared secret matches exactly) and signature. SLH-DSA
  excluded (no second implementation available).
- Onion update fetch (2026-12-18): `null update fetch --url
  http://<host>.onion[/base]` downloads `manifest.json` + `null` over
  the local Tor SOCKS5 stream (`.onion`-only, http-only, no redirects,
  1 MiB / 256 MiB caps), verifies floor → Ed25519 + SLH-DSA → SHA3 in
  RAM through the same path as check/apply, writes nothing unless
  `--to` installs via temp-file + atomic rename. Stub-SOCKS/stub-HTTP
  tests cover happy path, chunked encoding, tampered binary, downgrade,
  404, and oversized manifest. Live-verified against a real Tor hidden
  service 2026-12-18, which surfaced and fixed a too-short SOCKS CONNECT
  timeout (first onion connects exceed the old 10 s read timeout; now
  120 s). See `docs/updates.md` §6 and `docs/operations.md` §10.
- Formal-verification spike (2026-12-18, no claim change): timeboxed
  attempt at the ratchet Tamarin proofs. Default/`--bound`/`--auto-sources`
  heuristics and static-chain/minimal model variants all timeout, even on
  a single-pair exists-trace; the blocker (Recv/DH unification inside the
  hashed message-key term) and next directions are documented in
  `model/README.md`. Handshake proofs (5/5) unaffected.
- Sanitizer fuzzing, scoped (2026-12-18): cargo-fuzz/libFuzzer harnesses
  (`fuzz/`: frame, handshake, group, misc decoders) under ASan/UBSan ran
  ~82.7M executions across 4 targets with no crashes. Bounded spot-check
  campaigns; the stable `cargo xtask fuzz` corpus remains the CI gate.
- Nightly verification harnesses (scoped, 2026-12-17): miri over
  `null-memory`'s `HardenedBuffer` paths (5/5 tests; libc FFI sites are not
  miri-reachable) and a dev-only dudect harness
  (`crates/null-crypto/examples/dudect_derivation.rs`) measuring the
  `initial_root_key` / `Session::encrypt` paths (max t ≤ 4.01 over two
  local runs, below the >5 flag threshold; not CI-gated). See
  `docs/security-posture.md` §2 for exact scope.

## [2.0.0] — 2026-09

Null v2.0: post-quantum, metadata-resistant terminal messenger with the
Null Triple Ratchet (NTR). Linux-first; RAM-only; no disk writes, no
accounts, no central server.

### Added

- **Cryptography (NTR)**
  - Handshake: X25519 + ML-KEM-1024 (Kyber-1024, FIPS 203) key
    establishment, deniable by default; opt-in `--verified` mode adds
    mutual ML-DSA-65 (FIPS 204) signatures, fingerprint pinning via the
    `i=` connection-string parameter, and a canonical 12×5-digit safety
    number plus scannable QR.
  - Ratchet: per-message X25519 ECDH (rotate-before-send), per-message
    HKDF-SHA384 symmetric chain, and periodic ML-KEM-1024 re-encapsulation
    (every 50 messages or 604800 seconds / 7 days) mixed into the root —
    Apple PQ3 Level-3-style ongoing post-quantum rekeying.
  - ChaCha20-Poly1305 message AEAD, 96-bit counter nonce, associated data
    binding sender/receiver + protocol version.
  - Out-of-order delivery via a skipped chain-key cache (window 200, wiped
    on drop); replays and oversized gaps rejected.
  - Lossless rekey recovery: every message carries its PQ generation
    counter; missed rekeys are requested and replayed within an 8-rekey
    retention window, with a hard 3-round cap before demanding a
    re-handshake.
- **Formal verification**
  - `model/handshake.spthy` proven 5/5 with tamarin-prover 1.12.0
    (Maude 3.5.1, both sha256-pinned in CI): establishment secrecy,
    initiator KCI resistance, verified-PINNED mutual agreement, honest-run
    executability. `model/ratchet.spthy` modelled line-for-line; proofs in
    progress (see `model/README.md`).
  - Committed KAT vectors in `vectors/` (X25519 cross-checked with
    OpenSSL, HKDF chains with an independent Python RFC 5869
    implementation), enforced by `cargo xtask kat --check`.
- **Transports**: Tor (SOCKS5 + control-port ephemeral onion
  provisioning), I2P (SAMv3), Nym SOCKS5, Snowflake, WebTunnel, obfs4 —
  latency-weighted election with transparent failover; length-prefixed blob
  pipes; goodbye handshake + 2s drain on quit so no peer loses in-flight
  messages to a TCP RST.
- **Traffic analysis resistance**: fixed 2048-byte frames (32-byte header,
  randomized padding), token-bucket shaping (1 frame/2s base, burst 5,
  1–3 s jitter), and indistinguishable dummy cover frames while idle.
- **Memory & endpoint hardening**: RAM-only operation, `mlock` +
  `MADV_DONTDUMP`, 3-pass panic wipe (random → zero → random) on exit,
  signal, panic, USBGuard trigger, and peer disconnect; alternate-screen
  TUI with scrollback kill; clipboard auto-clear in 5s with clipboard-
  manager warnings; evdev secure input (root); duress PIN + decoy mode;
  auto-lock and optional dead-man switch; HSM tiering (Tier-1 RAM default,
  TPM/YubiKey/Secure-Enclave presence probe).
- **Groups (Null-MLS)**: real ratchet tree with ML-KEM-1024 node keys,
  O(log n) path commits (proven: 3 bundles at depth 3 for 8 members),
  blanks on removal, epoch hash-chaining (fork/gap/replay rejection),
  Welcome packages sealed to the joiner's key, up to 50,000 members.
- **Updates**: hybrid Ed25519 + SLH-DSA-SHA2-128s release signatures (both
  mandatory), monotonic version with downgrade rejection, binary +
  `Cargo.lock` hashes, signature-checked P2P gossip (newest-verified wins).
- **Identity**: in-RAM key-transparency log (fail closed on key change,
  exportable checkpoints), device sets with `SHA3-256`-derived stable
  device ids, multi-device fan-out and revocation.
- **Tooling**: `cargo xtask` with `repro` (double-build hash comparison),
  `fuzz` (deterministic stable-channel wire-decoder corpus), `kat
  [--check]` (known-answer vectors), and `doccheck` (docs-vs-code constant
  lint).

### Changed

- Handshake hardened with unknown-key-share protection: verified mode
  requires the responder to echo the initiator's verification key
  (`vk_echo`) and to return the exact advertised Kyber key (stale-key
  fail-closed).
- `EphemeralKey::diffie_hellman` now returns `Result` and rejects the
  basepoint, non-curve points, small-order points, and all-zero outputs
  (degenerate peers found by the Tamarin `root_secrecy` model).
- `device_id` fixed to 16 bytes and bound into both verified handshake
  transcripts for multi-device safety.
- TreeKEM commit decode caps declared depth at 20 to block a
  malicious-commit DoS (50k members needs depth 16; 20 is headroom).

### Fixed

- Quitting can no longer RST away a peer's in-flight messages: `/quit` and
  EOF now send a goodbye frame and drain inbound for ~2s first.
- Clipboard clear race and `wl-copy` zombie reaping on Wayland.
- USBGuard detector no longer double-counts or self-triggers on dirs.
- Group depth cap prevents shift-overflow panics and OOM from absurd
  declared depths.
- Test-count references in docs updated to the true 91.

### Known limitations (see `README.md`, `docs/security-posture.md`)

- Ratchet phase proofs (`model/ratchet.spthy`) are in progress; behavior is
  covered by tests + KATs.
- Nightly-only harnesses (miri, cargo-fuzz with sanitizers, dudect) remain
  future work.
- TPM/YubiKey/Secure Enclave key *operations* are detection-only; native
  stacks (tpm2-tss, ykman, SE SDK) are not yet linked.
- Bridge transports (Snowflake/WebTunnel/obfs4) need operator-provided
  sidecars and fail closed without `NULL_LIVE_TRANSPORT=1`.
- Deniable mode only shields transcript *forgery*; it is not anonymity and
  not protection against a peer who screenshots or testifies.

[2.0.0]: https://github.com/ghassan-gaidi/null/releases/tag/v2.0.0
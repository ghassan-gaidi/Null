# Null — a plain-language overview

> New here? Read this top to bottom and you'll understand what Null is,
> how it works, what each part does, what is proven, and what is honestly
> not claimed yet. For the formal specification, see `SUMMARY.md`. For
> the security status table, see `docs/security-posture.md`.

## 1. What Null is, in one paragraph

Null is a terminal (text-only, command-line) messenger for two people —
or a group — talking directly to each other over the internet, **with no
central server, no account, and no database**. You run the program, it
lives only in your computer's memory (RAM) while it runs, and when the
conversation ends it wipes its keys from memory and exits. Nothing is
written to disk: no chat logs, no contact list, no settings files. It is
built to resist three modern problems at once: internet providers and
other watchers who can see *who talks to whom and when*, a future
"harvest now, decrypt later" quantum computer that could break today's
encryption, and forensic examination of a seized or discarded machine.

## 2. The problems it solves

Think of four different snoops:

1. **The network watcher** (internet provider, state firewall, anyone
   watching the wire). They may not read your messages, but they can see
   that you connected, to whom, when, and how much data moved. Null
   fights this with fixed-size traffic, cover (dummy) traffic while you
   are idle, steady pacing instead of bursts, and routing options such
   as Tor and I2P (see §6).
2. **The future quantum attacker.** Someone records encrypted traffic
   today and waits for a quantum computer that breaks today's standard
   key exchange. Null already uses quantum-resistant key exchange
   (ML-KEM-1024), and — unusually — it *re-keys* with that quantum-safe
   method every 50 messages or 7 days, so even a long conversation keeps
   refreshing its quantum resistance.
3. **The forensic examiner.** After you close Null, they image the disk
   hoping to find keys or messages. Null never writes secrets to disk,
   locks its memory so it cannot be swapped out or dumped, and wipes
   memory on exit (including on crash or kill signals).
4. **The coercive attacker** — someone forcing you to unlock or reveal.
   No software fully solves this, and Null says so plainly. It offers
   mitigations: an auto-lock, a dead-man switch (wipe after inactivity),
   a duress/decoy mode, and a panic wipe.

Out of scope, also plainly: a malicious/compromised operating system or
a live memory-scraping implant wins against any messenger, including
this one. Null does not claim otherwise.

## 3. How a conversation works, step by step

### 3.1 Finding your peer: the `null://` string

There is no directory server and no username registry. To talk, one
person starts a listener and the program prints a connection string
starting with `null://…`. That string carries the handful of public
keys needed to start safely. You send it to your peer by some other
channel (in person, voice, a separate app — your choice), the same way
you would read someone a phone number. Whoever holds the string can
initiate; the string itself contains no secrets.

### 3.2 The handshake: agreeing on a secret nobody else can derive

Both sides exchange fresh, one-time key material plus a quantum-safe
encapsulation (ML-KEM-1024: one side locks a secret in a box only the
other side's long-term quantum-safe key can open). From the classical
exchange (X25519) and the quantum-safe secret together, both sides
derive the same root key with HKDF-SHA384. An eavesdropper sees both
public halves and still cannot compute the shared secret.

By default this handshake is **deniable**: it produces no signatures, so
either participant could in principle have forged the transcript —
nobody can later prove to a third party what was said by cryptography
alone. (Deniability is about non-transferable transcripts, not
anonymity: your peer can always screenshot or repeat what you wrote.)

Optionally, `--verified` mode adds mutual ML-DSA-65 signatures (the
quantum-safe signature standard) over the whole handshake, plus a
safety number (12 groups of 5 digits) and QR code you can compare
out-of-band, and fingerprint pinning (`i=` in the connection string).
With pinning, impersonation requires stealing the peer's private key.

### 3.3 The ratchet: every message gets fresh keys

After the handshake, three mechanisms turn together — hence "triple
ratchet" (Null Triple Ratchet, NTR):

- **A fresh classical ephemeral key pair for every message**
  (rotate-before-send, with `ecdh_hint` + bounded local history so both
  sides still agree even when they type simultaneously). Compromising
  today's keys heals after the next message or two — this is
  "post-compromise security" (classical part).
- **A one-way hash chain** that advances every message. Past message
  keys cannot be recomputed from later ones — this is "forward
  secrecy": stealing the current state does not unlock old messages.
- **A quantum-safe re-encapsulation every ≤ 50 messages or 7 days**,
  mixed into the root key on both sides. This restores quantum
  resistance after any compromise once the rekey lands.

Each message is encrypted with ChaCha20-Poly1305 (a standard modern
AEAD cipher) under a per-message key, with associated data binding the
sender, receiver, and protocol version so a ciphertext cannot be
replayed into another conversation, direction, or version. Messages
can arrive out of order within limits (a small cache of skipped chain
keys, wiped when dropped), duplicates and oversized gaps are rejected,
and missed rekeys are requested and replayed within a bounded window —
beyond a hard cap the session demands a fresh handshake instead of
silently diverging ("loss = loud failure").

### 3.4 On the wire: traffic that reveals as little as possible

Every frame on the wire is **exactly 2048 bytes**, whatever the message
(32-byte header, up to 1984 bytes of payload, the rest random padding).
Frames are paced by a token bucket (about one frame per 2 seconds, small
burst allowance, randomized 1–3 s spacing), and an idle peer emits dummy
frames that are indistinguishable from real ones. The goal is not magic
invisibility — lengths and timings are slowed and blurred, not erased.

### 3.5 Ending: drain, then wipe

Quitting sends a goodbye control frame and waits briefly for anything
still inbound (so a peer's last messages are not lost to a connection
reset), then wipes the key material (random → zero → random → zero) and
exits. The same wipe runs on panic, Ctrl-C, and SIGTERM/SIGHUP.

## 4. The parts of the program (valid Rust, but really one program)

Null is a workspace of 12 Rust crates that build one binary (`null`)
plus a small build-tool binary (`xtask`). In plain words:

| Part | What it does |
|---|---|
| `null-core` | Single source of truth: protocol version, frame sizes, rekey policy, transport kinds, `null://` parsing. |
| `null-crypto` | The handshake, the triple ratchet, identity keys and safety numbers. |
| `null-frame` | The 2048-byte frames, pacing (token bucket), dummy cover traffic. |
| `null-session` | Packs/unpacks handshake and message blobs onto frames; recovers lost rekeys. |
| `null-transport` | Tor / I2P / Nym / pluggable transports, latency-based choice and failover. |
| `null-memory` | Locked, wipe-on-exit memory; software HSM (Tier 1) and hardware detection probe (Tier 2). |
| `null-identity` | Fingerprints, safety numbers, in-RAM key-transparency log, multi-device sets. |
| `null-group` | Group chats (Null-MLS/TreeKEM): a binary key tree, O(log n) updates. |
| `null-update` | Signed software updates: hybrid Ed25519 + SLH-DSA signatures, downgrade floor. |
| `null-tui` / `null-cli` | The full-screen Ratatui interface and the line-mode REPL / flags. |
| `xtask` | Developer gates: reproducible-build check, fuzz corpus, known-answer vectors, doc consistency, SBOM. |

The binary is RAM-only by design at every layer: no database, no config
files, no session logs.

## 5. Groups, in brief

Group chats use a ratchet tree (TreeKEM): members are leaves of a binary
tree, internal nodes hold quantum-safe keys derived from path secrets,
and a membership change only re-keys one path — O(log n) work instead
of one operation per member (measured: 3 bundles for 8 members at depth
3). Removing a member blanks their leaf so later messages are secret
from them; epochs hash-chain together so forks, gaps, and replays are
rejected loudly. It is "MLS-shaped" (inspired by the IETF MLS design)
but **not** RFC 9420 and claims no interop. A malicious member can
always withhold commits — insider denial of service is not claimed to
be prevented.

## 6. Transports: how traffic actually travels

Null never embeds Tor itself; it dials **local sidecar daemons** you run
(Tor via SOCKS5/control port, I2P via SAMv3, Nym via SOCKS5), plus
pluggable transports (Snowflake, WebTunnel, obfs4) when you have
installed them. It picks the lowest-latency healthy route and fails over
transparently. Live dialing is behind an explicit flag
(`NULL_LIVE_TRANSPORT=1`); without it, dials validate the daemon and
return a virtual test circuit. Bridges fail closed with remediation
text when their sidecar is absent — no silent stubs for real peers.

## 7. Updates and supply chain, in brief

Releases are signed with **both** Ed25519 and SLH-DSA (both must verify;
either one alone is rejected), carry the binary hash and `Cargo.lock`
hash, and must be strictly newer than a floor version (downgrade
rejection). Distribution is signature-checked peer gossip and/or
`null update fetch` from a static Tor `.onion` service, verified in RAM
before anything is written. Builds are reproducible
(`cargo xtask repro` builds twice in isolation and compares hashes —
verified bit-identical), an SBOM is emitted by `cargo xtask sbom`, and
sigstore/cosign attestation is an operator step at release time
(`docs/release.md`). Dependency advisories are gated in CI
(`cargo audit` + `cargo-deny`, fail-closed license allowlist, crates.io
only) — see §9 for the current state of that gate.

## 8. Endpoint hardening, in brief

- **Memory:** `mlock` (cannot swap), `MADV_DONTDUMP`, `PR_SET_DUMPABLE=0`,
  zeroize-on-drop for secrets, 3-pass wipe (random → zero → random →
  zero) on exit/signal/panic/dead-man/USBGuard.
- **Terminal:** alternate screen, scrollback kill on exit, clipboard
  auto-clear after 5 s, optional `/dev/input` secure input that bypasses
  a keylogging terminal (needs root; falls back loudly).
- **Duress/decoy:** demo PIN `1234`, duress PIN `0000` wipes, `--safe`
  decoy surface, auto-lock (default 1800 s), optional dead-man switch.
- **HSM:** Tier 1 (shipped) keeps local identity secrets in RAM,
  device-bound by mixing with the machine id (the shared chat root is
  deliberately never device-mixed — peers must converge). Tier 2 is
  detection-only (TPM/YubiKey/Secure Enclave presence probe); native
  key operations are not linked yet. Detection reports honestly instead
  of silently downgrading.

## 9. What is proven, what is tested, what is not claimed

This table is the honesty core of the project. "Proven" means a machine
checker (Tamarin) verified it. "Tested" means tests, vectors, or
measurement — strong evidence, not proof.

| Claim | Status |
|---|---|
| Handshake secrecy, resistance to key-compromise impersonation (initiator), mutual authentication when a peer is pinned | **Proven** — Tamarin, 5/5 lemmas, enforced in CI (`model/handshake.spthy`). Unpinned (TOFU) mode is explicitly *not* claimed as proven. |
| Ratchet secrecy / forward secrecy / post-compromise security after rekey | **In progress** — modelled line-for-line (`model/ratchet.spthy`, parse-checked in CI); behaviour covered today by 137 tests, known-answer vectors, and a fuzz corpus while the proofs are finished (a timeboxed 2026-12-18 spike still could not close even a single-pair exists-trace — see `model/README.md`). |
| Decoder robustness (garbage on the wire) | **Tested** — deterministic fuzz corpus over every wire decoder, in CI (`cargo xtask fuzz`). Bounded libFuzzer/ASan campaigns also ran 2026-12-18 (~82.7M executions over 4 decoder targets, no crashes). |
| Memory safety of the 15 `unsafe` sites | **Tested (scoped)** — the one real unsafe abstraction (`HardenedBuffer` in `null-memory`) ran clean under Miri, 5/5 tests, 2026-12-17. The remaining sites are thin libc FFI wrappers (mlock/evdev/signals) that Miri cannot execute; they stay review-only. |
| Constant-time behaviour | **Measured (scoped)** — dudect on the derivation/encrypt paths, 2026-12-17: all runs below the flag threshold (max t ≤ 4.01). One machine, local-only, not CI-gated, **not a proof**. |
| No silent downgrade of updates | **Tested** — 10-case attack matrix against the version floor. |
| Group (TreeKEM) secrecy on removal, fork/gap/replay rejection | **Tested** — chaos-tested, not machine-proved. |
| Reproducible builds | **Tested** — double-build hash comparison (`cargo xtask repro`). |
| Deniability (default mode) | **Documented** — classical argument + a frame-level tripwire test. No observational-equivalence proof is claimed. |
| Dependency advisory posture | **CI-gated, currently clean** — 5 advisories found in the locked graph on 2026-12-17 (3× serde_json, ctutils, curve25519-dalek's AVX-512 backend range) are all fixed: serde_json/ctutils by bumps, the dalek advisory by migrating to curve25519-dalek 5.1 / ed25519-dalek 3 / x25519-dalek 3 on 2026-12-19 (KAT outputs byte-identical; audit now passes with zero ignores). The deny workflow invocation itself was also broken (jobs never actually ran) and is fixed. |
| Third-party audit | **Not performed** — open invitation; `docs/audit-scope.md` is the brief. |

Explicit non-claims: anonymity against a global passive adversary beyond
what the transport provides; protection from your peer (screenshots,
testimony); forward secrecy against an implant that continuously steals
live state; hiding that Null is running.

## 10. Limitations, plainly

- The ratchet's formal proofs are unfinished (implementation is tested;
  see §9).
- Nightly-only hardening harnesses are partial: sanitizer fuzzing is
  bounded campaigns rather than continuous, Miri covers `null-memory`
  only, dudect is a local measurement.
- HSM Tier-2 key *operations* need vendor stacks (tpm2-tss, ykman,
  Secure Enclave SDK) that are not linked; detection only.
- Snowflake/WebTunnel/obfs4 need operator-installed sidecars and fail
  closed without them.
- Linux-first. macOS/Windows memory-hardening backends are scaffolded,
  not finished.

## 11. Try it

```bash
cargo build --locked --bin null
```

Self-test demo (handshake → frames → shaper → decrypt, no daemons):

```bash
./target/debug/null --peer loopback
./target/debug/null --peer loopback --tui        # full-screen Ratatui UI
./target/debug/null --peer loopback --verified   # ML-DSA mutual auth demo
```

Two-process chat (two terminals, same machine or Tor-fronted):

```bash
# Terminal 1: serve one inbound handshake, print your null:// string
./target/debug/null --listen 18080
# Terminal 2 (add --verified on both for mutual authentication):
NULL_DIRECT_ADDR=127.0.0.1:18080 ./target/debug/null --peer 'null://…'
# ...or with a full-screen UI on either side:
./target/debug/null --listen 18080 --tui
```

Over real Tor, front the listener's port with a static onion service
(torrc `HiddenServiceDir` — the verified setup; `--control-port`
ephemeral provisioning is experimental, see `docs/operations.md` §2)
and dial with `NULL_LIVE_TRANSPORT=1`. In-chat: `/quit` (goodbye + drain + wipe),
`/lock`, `/unlock`, `/copy`. TUI: demo PIN `1234`, duress `0000`,
Esc quits, Ctrl-C wipes.

## 12. Glossary (short)

- **Ratchet** — a key schedule that advances one-way with every message,
  so past keys stay secret and future keys heal after compromise.
- **Forward secrecy** — stealing today's keys does not unlock yesterday's
  messages.
- **Post-compromise security (PCS)** — after a compromise, the session
  heals itself once fresh key material rotates in.
- **ML-KEM-1024 / ML-DSA-65 / SLH-DSA** — the NIST quantum-resistant
  key-exchange, signature, and hash-based signature standards Null uses.
- **AEAD** — authenticated encryption (ChaCha20-Poly1305 here): secrecy
  plus tamper-evidence in one primitive.
- **Deniable** — the transcript can be forged by either participant, so
  it proves nothing to a third party.
- **TreeKEM** — the binary-tree key schedule behind group messaging
  (MLS-style), giving O(log n) membership changes.
- **TOFU** — "trust on first use": accepting a peer's key without
  out-of-band verification. Honest about its limits, not authentication.

## 13. Where to go deeper

- `SUMMARY.md` — the full design & verification specification.
- `docs/security-posture.md` — what is proven/tested/not claimed, and
  the audit roadmap.
- `docs/threat-model.md`, `docs/deniability.md`, `docs/audit-scope.md`
  — adversary model, deniability argument, audit brief.
- `docs/crypto.md`, `docs/wire-protocol.md`, `docs/transports.md`,
  `docs/groups.md`, `docs/updates.md`, `docs/memory-hardening.md` —
  per-subsystem detail.
- `model/README.md` — the Tamarin formal models.
- The project site (link in `README.md`) — the visual "full dossier"
  presentation of the same honesty ledger.

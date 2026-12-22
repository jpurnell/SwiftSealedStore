# SwiftSealedStore: design for adversarial review

> **Superseded in part.** This document describes **revision 3**, as sent for outside review. The review, its triage and the resulting **revision 4** are in `reviews/`, `StandardConstructionsInvestigation.md` and `project/plans/upcoming/SealedStore.md` (revision 4, approved). Kept unchanged as the record of what was reviewed.

**Prepared:** 2026-12-22. **Companion:** `AdversarialReview-CodeAppendix.txt` (same folder) holds the API, the exact byte strings and the swift-crypto calls.

SwiftSealedStore is a planned Swift package that replaces four separate at-rest encryption implementations with one format: AES-256-GCM under a key derived per seal with HKDF-SHA256, a versioned header with a key fingerprint, and a typed context bound into both the key and the authenticated data. The design (revision 3) is proposed, not approved, and no cryptographic code exists yet. This is the moment to argue it down.

## How to review this

Attack the design, not its prose. The most useful findings are a byte layout that lets two different inputs collide, a failure mode that leaks which check failed, a choice that does not follow from the stated goal, or a simpler design that meets the same goal.

- **What is fixed.** The owner has decided the items marked *Owner*. Argue against them if you think they are wrong, but say why the cost of reopening is worth paying.
- **What is open.** The section *Least decided* ranks the parts nobody has committed to yet. Those are where review changes the most.
- **What is out of scope.** Key custody (Keychain, files, secrets managers) and the four consumer migrations themselves. Each migration is its own release in its own package.
- **Primitives are not in question.** Every primitive comes from swift-crypto 5.2.0 or later (CryptoKit on Apple platforms, BoringSSL on Linux). The package composes them; it implements none.

Source of record: `project/plans/proposals/SealedStore.md` in the SwiftSealedStore repository (private, `github.com/jpurnell/SwiftSealedStore`), revision 3.

## Where this sits in the portfolio

The portfolio is several hundred Swift packages and services run by one owner. Two portfolio-wide efforts produce this package: a gap list (the *stack map*) and a post-quantum migration that sets one cryptography rule set for every package.

**The stack-map gap.** Gap #15, *shared at-rest encryption* (capability `sealed-store`), records that four packages each seal local secrets their own way. Nothing provides the capability, so every new package that stores a secret would write a fifth.

**The post-quantum migration.** In early December 2026 a joint ONCD, NSA and CISA statement, NSA advisory PP-26-4956 and industry statements prompted the owner to treat 256-bit elliptic curves as at risk now. The resulting proposal (*Post-Quantum Migration and Cryptography Rules*) sets rules for every package that signs, verifies or seals. Step 7 of its migration order says planned packages adopt from birth, naming "sealed store #15 (versioned, key IDs, context binding)".

The rules this package must meet:

| Rule | Text (abridged) | How this design meets it |
| --- | --- | --- |
| 1 | Every sealed format is versioned, carries an algorithm ID and a key ID; verifiers use an allow-list | Header bytes 4, 5 and 6 to 21; `SealedAlgorithmPolicy` |
| 2 | Two keys can be live during rotation | Key ring: one active key, any number of retired keys |
| 4 | No silent downgrade | Legacy formats open only when the caller passes `legacy:` |
| 5 | `import Crypto` is the API; no algorithm implemented in our code | Every primitive is a swift-crypto call |
| 9 | swift-crypto 5.2.0 or later | `Package.swift` floor |
| Algorithm table | Symmetric: AES-256-GCM or ChaChaPoly, 256-bit keys. Hash, MAC, KDF: **SHA-384/512 for new formats**; SHA-256 tolerated where a protocol fixes it | AES-256-GCM meets it. **HKDF and the fingerprint use SHA-256, which does not** (see *Least decided*) |

The owner also decided (2026-12-07) to "use the highest grade where we can… SHA-384/512 for new formats" wherever the portfolio controls both ends. This package controls both ends.

**Neighbouring packages.** SwiftSecureFileStore (1.1.0) is the file layer below: locking, atomic replace, permission checks, no external dependencies. SwiftKeychain (0.5.1) holds keys on Apple platforms but is not a dependency, because a 0.x type may not appear in a 1.x public API. A key-recovery package (gap #16) is planned to wrap the key ring later.

```
  swift-oauth          SwiftMCPClient       SwiftPushInbox       SwiftIdentity
  client credential    registration file    push history         TOTP secrets
  file; legacy blobs   legacy blobs         first to migrate     nothing deployed
        |                    |                    |                    |
        v                    v                    v                    v
  +-----------------------------------------------------------------------+
  |  SwiftSealedStore (planned)                                           |
  |  one header, key ring, per-seal derived key, typed context            |
  +-----------------------------------------------------------------------+
               |                                        |
               v                                        v
  +--------------------------------+      +--------------------------------+
  | SwiftSecureFileStore 1.1.0     |      | swift-crypto 5.2.0             |
  | locking, atomic replace,       |      | AES-256-GCM, HKDF, HMAC:       |
  | permission checks              |      | every primitive                |
  +--------------------------------+      +--------------------------------+
  [ Post-quantum rules 1, 2, 4, 5 and 9 set the format                    ]
```

Each consumer keeps its own key custody and hands the package a key; the package sits on the file layer and swift-crypto, under the post-quantum rules.

## The problem today

Four packages seal data with AES-GCM, each separately, and none can rotate a key without orphaning what it has written. All four write swift-crypto's `combined` form (12-byte nonce, ciphertext, 16-byte tag) with no header. Read from source on 2026-12-21:

| Package | Type | What it seals | Authenticated context | Key custody |
| --- | --- | --- | --- | --- |
| swift-oauth | `EncryptedFileClientStorage` | the OAuth client credential file | none | caller supplies a key |
| SwiftMCPClient | `EncryptedFileRegistrationStore` | the MCP registration file | none | **the same Keychain key as swift-oauth's file** |
| SwiftPushInbox | `AESGCMSealer` | push-notification history | none | Keychain, this device only |
| SwiftIdentity | `SealingKey` | one-time-code (TOTP) secrets, one per value | the subject, as AAD | key file or Keychain |

What can go wrong, worst first:

1. **No key ID, so no rotation.** Replacing a key orphans every blob written under it.
2. **One key, no context, two files.** A ciphertext from the swift-oauth file opens as the SwiftMCPClient file and fails only when decoding. Whether that is exploitable depends on the decoders; it is a missing defence, not a demonstrated attack.
3. **Four copies to review.** A security review should read one.
4. **No algorithm record.** Nothing in a blob says what made it, so nothing can refuse a wrong one.
5. **Nonce budget.** Random 96-bit nonces under one long-lived key are bounded by NIST's limit of 2^32 encryptions per key. For a file rewritten on each change that limit is far off in practice; it is a ceiling, not a near risk.

Deployed data: swift-oauth, SwiftMCPClient and SwiftPushInbox have blobs on disk that must keep opening. SwiftIdentity has none (owner, 2026-12-22), so its migration is a straight replacement.

## Design choices and where each comes from

Each choice traces to the objective (one reviewed format) or to a numbered post-quantum rule. *Owner* means decided and recorded; *Proposed* means it is the author's choice and nobody has committed to it.

| # | Choice | Follows from | Alternative rejected, and why | Decided by |
| --- | --- | --- | --- | --- |
| 1 | A sibling package above SwiftSecureFileStore | Keep the file layer free of external dependencies | A second product inside SwiftSecureFileStore: SwiftPM would resolve swift-crypto for every consumer | Owner |
| 2 | swift-crypto 5.2.0 or later for every primitive | Rule 5; Linux needs the same API as Apple platforms | CryptoKit directly: no Linux | Owner |
| 3 | AES-256-GCM only, with an algorithm byte for later | The rules' algorithm table; one algorithm is one thing to review | ChaChaPoly (all targets have AES hardware); AES-GCM-SIV (not offered by swift-crypto) | Owner |
| 4 | A fixed 66-byte header: magic, version, algorithm, key ID, salt, nonce | Rule 1 | No header (today's format) | Proposed |
| 5 | Key ID is a 16-byte HMAC fingerprint of the master key | Rule 1; a duplicate key is detectable at construction | Caller-chosen labels (can collide or lie); random IDs (need storage) | Owner |
| 6 | A key ring: one active key, any number of retired keys | Rule 2 | A single key; a fixed pair | Proposed |
| 7 | A key derived for every seal: HKDF with a fresh 32-byte salt stored in the header | Removes the per-key nonce ceiling; binds context into the key | Random nonces under the master key (revision 1) | Owner |
| 8 | A typed, length-prefixed `SealingContext` (namespace, purpose, optional subject) | Pain point 2: two files under one key must not swap | A free string such as `"totp-key:" + subject`, which can be ambiguous | Owner |
| 9 | Context bound twice: in the HKDF info and in the AAD | Defence in depth if either binding is wrong | Bind it once | Proposed |
| 10 | Wrong key, wrong context and a tampered header report one `authenticationFailed` | No oracle telling an attacker which check failed | Distinct errors per cause | Proposed |
| 11 | Old formats open only when the caller passes `legacy:`, and report `needsResealing` | Rule 4, no silent downgrade | Detect and accept old blobs automatically | Proposed |
| 12 | Key custody stays with the caller | A key stored beside its file protects nothing; SwiftKeychain is 0.x | Depend on SwiftKeychain | Proposed |
| 13 | macOS 14, iOS 17, tvOS 17, watchOS 10, visionOS 1, Linux | Owner asked for every platform | Apple-only | Owner |
| 14 | Review in two stages: a separate agent before 0.1.0, an outside cryptographer before 1.0 | The protocol layout is new composition, not a standard | One review, or none | Owner |

The chain of reasoning: the rules require a header with an algorithm and key ID (4, 5) and two live keys (6). One shared format means one review instead of four (1, 2, 3). The derived key (7) exists to lift the nonce ceiling and to put the context inside the key itself; the typed context (8, 9) exists because of the shared-key swap. Choices 10 and 11 follow from not leaking which check failed and not downgrading silently.

## Wire format and derivation

Every blob is a fixed 66-byte header, the ciphertext, and a 16-byte tag: 82 bytes of overhead. The context is never stored; it is supplied by the caller at open and fed to both HKDF and GCM. The API, the exact byte strings and the swift-crypto calls are in `AdversarialReview-CodeAppendix.txt`.

| Bytes | Field | Stored | In HKDF info | HKDF salt | In AAD |
| --- | --- | --- | --- | --- | --- |
| 0–3 | magic `SEAL` | yes | yes | | yes |
| 4 | format version `0x01` | yes | yes | | yes |
| 5 | algorithm (`0x01` = AES-256-GCM) | yes | yes | | yes |
| 6–21 | key ID, 16 bytes | yes | yes | | yes |
| 22–53 | salt, 32 random bytes | yes | | yes | yes |
| 54–65 | nonce, 12 random bytes | yes | | | yes |
| — | encoded context | **no** | yes | | yes |
| 66 … | ciphertext | yes | | | |
| last 16 | GCM tag | yes | | | |

**The steps of a seal:**

1. Compute the key ID: HMAC-SHA-256 of a fixed label under the master key, first 16 bytes.
2. Draw a 32-byte salt and a 12-byte nonce from the system random source.
3. Derive a one-use 32-byte key: HKDF-SHA256 with the master key as input, the salt as salt, and info = the label "SwiftSealedStore v1", then header bytes 0–21, then the encoded context.
4. Encrypt with AES-256-GCM under the derived key and the nonce, authenticating the whole 66-byte header followed by the encoded context.

**The encoded context** is a version byte `0x01`, then a length byte and the namespace, a length byte and the purpose, then `0x00` for no subject or `0x01`, a length byte and the subject. Namespace and purpose are 1–64 characters from `a-z 0-9 . -`; the subject is any UTF-8 up to 128 bytes. Because each field is length-prefixed, ("a", "b:c") and ("a:b", "c") cannot encode alike.

**Opening** checks length, magic, version and the algorithm allow-list, looks the key ID up in the ring, derives the key, and opens. Any failure from that point (wrong key, wrong context, edited header, edited ciphertext) is the single error `authenticationFailed`. An unknown key ID is reported separately, since the ID is in the clear anyway.

**Legacy blobs** (swift-crypto `combined`, no header) open only when the caller passes `legacy:`. A blob that starts with `SEAL` is tried as format 1 first, then as legacy if the caller opted in; a random legacy nonce starts with `SEAL` with probability 2^-32.

## Threat model

The adversary is assumed to read and write the sealed files, or the database field holding a value, but not to hold the master key or run code in the process. The proposal states the protections; the gaps below are what it does not claim, several of them not written down anywhere until now.

| Attack | Defended? | By what |
| --- | --- | --- |
| Read a blob's plaintext without the key | Yes | AES-256-GCM |
| Edit any byte of header, ciphertext or tag | Yes | GCM tag over header and context; header also feeds the derived key |
| Truncate a blob | Yes | Length check, then the tag |
| Move a blob to another context (the swift-oauth / SwiftMCPClient swap) | Yes | Context in the derived key and in the AAD |
| Swap the key ID to point at another ring key | Yes | Key ID feeds the derived key and the AAD |
| Learn which check failed | Partly | One `authenticationFailed`, but an unknown key ID is its own error |
| **Replace a file with an older valid blob for the same context** | **No** | Nothing: no counter or version in the format |
| **Delete a file** | **No** | A missing file reads as "no data yet" |
| Learn the plaintext length | No | Ciphertext length equals plaintext length |
| Link blobs sealed under the same key | No | Key ID is in the clear |
| Test a guessed weak key offline | No, by design | Keys must be random 256-bit; a password-derived key is forbidden by the guide, not by the API |
| **Craft one blob that opens under two different keys** | Not addressed | GCM is not key-committing; see *Least decided* |
| Use a compromised retired key | No | Retired keys never expire |
| Read the key from disk or memory | Out of scope | Key custody is the caller's |

The rollback gap matters most for the swift-oauth credential file: an attacker who saved an earlier copy can restore an older client registration, and it opens cleanly. Whether that is harmful depends on what the consumer stores; it is not stated in the proposal.

## Least decided, ranked

The least settled point is also the cheapest to change: the hash under HKDF and the fingerprint. Ranked by how much a wrong answer would cost once blobs are on disk:

1. **SHA-256 or SHA-384 for HKDF and the key ID.** The portfolio rules say "SHA-384/512 for new formats; SHA-256 tolerated where a protocol fixes it", and the owner chose the highest grade wherever both ends are ours. Here both ends are ours and no protocol fixes SHA-256, so the design as written breaks the portfolio's own rule. Switching now changes two calls and nothing on disk (appendix, part E). The cost is test truth: RFC 5869 publishes SHA-256 vectors only, so SHA-384 needs another independent source (Project Wycheproof is believed to publish HKDF-SHA384 vectors; unverified). *Author's lean: SHA-384.*
2. **Rollback is undefended.** An older valid blob for the same context opens cleanly. Options: state it as out of scope in the guide; let consumers put a generation number in the context subject; or add a counter, which needs storage the package does not have. *Author's lean: document it, and say which of the four consumers it matters to.*
3. **Whether the derived key earns its 32 bytes.** The owner decided it. But its first reason, the 2^32 nonce ceiling, is distant for these stores, and its second, context binding, is already done by the AAD. What remains is master-key isolation and the comfort of a one-use key. A reviewer should say whether the custom info layout adds more risk than it removes.
4. **Key commitment.** AES-GCM lets a crafted ciphertext open under two different keys. Here every key belongs to one user and the key ID selects one key, so the attack looks out of reach, but nobody has argued that properly. A fix would change the format (for example, derive 64 bytes and store a 32-byte commitment).
5. **Is an unknown key ID a distinct error?** The design collapses wrong key, wrong context and edited header into one error, but a test in the proposal expects "unknown key ID" separately. An attacker who edits the key ID can tell the two apart. The ID is public, so this may not matter; it has not been decided.
6. **Is the double binding worth its complexity?** Context goes into both info and AAD; header bytes 0–21 go into info and the whole header into AAD. Each binding is cheap, but every one is a layout a second implementation must match exactly.
7. **Legacy migration reuses the master key raw.** During a consumer's legacy window the same key is the HKDF input for new blobs and the raw AES-GCM key for old ones. It only decrypts raw, never encrypts, so this looks acceptable; it is not written down.
8. **Context collisions between packages.** Two packages choosing the same namespace and purpose recreate the swap. The defence is a convention (namespace = package name) and a per-migration test, with no registry.

## Open questions

### For the owner

1. **SHA-384 for HKDF and the key ID?** The portfolio rule and your 2026-12-07 decision both point to it, and nothing is deployed yet.
2. **Does rollback matter for any consumer?** For example, could restoring an older swift-oauth client file or SwiftPushInbox history cause harm, or is "the attacker can write my files" already game over for these?
3. **Who is the outside cryptographic reviewer, and when?** 1.0.0 is gated on that review; without a name it has no date.
4. **Is the 16 MiB cap right?** Does any planned consumer (the vault holding financial data was the original motive) need larger values or streaming?
5. **Is the vault a consumer of this package?** If so, its needs (size, rollback, many values under one key) should shape 0.1.0, not arrive after 1.0.
6. **Is tvOS and watchOS support for a real consumer, or ahead of need?** It costs a simulator run on every release.
7. **Should retired keys carry a removal date in 1.0?** It is listed as a future direction; adding it later is additive, but a ring that never forgets a compromised key is the default until then.

### For the reviewer

1. Is the HKDF info string unambiguous as built: an unprefixed ASCII label, a fixed 22-byte header slice, then a self-delimiting context?
2. Is a 16-byte truncated HMAC an adequate key identifier, given the ring also refuses duplicates?
3. Does binding the context into both the derived key and the AAD add protection, or only layout to get wrong?
4. Does this use need key commitment, given every key belongs to one user and the key ID selects one key?
5. Should an unknown key ID be indistinguishable from an authentication failure?
6. With a one-use derived key, the nonce could be fixed. The design keeps a random nonce so any standard AES-GCM implementation can open the blob given the derived key. Is that the right trade?
7. Is trying a `SEAL`-prefixed blob as format 1 first, then as legacy, safe during a migration window?
8. Is there a standard construction this should simply adopt instead of composing its own? Tink's AES-GCM-HKDF streaming key type and age's per-file key derivation are the nearest the author knows of; neither was evaluated in the proposal.

## Sources

All are in the owner's repositories, read 2026-12-22:

- `SwiftSealedStore/project/plans/proposals/SealedStore.md`, revision 3 (the design)
- `SwiftSealedStore/project/docs/technical/AdversarialReview-CodeAppendix.txt` (API, byte strings, swift-crypto calls)
- `development-guidelines-project/plans/proposals/PostQuantumMigration.md` (rules 1–9, algorithm table, owner decision 7, migration step 7)
- `SwiftSealedStore/project/master_plan.md` and `HANDOFF.md` (owner decisions of 2026-12-21 and 2026-12-22)

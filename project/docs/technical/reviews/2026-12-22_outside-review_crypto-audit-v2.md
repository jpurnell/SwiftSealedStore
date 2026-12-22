# Cryptographic Audit and Architectural Assessment of SwiftSealedStore (Specification Revision 3)

## 1. Executive Context and Architectural Scope

SwiftSealedStore is a planned Swift package designed to unify four disparate, insecure at-rest encryption implementations across an enterprise portfolio into a single, standardized, audit-ready cryptographic format. As documented in the design specification (Revision 3, dated 2026-12-22), the package resolves Stack-Map Gap #15 (*shared at-rest encryption*) and implements the mandate set forth in the Post-Quantum Migration and Cryptography Rules.

The post-quantum migration framework—driven by joint directives from the ONCD, NSA (Advisory PP-26-4956), and CISA—requires all portfolio packages to eliminate legacy 256-bit elliptic curve vulnerabilities and enforce explicit cryptographic governance. SwiftSealedStore is designated under Step 7 of the migration order to adopt post-quantum compliance from birth.

### 1.1 Architectural Layering and Consumer Topology

SwiftSealedStore sits directly above two low-level components: `SwiftSecureFileStore` (version 1.1.0), which provides file locking, atomic replacement, and permission checks without external dependencies; and `swift-crypto` (version 5.2.0 or later), which supplies all underlying cryptographic primitives. Higher-level consumers hand master keys to SwiftSealedStore, leaving key custody to the callers.

The package unifies four primary consumer implementations across the portfolio:

* **`swift-oauth` (`EncryptedFileClientStorage`)**: Encrypts OAuth client credential files on disk. Currently maintains legacy un-versioned blobs without key identification or context binding.
* **`SwiftMCPClient` (`EncryptedFileRegistrationStore`)**: Encrypts Model Context Protocol (MCP) registration files. Shares the same Keychain master key as `swift-oauth`, creating cross-file substitution risks under legacy implementations.
* **`SwiftPushInbox` (`AESGCMSealer`)**: Encrypts push-notification history. Scheduled as the first active consumer migration target.
* **`SwiftIdentity` (`SealingKey`)**: Encrypts time-based one-time password (TOTP) secrets individually using subject strings as Authenticated Additional Data (AAD). Because no production data is currently deployed, its migration represents a clean replacement.

### 1.2 Portfolio Migration Requirements

The architecture must strictly satisfy five core rules established in the post-quantum mandate:

* **Rule 1 (Explicit Format Metadata)**: Every sealed format must be explicitly versioned, carry a standardized algorithm identifier, and include a key fingerprint. Verifiers must validate algorithm IDs against an allow-list (`SealedAlgorithmPolicy`) rather than trusting header bytes.
* **Rule 2 (Key Rotation Support)**: The system must support active key rotation by maintaining a `SealingKeyRing` containing one active key for encrypting new payloads and multiple retired keys capable of decrypting historical payloads.
* **Rule 4 (No Silent Downgrades)**: Legacy un-versioned ciphertext formats must never open automatically. Historical payloads can only be processed when callers explicitly supply a `legacy:` configuration parameter, returning an explicit `needsResealing` flag upon successful decryption.
* **Rule 5 (No Custom Primitive Implementations)**: The package must import all cryptographic operations directly from `swift-crypto` version 5.2.0 or later (utilizing Apple CryptoKit on Apple platforms and BoringSSL on Linux), avoiding custom primitive code.
* **Rule 9 (Dependency Floor)**: Enforce a strict minimum dependency floor of `swift-crypto` 5.2.0 across all target platforms.

---

## 2. Wire Format and Cryptographic Derivation Analysis

The proposed wire format establishes a rigid 66-byte binary header prepended to every encrypted payload. The total overhead per sealed blob is exactly 82 bytes (66-byte header plus 16-byte AES-GCM authentication tag), resulting in a minimum valid payload length of 82 bytes for an empty plaintext.

### 2.1 Binary Header Layout

The 66-byte binary header is laid out strictly in big-endian byte order. The fields, byte offsets, and cryptographic handling for each component are detailed in the following specification table:

| Byte Offset | Field Size | Field Name | Stored in Header | Fed to HKDF Info | Included in HKDF Salt | Bound in AES-GCM AAD |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **0–3** | 4 bytes | Magic ASCII Header (`"SEAL"`) | Yes | Yes | No | Yes |
| **4** | 1 byte | Format Version (`0x01`) | Yes | Yes | No | Yes |
| **5** | 1 byte | Algorithm ID (`0x01` = AES-256-GCM) | Yes | Yes | No | Yes |
| **6–21** | 16 bytes | Key ID (Master Key HMAC Fingerprint) | Yes | Yes | No | Yes |
| **22–53** | 32 bytes | Per-Seal Random Salt | Yes | No | Yes | Yes |
| **54–65** | 12 bytes | Per-Seal Random Nonce | Yes | No | No | Yes |
| **N/A** | Variable | Encoded Context (`encodedContext`) | **No** | Yes | No | Yes |
| **66…** | N bytes | Payload Ciphertext | Yes | No | No | No |
| **66+N** | 16 bytes | AES-GCM Authentication Tag | Yes | No | No | No |

### 2.2 Serialization of Cryptographic Context

To eliminate domain-overlap attacks and prevent cross-file ciphertext swapping, contexts are represented as typed `SealingContext` structures. Each context is serialized into a byte sequence (`encodedContext`) using explicit length-prefixing:

* **Format Version**: Fixed byte `0x01`.
* **Namespace Field**: 1-byte length prefix (`UInt8`), followed by 1 to 64 ASCII characters restricted to `[a-z 0-9 . -]`.
* **Purpose Field**: 1-byte length prefix (`UInt8`), followed by 1 to 64 ASCII characters restricted to `[a-z 0-9 . -]`.
* **Subject Field**: Marker byte `0x00` if absent; or marker byte `0x01`, 1-byte length prefix (`UInt8`), and 0 to 128 UTF-8 bytes if present.

The strict length-prefixing guarantees structural uniqueness. For example, a context with namespace `"a"` and purpose `"b:c"` serializes to distinct bytes compared to namespace `"a:b"` and purpose `"c"`, completely eliminating ambiguity in variable-length field parsing.

### 2.3 Key Derivation and Authenticated Encryption Sequence

Encryption follows a strict multi-step cryptographic sequence using `swift-crypto` primitives:

1. **Key Identifier Calculation**: The 16-byte `SealingKeyID` is derived by taking the first 16 bytes of an HMAC computed over the fixed label `"SwiftSealedStore key id v1"` using the 256-bit master key:

```text
KeyID = HMAC-SHA-384(K_master, "SwiftSealedStore key id v1")[0..15]
```

2. **Entropy Generation**: Generate 32 bytes of cryptographically secure random data for the HKDF salt (`S`) and 12 bytes of random data for the AES-GCM nonce (`N`).

3. **HKDF Information Construct**: Assemble the HKDF `info` byte array by concatenating the fixed ASCII label `"SwiftSealedStore v1"`, the first 22 bytes of the header (magic bytes, version, algorithm ID, and key ID), and the binary `encodedContext`:

```text
info = "SwiftSealedStore v1" || header[0..21] || encodedContext
```

4. **Per-Seal Key Derivation**: Derive a single-use 256-bit symmetric key (`K_derived`) using HKDF-SHA384:

```text
K_derived = HKDF-SHA384(ikm = K_master, salt = S, info = info, outputByteCount = 32)
```

5. **AEAD Encryption**: Encrypt the plaintext using AES-256-GCM under `K_derived` and nonce `N`. Authenticated Additional Data (`AAD`) should be simplified to bind header bytes `0..65`:

```text
AAD = header[0..65]
Ciphertext, Tag = AES-256-GCM.Seal(K_derived, N, Plaintext, AAD)
```

---

## 3. Cryptographic Review Findings & Technical Vulnerability Assessment

This section addresses the eight formal cryptographic questions posed for external adversarial review.

### 3.1 Unambiguous HKDF Info Serialization

> **Reviewer Question 1**: *Is the HKDF info string unambiguous as built: an unprefixed ASCII label, a fixed 22-byte header slice, then a self-delimiting context?*

**Finding: PASS (Structurally Unambiguous)**.

The construction of `info` is cryptographically sound and immune to canonicalization or framing collisions. The breakdown of its components confirms zero structural ambiguity:

* **Fixed ASCII Label**: `"SwiftSealedStore v1"` (exactly 19 ASCII bytes, no null terminator).
* **Fixed Header Slice**: `header[0..<22]` (exactly 22 bytes containing magic bytes, format version, algorithm ID, and 16-byte Key ID).
* **Self-Delimiting Context**: `encodedContext` opens with a fixed version byte (`0x01`), followed by 1-byte length prefixes preceding each dynamic string (`namespace`, `purpose`, and optional `subject`).

Because the prefix preceding `encodedContext` is strictly fixed at 19 + 22 = 41 bytes, and `encodedContext` carries explicit internal length markers, no two distinct inputs `(K_master, header[0..21], context)` can generate identical `info` byte sequences.

### 3.2 Key Identifier Collision Resistance and HMAC Truncation

> **Reviewer Question 2**: *Is a 16-byte truncated HMAC an adequate key identifier, given the ring also refuses duplicates?*

**Finding: PASS (Adequate with Birthday Bound Safety)**.

Truncating HMAC-SHA-384 to 16 bytes (128 bits) provides a 128-bit security margin against target collision and a `2^64` birthday bound against random collisions.

In the context of a local key ring managed by `SealingKeyRing`, the number of master keys actively retained during key rotation is small (typically under 100 keys). A `2^64` collision bound ensures that the probability of generating duplicate key identifiers across master keys is mathematically infinitesimal. Furthermore, `SealingKeyRing` enforces key ID uniqueness at initialization, throwing a runtime error if a duplicate key ID is detected. Truncating to 16 bytes saves 16 bytes per header payload while maintaining robust cryptographic isolation.

### 3.3 Redundancy of Dual Context Binding (HKDF Info + AAD)

> **Reviewer Question 3**: *Does binding the context into both the derived key and the AAD add protection, or only layout to get wrong?*

**Finding: ARCHITECTURAL REDUNDANCY (High Implementation Friction)**.

Binding `encodedContext` into both the HKDF derivation `info` parameter and the AES-GCM `AAD` represents double authentication without incremental security gain:

1. **HKDF Derivation Binding**: Incorporating context into HKDF `info` derives a per-seal key (`K_derived`) tied exclusively to that context. Attempting to decrypt the ciphertext under a different context derives an entirely different key `K_derived'`, causing AES-GCM authentication to fail during tag verification.
2. **AES-GCM AAD Binding**: Incorporating context into `AAD` causes AES-GCM authentication to evaluate the MAC over `encodedContext`.

Because context binding inside HKDF already guarantees complete key isolation across contexts, secondary binding inside AAD adds no security boundary. Instead, it forces foreign implementations or secondary toolchains to replicate complex dual-serialization logic across two distinct cryptographic primitive inputs.

> **Architectural Recommendation**: Retain `encodedContext` in HKDF `info` (where key isolation occurs) and simplify `AAD` to strictly authenticate `header[0..<66]`.

### 3.4 AEAD Key Commitment Analysis

> **Reviewer Question 4**: *Does this use need key commitment, given every key belongs to one user and the key ID selects one key?*

**Finding: PASS FOR SINGLE-USER MODEL (Low Exploitation Risk)**.

Standard AES-GCM is non-committing; under certain conditions, an attacker can craft a malicious ciphertext and tag that successfully decrypts to valid plaintexts under two distinct secret keys.

In SwiftSealedStore, key commitment vulnerabilities are mitigated by two system boundaries:

* **Single-User Key Ring**: Every `SealingKeyRing` is private to an individual user device or isolated storage container.
* **Explicit Key Identifier Lookup**: The 16-byte `keyID` stored at byte offsets 6–21 explicitly selects a single master key from the ring *prior* to derivation. An attacker cannot force the decoder to attempt decryption under an arbitrary secondary key unless a key ID collision occurs (`p <= 2^-64`).

Key commitment would only become essential if SwiftSealedStore were expanded to multi-tenant shared key rings where untrusted third parties supply ciphertexts meant for distinct key holders. For the current single-user threat model, adding commitment tags (e.g., deriving 64 bytes to store a 32-byte commitment tag) would inflate header overhead without providing meaningful protection.

### 3.5 Side-Channel Analysis of Unknown Key ID Error Distinction

> **Reviewer Question 5**: *Should an unknown key ID be indistinguishable from an authentication failure?*

**Finding: PASS (Safe Side-Channel Profile)**.

The design specification establishes that failures during MAC verification, context mismatch, or header tampering throw a uniform `SealedStoreError.authenticationFailed` error. Conversely, an unrecognized key ID throws `unknown key ID`.

This distinction does **not** leak secret state. Because `keyID` is stored unencrypted in plain view at bytes 6–21 of the 66-byte header, any adversary with read access to the encrypted storage file can extract the 16-byte key ID directly without performing any cryptographic operations. Differentiating missing key metadata from cryptographic authentication failure significantly improves developer diagnostics without introducing an oracle vulnerability.

### 3.6 Nonce Selection: Random Nonces under Derived Keys

> **Reviewer Question 6**: *With a one-use derived key, the nonce could be fixed. The design keeps a random nonce so any standard AES-GCM implementation can open the blob given the derived key. Is that the right trade?*

**Finding: PASS (Optimal Interoperability Trade-off)**.

Because HKDF incorporates a fresh 32-byte random salt (`S`) for every seal, `K_derived` is cryptographically unique per encryption event. Consequently, fixing the AES-GCM nonce to a static 12-byte zero sequence (`0x00...00`) would be mathematically safe and avoid nonce exhaustion risks.

However, retaining a 12-byte cryptographically random nonce is the superior architectural choice:

* **Primitive Compatibility**: Standard Apple CryptoKit (`AES.GCM.seal`) and BoringSSL APIs automatically generate and require 12-byte nonces. Enforcing a zero nonce would require wrapping standard APIs in custom non-standard primitives, risking developer implementation errors.
* **Defense-in-Depth**: If an implementation defect causes the HKDF salt generator to output duplicate salts, random 12-byte nonces prevent catastrophic AES-GCM key-nonce reuse disasters.
* **Negligible Overhead**: 12 bytes represents less than 15% of the 82-byte header overhead.

### 3.7 Legacy Format Migration and SEAL Magic Byte Collisions

> **Reviewer Question 7**: *Is trying a SEAL-prefixed blob as format 1 first, then as legacy, safe during a migration window?*

**Finding: PASS WITH OPT-IN REQUIREMENT**.

During consumer migration windows, legacy blobs (`swift-crypto` combined form: 12-byte nonce || ciphertext || 16-byte tag) must be decrypted using the legacy master key path.

When callers pass `legacy: .combinedAESGCM(...)`, the decoder attempts version 1 parsing first. A legacy blob will only be misidentified as a version 1 payload if its first 4 bytes (the legacy nonce) match the ASCII string `"SEAL"` (`0x53 0x45 0x41 0x4C`).

* **Collision Probability**: The probability of a random 12-byte nonce starting with `"SEAL"` is `2^-32` (approx 2.32 x 10^-10).
* **Fallback Safety**: If a collision occurs, version 1 parsing will proceed to evaluate format version (`0x01`) and algorithm ID (`0x01`). If those bytes also match by chance, AES-GCM tag verification under the HKDF derived key will fail with probability `1 - 2^-128`, causing the decoder to safely fall back to legacy decryption.

Because legacy fallback is strictly opt-in via the `legacy:` API parameter, automatic un-versioned downgrades are prevented in accordance with Rule 4.

### 3.8 Evaluation Against Standard Constructions (Google Tink & age)

> **Reviewer Question 8**: *Is there a standard construction this should simply adopt instead of composing its own? Tink's AES-GCM-HKDF streaming key type and age's per-file key derivation are the nearest the author knows of; neither was evaluated in the proposal.*

**Finding: CUSTOM COMPOSITION RATIONALE VALIDATED**.

Adopting established standard constructions such as Google Tink (`AES-GCM-HKDF`) or the `age` encryption specification was evaluated against portfolio requirements:

* **Google Tink (`AES-GCM-HKDF`)**: Tink provides robust streaming AEAD primitives and key management. However, Tink relies on a heavy cross-platform runtime that violates Rule 5 (requiring all operations to run strictly through `swift-crypto`). Furthermore, Tink's binary frame structure does not natively support `SealingContext` domain separation without custom wrapper layers.
* **`age` Encryption Format**: `age` is optimized for asymmetric public-key file encryption, utilizing X25519 key exchange, HKDF-SHA256, and ChaCha20-Poly1305. Adopting `age` would introduce unnecessary asymmetric header parsing and Bech32 key encoding overhead for a strictly symmetric at-rest storage requirement.

SwiftSealedStore's 66-byte composition represents the minimal necessary structure to enforce Rules 1, 2, 4, 5, and 9 natively within `swift-crypto`.

---

## 4. Strategic Recommendations for Package Ownership

This section provides explicit recommendations for the seven operational decisions facing the package owner.

### 4.1 Adopt SHA-384 for HKDF and Key ID Immediately

* **Owner Question 1**: *SHA-384 for HKDF and the key ID? The portfolio rule and your 2026-12-07 decision both point to it, and nothing is deployed yet.*
* **Recommendation**: **ADOPT SHA-384 IMMEDIATELY**.
* **Rationale**: The post-quantum migration guidelines and the owner's decision of 2026-12-07 explicitly mandate SHA-384/512 for all new formats where the portfolio controls both endpoints. Because SwiftSealedStore is currently in proposal stage with zero deployed version 1 data, adopting SHA-384 requires updating exactly two function invocations in `SealedFormat.swift`:

```swift
// Updated snippet enforcing SHA-384
let mac = HMAC<SHA384>.authenticationCode(for: label, using: masterKey)
let derived = HKDF<SHA384>.deriveKey(inputKeyMaterial: masterKey, salt: salt, info: info, outputByteCount: 32)
```

This avoids forcing a breaking format version bump (from `0x01` to `0x02`) post-deployment. Test suites must import HKDF-SHA384 vectors from Project Wycheproof to supplement standard RFC 5869 SHA-256 vectors.

### 4.2 Document Rollback Vulnerabilities and Establish Consumer Guidance

* **Owner Question 2**: *Does rollback matter for any consumer? For example, could restoring an older swift-oauth client file or SwiftPushInbox history cause harm, or is "the attacker can write my files" already game over for these?*
* **Recommendation**: **DOCUMENT AS OUT-OF-SCOPE & ENFORCE MONOTONIC COUNTERS IN CONSUMERS**.
* **Rationale**: SwiftSealedStore headers contain no monotonic counter or sequence version. An attacker with disk write access can replace an encrypted file (e.g., `swift-oauth` client credentials) with a previously valid ciphertext sealed under the exact same context. For OAuth credential stores, restoring revoked client secrets enables unauthorized authentication replay attacks.
* **Action Item**: Keep container-level anti-rollback out of the core package (as it lacks stateful index storage). Mandate in package documentation that sensitive consumers include an incremental generation counter or ISO-8601 timestamp within the `subject` string of `SealingContext` (e.g., `subject: "gen:42"`).

### 4.3 Secure Outside Cryptographic Reviewer Prior to 0.1.0 Tagging

* **Owner Question 3**: *Who is the outside cryptographic reviewer, and when? 1.0.0 is gated on that review; without a name it has no date.*
* **Recommendation**: **APPOINT REVIEWER BEFORE 0.1.0 AND SCHEDULE AUDIT WINDOW**.
* **Rationale**: Gating version 1.0.0 on an external audit without securing a reviewer unanchors the release timeline across all four dependent consumer migrations. The owner must select an independent cryptographic auditing firm during the 0.1.0 development phase to ensure audit completion prior to tagging 1.0.0.

### 4.4 Audit Planned Vault Payload Sizes and Provide Streaming APIs

* **Owner Question 4**: *Is the 16 MiB cap right? Does any planned consumer (the vault holding financial data was the original motive) need larger values or streaming?*
* **Recommendation**: **RETAIN 16 MiB CAP FOR `SealedFile.read` BUT ADD STREAMING IN 0.1.0**.
* **Rationale**: `SealedFile.read` enforces a default maximum payload limit of 16 MiB (`maxSize = 16 * 1024 * 1024`) to protect against memory exhaustion attacks. However, if the financial vault consumer stores large database archives or binary backups, loading entire payloads into memory will cause iOS/tvOS out-of-memory jetsams.
* **Action Item**: Retain `16 MiB` as the safe default for in-memory file reads, but introduce a chunked streaming reader/writer API (`SealedStreamReader` / `SealedStreamWriter`) prior to 1.0.0 stabilization.

### 4.5 Formalize Vault Requirements in Version 0.1.0

* **Owner Question 5**: *Is the vault a consumer of this package? If so, its needs (size, rollback, many values under one key) should shape 0.1.0, not arrive after 1.0.*
* **Recommendation**: **FORMALLY INCORPORATE VAULT REQUIREMENTS INTO 0.1.0 SCOPE**.
* **Rationale**: If the financial vault joins as a consumer post-1.0.0, its requirements (large payloads, anti-rollback validation, multi-value indexing) will force breaking changes onto the `SealingContext` or header layout. Vault design input must be finalized during the current 0.1.0 review window.

### 4.6 Trim Unused Target Platforms (tvOS / watchOS)

* **Owner Question 6**: *Is tvOS and watchOS support for a real consumer, or ahead of need? It costs a simulator run on every release.*
* **Recommendation**: **DEPRECATE tvOS AND watchOS FROM INITIAL 0.1.0 TARGETS**.
* **Rationale**: None of the four initial consumer packages (`swift-oauth`, `SwiftMCPClient`, `SwiftPushInbox`, `SwiftIdentity`) operate on tvOS or watchOS. Maintaining simulator build targets on CI for unused platforms increases test execution latency and maintenance costs. Re-add platform targets only when a consumer explicitly demands them.

### 4.7 Introduce Key Retirement Expiration Metadata

* **Owner Question 7**: *Should retired keys carry a removal date in 1.0? It is listed as a future direction; adding it later is additive, but a ring that never forgets a compromised key is the default until then.*
* **Recommendation**: **ADD OPTIONAL DEPRECATION DATES TO `SealingKeyRing` IN 1.0.0**.
* **Rationale**: A `SealingKeyRing` that retains retired master keys indefinitely preserves a permanent decryption window if a retired key is compromised. Adding optional expiration metadata (`retiredUntil: Date?`) allows key rings to automatically reject ancient keys post-migration window, limiting compromise exposure.

---

## 5. Comparative Architectural Analysis

The structural distinctions between SwiftSealedStore Revision 3 (both as proposed and as recommended by this audit) and alternative cryptographic frameworks are evaluated in the comparative matrix below:

| Feature Dimension | SwiftSealedStore (Prop. Rev 3) | SwiftSealedStore (Audit Recommended) | Google Tink (AES-GCM-HKDF) | `age` File Encryption |
| :--- | :--- | :--- | :--- | :--- |
| **KDF Hash Function** | SHA-256 | **SHA-384** | SHA-256 | HKDF-SHA256 |
| **Header Overhead** | 82 bytes (66 header + 16 tag) | **82 bytes** | 20+ bytes (variable frame) | 120+ bytes (armored/header) |
| **Context Binding** | Dual (HKDF Info + AAD) | **Single (HKDF Info Only)** | Single (Associated Data) | Out-of-band Recipient |
| **Key Identifier** | 16-byte Truncated HMAC | **16-byte Truncated HMAC** | 4-byte Key ID Prefix | Ephemeral X25519 PubKey |
| **Key Rotation** | `SealingKeyRing` (Active/Retired) | **`SealingKeyRing` + Expiration** | `KeysetHandle` Rotation | Multiple Recipient Stanzas |
| **Rollback Defense** | None (Documented out-of-scope) | **Consumer Subject Counters** | None | None |
| **Dependency Floor** | `swift-crypto` 5.2.0 | **`swift-crypto` 5.2.0** | Tink Runtime C++/Java | Custom Go/Rust crates |

---

## 6. Actionable Implementation Roadmap

To execute the findings of this cryptographic audit, the development sequence must proceed through three structured milestones:

### 6.1 Phase 1: Core Format Refinement (Milestone 0.1.0-alpha)

1. **SHA-384 Conversion**: Update `HMAC<SHA256>` and `HKDF<SHA256>` to `SHA384` across all key derivation routines.
2. **AAD Simplification**: Remove `encodedContext` from `AES.GCM.seal` authentication data, updating `AAD` to strictly bind `header[0..<66]`.
3. **Test Suite Expansion**: Incorporate Project Wycheproof HKDF-SHA384 test vectors and explicit context collision test cases.

### 6.2 Phase 2: Consumer Integration & API Stabilization (Milestone 0.1.0-beta)

1. **Streaming Interface**: Implement `SealedStreamReader` and `SealedStreamWriter` for payloads exceeding the 16 MiB in-memory threshold.
2. **Platform Streamlining**: Update `Package.swift` to focus on macOS 14, iOS 17, visionOS 1, and Linux.
3. **Migration Verification**: Validate legacy decryption paths for `swift-oauth`, `SwiftMCPClient`, and `SwiftPushInbox`.

### 6.3 Phase 3: External Audit & Release Tagging (Milestone 1.0.0)

1. **Independent Cryptographic Audit**: Engage external cryptographer to review finalized 0.1.0 codebase against this specification.
2. **Production Gate Verification**: Confirm zero silent downgrade paths and verify key retirement expiration policies.
3. **Tag Release 1.0.0**: Publish final production release to enterprise portfolio.

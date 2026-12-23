# SwiftSealedStore Master Plan

**Purpose:** Source of truth for what this package is, its architecture and its roadmap.
**Last Updated:** 2026-12-22, evening: reconciled for **0.1.0**. Module structure and key-type tables now describe the shipped code (the planned list named seven files and the key ID as HMAC-SHA-256; both were stale); roadmap items 1 to 4 struck through as done; a Current Status section added; the separate-agent review's outcome recorded. Earlier the same day: Revision 4 of the design written after the outside review and the standard-constructions investigation, and **approved** the same day (key commitment and `SealedManifest` added on the owner's answers); no implementation beyond the scaffold's header constants (which describe revision 3's 66-byte header and will change). Reconciled: mission, data flow, decisions and roadmap now describe revision 4; revision 3's statements struck through where they changed. Later the same day: SwiftSecureFileStore 1.2.0 (streamed read and replace) released; dependency and roadmap reconciled.

---

## Project Overview

### Mission
One reviewed way to encrypt a value or a file at rest with a symmetric key, so every package that seals local data does it the same way: AES-256-GCM in Tink's streaming segment layout under a versioned header carrying an algorithm and a key ID, a derived key (HKDF-SHA384) for every seal, a typed context bound into each blob, streamed large files, rollback detection through consumer-held freshness anchors (one anchor for many files through `SealedManifest`), key commitment, and retired keys that expire. It closes stack-map gap #15 ("Shared at-rest encryption", capability `sealed-store`) and implements rules 1, 2 and 4 of the post-quantum migration proposal.

### Target Users
- VaultMCP's restricted tier (banking, insurance, credentials, medical documents), confirmed as a consumer by the owner 2026-12-22; its needs (many files, large files, rollback) shape 0.1.0.
- The four packages that each seal data separately today: swift-oauth (`EncryptedFileClientStorage`), SwiftMCPClient (`EncryptedFileRegistrationStore`), SwiftPushInbox (`AESGCMSealer`), SwiftIdentity (`SealingKey`). They migrate one at a time, after this ships.
- Any later package or app that stores a secret on disk and has a key.

### Key Differentiators
- Symmetric only; no public-key encryption. No algorithm is implemented here: `import Crypto` is the API.
- Key custody is **not** here. The caller loads keys (Keychain, a file, a secrets manager); this package never depends on SwiftKeychain (0.x).
- Opens the old unversioned formats only when the caller asks (`legacy:`), never by default.

---

## Architecture

### Technology Stack
- **Language:** Swift 6.2 manifest; strict concurrency. **Platforms:** macOS 14, iOS 17, tvOS 17, watchOS 10, visionOS 1, and Linux.
- **Dependencies:** SwiftSecureFileStore ~~1.1.0~~ **1.2.0** or later (file locking, atomic replace, permission checks; 1.2.0 adds streamed read and replace, released 2026-12-22); swift-crypto 5.2.0 or later; swift-docc-plugin.
- **Testing:** Swift Testing. Reference truth is independent of this code: Wycheproof (HKDF-SHA384, HMAC-SHA-384, AES-GCM), NIST SP 800-38D, Tink's streaming vectors for the segment layer, and a Python `cryptography` oracle; see the proposal's section 10. (~~RFC 5869 HKDF vectors~~: SHA-256 only, so they no longer apply.)

### Module Structure (as shipped in 0.1.0)

```
Sources/SwiftSealedStore/
├── SealedFormat.swift        header layout, SealedHeaderFields, SealedAlgorithmPolicy, SealID
├── SealedDerivation.swift    HKDF-SHA384: segment key and key commitment (internal)
├── SealedSegments.swift      Tink's segment layer: capacities, nonces, seal/open (internal)
├── SealingKeyID.swift        HMAC-SHA-384 fingerprint
├── SealingKeyRing.swift      one active key, retired keys with expiry
├── SealingContext.swift      typed context: namespace, purpose, optional NFC subject
├── SealedValue.swift         seal and open a value
├── SealedHeader.swift        peek (unauthenticated key ID) and reseal
├── SealedFile.swift          whole and streamed files through SecureFileStore; remove
├── SealedStreams.swift       SealedStreamWriter, SealedStreamReader
├── FreshnessAnchor.swift     AnchorState, the anchor protocol
├── SealedManifest.swift      many files under one root anchor
├── LegacyFormat.swift        opt-in reader for the unheadered AES-GCM blobs
└── SealedStoreError.swift    this package's errors (not cases on FileStoreError)
```

### Key Types (proposal section 4)
| Type | Purpose |
|---|---|
| `SealingKeyID` | 16-byte ~~HMAC-SHA-256~~ HMAC-SHA-384 fingerprint of a master key |
| `SealingKeyRing`, `RetiredSealingKey` | the active key and retired keys, each with an optional `notAfter` |
| `SealingContext` | what a blob is for; bound into the derived key ~~and the AAD~~ (revision 4 binds it through the HKDF info; segments have no AAD) |
| `SealedValue`, `SealedFile` | seal and open a value; read and write a sealed file, whole or streamed |
| `SealedStreamWriter`, `SealedStreamReader` | a segment at a time |
| `FreshnessAnchor`, `AnchorState`, `SealedManifest` | rollback and deletion detection |
| `SealedHeader` | `peek` a blob's key ID; `SealedValue.reseal` |
| `LegacyFormat` | how to open a pre-versioned blob, with its own key |

### Data Flow
`plaintext` → fresh 32-byte salt and 7-byte nonce prefix → HKDF-SHA384(master key, salt, info = label ‖ header[0..<33] ‖ encoded context) → one-use key → AES-256-GCM segments of 65,536 ciphertext bytes, nonce = prefix ‖ index ‖ last-flag, no AAD → `SEAL` header (97 bytes, ending in a 32-byte key commitment) ‖ segments. (Revision 3: ~~HKDF-SHA256, a single GCM call, AAD = header ‖ context, a 66-byte header~~.)

---

## Core Architectural Decisions (owner, 2026-12-21 and 2026-12-22)

1. **A sibling package, not part of SwiftSecureFileStore**, so the file-mechanics layer stays dependency-free.
2. **Key IDs are fingerprints** (derived, not caller labels); HMAC-SHA-384 from revision 4.
3. **A derived key for every seal** (HKDF with a stored salt), so the 2^32 random-nonce limit never binds; SHA-384 from revision 4.
4. **swift-crypto is the dependency** (post-quantum rule 5).
5. **A typed `SealingContext`**, length-prefixed so two contexts can never encode alike.
6. **tvOS, watchOS and visionOS are in scope**, with macOS, iOS and Linux.
7. **No SwiftIdentity sealed blobs are deployed**, so its migration has no legacy path.
8. **Independent review in two stages:** a separate agent before 0.1.0; an outside reviewer before 1.0. The owner designated `project/docs/technical/reviews/2026-12-22_outside-review_crypto-audit-v2.md` (of revision 3) as the outside review.
9. **After the review (2026-12-22):** SHA-384; tvOS and watchOS kept; streaming in 0.1.0; VaultMCP a consumer; retired keys have a removal mechanism; Tink and age investigated (no format adopted; Tink's segment layer adopted).

---

## Current Status (0.1.0, 2026-12-22)

- [x] Format version 1: header, HKDF-SHA384 derivation, key commitment, Tink segment layer.
- [x] `SealingContext`, `SealingKeyID`, `SealingKeyRing` with expiry.
- [x] `SealedValue` (seal, open, reseal), `SealedHeader.peek`.
- [x] `SealedFile` whole and streamed, `remove`; `FreshnessAnchor`, `SealedManifest`.
- [x] `LegacyFormat`, with fixtures from each consumer's own code.
- [x] Separate-agent review; its four defects fixed with regression tests (design, "The separate-agent review").
- [x] 95 tests: macOS, iOS / tvOS / watchOS / visionOS simulators. Gate 0 errors, 0 warnings.
- [ ] Linux (Starscream) with all 95 tests: last passed at 80 (`e1828e9`), before slice 7 and the review fixes.
- [x] DocC Sealing Guide.
- [ ] Outside review of revision 4's additions (reviewer and timing to confirm, question 11).
- [ ] First consumer migration (SwiftPushInbox).

## Roadmap

1. ~~Owner approval of revision 4~~: approved 2026-12-22; `project/plans/upcoming/SealedStore.md`.
2. ~~SwiftSecureFileStore 1.2.0: streamed read and replace (a release of its own).~~ Shipped 2026-12-22.
3. ~~Tests first from independent fixtures, then the header, key ID and ring (with expiry), context, segment layer, `SealedValue`, `SealedHeader`, `SealedFile` with anchors and streams, `LegacyFormat`.~~ Done 2026-12-22. One lapse recorded honestly: slice 3's tests were written but not run red before its code.
4. ~~Separate-agent review of the header, info layout, segment layer and anchors; Linux and five Apple platforms; gate 0 errors and 0 warnings.~~ Done 2026-12-22. The review found the cryptography sound; its defects were in the anchor state machine and were fixed before tagging.
5. Tag 0.1.0. Migrate SwiftPushInbox against it (the first real consumer); the further outside look at revision 4's additions; then 1.0.0 (not waiting for VaultMCP).
6. Migrations: SwiftIdentity (replacement), then swift-oauth and SwiftMCPClient together, then VaultMCP's restricted tier once its own design (items 4.1, 4.2) is settled; each in its own package and release.

Not on the 12-21 release list.

# SwiftSealedStore Master Plan

**Purpose:** Source of truth for what this package is, its architecture and its roadmap.
**Last Updated:** 2026-12-29, later: **1.0.1** (`STABILITY.md`; no code change). Reconciled: README status and HANDOFF; no roadmap item names a stability policy, and none changed. 1.0.0 shipped without one, which this corrects: `SealedStoreError` is declared open. Earlier the same day: MIT license and the repository made public, by the owner's decision, so swift-oauth, SwiftMCPClient and swift-identity (all public) can depend on it; Starscream's tailnet address removed from HANDOFF (it stays in the history, which is not rewritten: VaultMCP and SwiftPushInbox pin 1.0.0's commit). Earlier, 2026-12-27, later: **1.0.0 released** (no code, API or format change since 0.1.0). The owner released it without the further outside look at revision 4's additions, which decision 8 and roadmap item 5 had placed before 1.0: both struck through with that recorded, not rewritten. SwiftPushInbox's real-Mac legacy check passed the same day (the history written by the earlier build opened and was rewritten as format version 1). Earlier the same day: **shipped**. 0.1.0 is in production in VaultMCP 0.12.0's restricted tier (deployed on Teletran 2 the same day: documents sealed, read back, the `SealedManifest` on a login-Keychain root anchor), and SwiftPushInbox's migration is merged (PR #4, 2026-12-26). Reconciled: Current Status (consumers, Rule 5 met, what 1.0 still needs), roadmap items 5 and 6 struck through where done. Earlier, 2026-12-22, evening: reconciled for **0.1.0**. Module structure and key-type tables now describe the shipped code (the planned list named seven files and the key ID as HMAC-SHA-256; both were stale); roadmap items 1 to 4 struck through as done; a Current Status section added; the separate-agent review's outcome recorded. Earlier the same day: Revision 4 of the design written after the outside review and the standard-constructions investigation, and **approved** the same day (key commitment and `SealedManifest` added on the owner's answers); no implementation beyond the scaffold's header constants (which describe revision 3's 66-byte header and will change). Reconciled: mission, data flow, decisions and roadmap now describe revision 4; revision 3's statements struck through where they changed. Later the same day: SwiftSecureFileStore 1.2.0 (streamed read and replace) released; dependency and roadmap reconciled.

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
8. **Independent review in two stages:** a separate agent before 0.1.0; ~~an outside reviewer before 1.0~~ an outside reviewer of revision 3 (below), and the further look at revision 4's additions **not** made before 1.0: the owner released 1.0.0 without it on 2026-12-27 (question 15.11). The owner designated `project/docs/technical/reviews/2026-12-22_outside-review_crypto-audit-v2.md` (of revision 3) as the outside review.
9. **After the review (2026-12-22):** SHA-384; tvOS and watchOS kept; streaming in 0.1.0; VaultMCP a consumer; retired keys have a removal mechanism; Tink and age investigated (no format adopted; Tink's segment layer adopted).

---

## Current Status (1.0.0, 2026-12-27; 0.1.0 tagged 2026-12-23, shipped 2026-12-27)

- [x] Format version 1: header, HKDF-SHA384 derivation, key commitment, Tink segment layer.
- [x] `SealingContext`, `SealingKeyID`, `SealingKeyRing` with expiry.
- [x] `SealedValue` (seal, open, reseal), `SealedHeader.peek`.
- [x] `SealedFile` whole and streamed, `remove`; `FreshnessAnchor`, `SealedManifest`.
- [x] `LegacyFormat`, with fixtures from each consumer's own code.
- [x] Separate-agent review; its four defects fixed with regression tests (design, "The separate-agent review").
- [x] 95 tests: macOS, iOS / tvOS / watchOS / visionOS simulators, Linux (Starscream, Swift 6.4.3). Gate 0 errors, 0 warnings.
- [x] DocC Sealing Guide.
- [ ] Outside review of revision 4's additions (question 15.11). The request packet is ready (`b5b237a`). ~~**The one open gate for 1.0**, if the owner keeps it as one.~~ Not a gate: 1.0.0 was released without it (owner, 2026-12-27). Still worth doing; a finding becomes a patch release or a new format version.
- [x] 1.0.0 released 2026-12-27: 0.1.0 promoted, no code change. Both consumers pin below 1.0 (`from: "0.1.0"`, `.upToNextMinor(from: "0.1.0")`), so each moves to 1.0 in its own release.
- [x] ~~First consumer migration (SwiftPushInbox).~~ Two consumers, 2026-12-27:
  - **VaultMCP 0.12.0** (`from: "0.1.0"`), the restricted tier, **in production** on Teletran 2 since 2026-12-27: sealed documents under a `SealedManifest` whose root anchor is a login-Keychain item; imported and read back byte for byte; VaultMCP 0.12.1 adds removal through the manifest. It is the only consumer of streaming's file layer and of the manifest. Its one surprise was its own: an ssh session sees the login Keychain locked, so the first seal's anchor write fails, as `anchorFailed`, which VaultMCP 0.12.1 now names.
  - **SwiftPushInbox** (`.upToNextMinor(from: "0.1.0")`), sealed history with `LegacyFormat` reading the old files: merged 2026-12-26 (PR #4, `7bdde32`), 342 tests from a clean resolve. Not yet released. ~~The first launch on a real Mac with a history is not yet observed.~~ Observed 2026-12-27: the merged build opened a 19 KB history written by the earlier build and rewrote it as format version 1 (`SEAL 01 01`) at its first save, nothing set aside.
  - **Rule 5 (a real consumer resolves the tag from a clean resolve and passes its own tests) is met** by both. 1.0 was not to wait for VaultMCP; it happened to come first.

## Roadmap

1. ~~Owner approval of revision 4~~: approved 2026-12-22; `project/plans/upcoming/SealedStore.md`.
2. ~~SwiftSecureFileStore 1.2.0: streamed read and replace (a release of its own).~~ Shipped 2026-12-22.
3. ~~Tests first from independent fixtures, then the header, key ID and ring (with expiry), context, segment layer, `SealedValue`, `SealedHeader`, `SealedFile` with anchors and streams, `LegacyFormat`.~~ Done 2026-12-22. One lapse recorded honestly: slice 3's tests were written but not run red before its code.
4. ~~Separate-agent review of the header, info layout, segment layer and anchors; Linux and five Apple platforms; gate 0 errors and 0 warnings.~~ Done 2026-12-22. The review found the cryptography sound; its defects were in the anchor state machine and were fixed before tagging.
5. ~~Tag 0.1.0.~~ Tagged 2026-12-23. ~~Migrate SwiftPushInbox against it (the first real consumer)~~ merged 2026-12-26; ~~the further outside look at revision 4's additions; then 1.0.0~~ **1.0.0 released 2026-12-27, without the further outside look** (owner's decision; it is still open, not a gate). Not waiting for VaultMCP, which shipped on 0.1.0 first, the same day.
6. Migrations: SwiftIdentity (replacement), then swift-oauth and SwiftMCPClient together, ~~then VaultMCP's restricted tier once its own design (items 4.1, 4.2) is settled~~ (VaultMCP went first: 0.12.0, deployed 2026-12-27); each in its own package and release. The order planned here was not the order that happened: the restricted tier's design settled before the others were started.

Not on the 12-21 release list.

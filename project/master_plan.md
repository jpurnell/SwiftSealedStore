# SwiftSealedStore Master Plan

**Purpose:** Source of truth for what this package is, its architecture and its roadmap.
**Last Updated:** 2026-12-22. Scaffolded; design proposed (revision 3), not yet approved; no implementation beyond the format constants.

---

## Project Overview

### Mission
One reviewed way to encrypt a value or a whole file at rest with a symmetric key, so every package that seals local data does it the same way: AES-256-GCM, a versioned header carrying an algorithm and a key ID, a derived key for every seal, and a typed context bound into each blob. It closes stack-map gap #15 ("Shared at-rest encryption", capability `sealed-store`) and implements rules 1, 2 and 4 of the post-quantum migration proposal.

### Target Users
- The four packages that each seal data separately today: swift-oauth (`EncryptedFileClientStorage`), SwiftMCPClient (`EncryptedFileRegistrationStore`), SwiftPushInbox (`AESGCMSealer`), SwiftIdentity (`SealingKey`). They migrate one at a time, after this ships.
- Any later package or app that stores a secret on disk and has a key (a vault holding financial data was the original motive).

### Key Differentiators
- Symmetric only; no public-key encryption. No algorithm is implemented here: `import Crypto` is the API.
- Key custody is **not** here. The caller loads keys (Keychain, a file, a secrets manager); this package never depends on SwiftKeychain (0.x).
- Opens the old unversioned formats only when the caller asks (`legacy:`), never by default.

---

## Architecture

### Technology Stack
- **Language:** Swift 6.2 manifest; strict concurrency. **Platforms:** macOS 14, iOS 17, tvOS 17, watchOS 10, visionOS 1, and Linux.
- **Dependencies:** SwiftSecureFileStore 1.1.0 or later (file locking, atomic replace, permission checks); swift-crypto 5.2.0 or later; swift-docc-plugin.
- **Testing:** Swift Testing. Reference truth is independent of this code (NIST AES-GCM vectors, RFC 5869 HKDF vectors, a Python `cryptography` oracle); see the proposal's section 10.

### Module Structure (planned; only `SealedFormat.swift` exists)

```
Sources/SwiftSealedStore/
├── SealedFormat.swift        header layout constants (exists)
├── SealingKeyRing.swift      one active key, retired keys, fingerprint IDs
├── SealingContext.swift      typed context: namespace, purpose, optional subject
├── SealedValue.swift         seal and open
├── SealedFile.swift          read and write through SecureFileStore
├── LegacyFormat.swift        opt-in readers for the unversioned formats
└── SealedStoreError.swift    a new error type (not cases on FileStoreError)
```

### Key Types (proposal section 4)
| Type | Purpose |
|---|---|
| `SealingKeyID` | 16-byte HMAC-SHA-256 fingerprint of a master key |
| `SealingKeyRing` | the active key and any retired keys |
| `SealingContext` | what a blob is for; bound into the derived key and the AAD |
| `SealedValue`, `SealedFile` | seal and open a value; read and write a sealed file |
| `LegacyFormat` | how to open a pre-versioned blob |

### Data Flow
`plaintext` → fresh 32-byte salt → HKDF-SHA256(master key, salt, info = header ‖ encoded context) → one-use key → AES-256-GCM with a random nonce, AAD = header ‖ encoded context → `SEAL` header (66 bytes) ‖ ciphertext ‖ tag (16 bytes).

---

## Core Architectural Decisions (owner, 2026-12-21 and 2026-12-22)

1. **A sibling package, not part of SwiftSecureFileStore**, so the file-mechanics layer stays dependency-free.
2. **Key IDs are fingerprints** (derived, not caller labels).
3. **A derived key for every seal** (HKDF with a stored salt), so the 2^32 random-nonce limit never binds.
4. **swift-crypto is the dependency** (post-quantum rule 5).
5. **A typed `SealingContext`**, length-prefixed so two contexts can never encode alike.
6. **tvOS, watchOS and visionOS are in scope**, with macOS, iOS and Linux.
7. **No SwiftIdentity sealed blobs are deployed**, so its migration has no legacy path.
8. **Independent review in two stages:** a separate agent before 0.1.0; a reviewer with cryptographic experience before 1.0.

---

## Roadmap

1. Owner approval of the proposal; it moves to `project/plans/upcoming/`.
2. Tests first from independent fixtures, then the format, key ring, `SealedValue`, `SealedFile`, `LegacyFormat`.
3. Independent review of the derivation and AAD layout; Linux and five Apple platforms; gate 0 errors and 0 warnings.
4. Tag 0.1.0. Migrate SwiftPushInbox against it (the first real consumer); on its clean-resolve pass, 1.0.0.
5. Migrations: SwiftIdentity (replacement), then swift-oauth and SwiftMCPClient together, each in its own package and release.

Not on the 12-21 release list.

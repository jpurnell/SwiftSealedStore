# SwiftSealedStore Capability Map

**Purpose:** Scannable inventory of what this project can do.

**Last reviewed:** 2026-12-22 (scaffold; planned, not built)

> **Format reference:** See `development-guidelines/rules/capability_map.md` for field definitions,
> naming conventions, and maintenance rules.

---

## Sealing a value (planned)

**Key types:** `SealedValue`, `SealingKeyRing`, `SealingKeyID`, `SealingContext`
**Interfaces:** `SealedValue.seal(_:context:keys:)`, `SealedValue.open(_:context:keys:policy:legacy:)`
**Applications:** Store a secret (a credential, a TOTP key) in a file or database field so it cannot be read or swapped without the key
**Dependencies:** swift-crypto (AES-256-GCM, HKDF-SHA256, HMAC-SHA-256)

## Sealing a file (planned)

**Key types:** `SealedFile`
**Interfaces:** `SealedFile.read(_:context:keys:legacy:maxSize:)`, `SealedFile.write(_:to:context:keys:)`
**Applications:** An encrypted credential or history file with atomic, locked, permission-checked replacement
**Dependencies:** SwiftSecureFileStore

## Rotation and migration (planned)

**Key types:** `SealingKeyRing`, `LegacyFormat`, `SealedValue.Opened`
**Interfaces:** `Opened.needsResealing`; `legacy:` opens the four pre-versioned formats on request
**Applications:** Replace a key without losing data; move swift-oauth, SwiftMCPClient, SwiftPushInbox and SwiftIdentity onto one format

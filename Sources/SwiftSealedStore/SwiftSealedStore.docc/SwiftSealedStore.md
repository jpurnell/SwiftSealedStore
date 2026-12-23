# ``SwiftSealedStore``

Seal a value or a file at rest with AES-256-GCM, so every package in the portfolio encrypts local data the same reviewed way.

## Overview

- A versioned header carrying an algorithm identifier and a key ID, so keys rotate without losing data.
- A key derived for every seal (HKDF-SHA384) from a master key and a fresh random salt, with a key commitment.
- A typed context bound into each blob, so a blob sealed for one purpose never opens as another.
- Tink's streaming segment layout, so large files are written and read a segment at a time.
- Optional rollback detection through a freshness anchor the application keeps.
- Opt-in readers for the older unversioned formats, used while a store migrates.

Where a key lives is the application's decision. This package never holds, stores or fetches one.
No algorithm is implemented here: the cryptography is swift-crypto's.

## Topics

### Essentials

- <doc:SealingGuide>
- ``SealedValue``
- ``SealingContext``
- ``SealingKeyRing``

### Files

- ``SealedFile``
- ``SealedStreamWriter``
- ``SealedStreamReader``

### Rollback detection

- ``FreshnessAnchor``
- ``AnchorState``
- ``SealedManifest``
- ``SealID``

### Keys and formats

- ``SealingKeyID``
- ``RetiredSealingKey``
- ``SealedHeader``
- ``SealedAlgorithmPolicy``
- ``LegacyFormat``

### Errors

- ``SealedStoreError``

# Stability

From 1.0.0 this package follows semantic versioning. A source-breaking change to the public API, or a change to
what a sealed blob means, needs a new major version. 1.0.0 shipped without this file; 1.0.1 adds it and changes
no code. Where it allows something 1.0.0 did not say, such as a new error case, it says so below.

## What is frozen

### The format

What a blob says is fixed for good; a new format is a new version byte, never a new meaning for an old one.

- **Format version 1, algorithm 1** (AES-256-GCM segments keyed by HKDF-SHA384): the `SEAL` magic, the 97-byte
  header, the derivation of the segment key and the key commitment, the 65,536-byte segment layout, the key ID
  (`HMAC-SHA-384(key, "SwiftSealedStore key id v1")`, first 16 bytes) and the encoding of a `SealingContext`.
  `Tests/SwiftSealedStoreTests/Fixtures/oracle/oracle_vectors.json` pins them byte for byte.
- **Every 1.x opens every blob any 1.x wrote.** A reader that meets a format or algorithm it does not know refuses
  it with `unsupportedFormat` or `algorithmNotAllowed`; it never guesses.
- **What 1.x writes by default does not change.** A new algorithm or format may be added for reading, or for
  writing when a caller asks for it, in a minor. Making it the default would leave earlier 1.x readers unable to
  open new blobs, so that is a major.
- **`LegacyFormat.combinedAESGCM`** opens what swift-oauth, SwiftMCPClient and SwiftPushInbox wrote before this
  package, for all of 1.x. It is only ever used to decrypt.
- **The manifest's contents** (JSON, version 1, sealed) are read by every later 1.x.

### The API

The public symbols of `SwiftSealedStore`: `SealedValue`, `SealedFile`, `SealedStreamWriter`, `SealedStreamReader`,
`SealedHeader`, `SealingContext`, `SealingKeyRing`, `RetiredSealingKey`, `SealingKeyID`, `SealID`,
`SealedAlgorithmPolicy`, `LegacyFormat`, `FreshnessAnchor`, `AnchorState`, `SealedManifest` and
`SealedStoreError`.

- **`SealedStoreError` is open.** A minor may add a case (for example, for a second algorithm). Switch over it
  with a `default`, or with `@unknown default` if the switch should otherwise stay exhaustive. 1.0.0 did not say
  this; both consumers at the time (VaultMCP, SwiftPushInbox) already had a `default` or did not switch.
  Removing a case, or changing what one means, is a major.
- **`FreshnessAnchor`** is implemented by callers (VaultMCP's root anchor is one). A new requirement comes with a
  default implementation and is a minor; one without a default is a major.
- New types, new static policies on `SealedAlgorithmPolicy`, new properties on `SealedValue.Opened` and
  `SealedStreamReader`, and new parameters with defaults on new overloads are minors. An existing signature does
  not change in 1.x.
- Every operation throws `SealedStoreError` (typed throws). That stays.

### Behaviour

- No error, log line or description carries a plaintext, a key, a derived key or a salt. Key IDs and seal IDs
  are public fingerprints and may appear.
- A value sealed for one `SealingContext` never opens for another.
- Opening checks, in order: the header, the key ID in the ring, the key commitment, then the segments. A failure
  of authentication of any kind is the one case `authenticationFailed`.
- Retired keys only open; only the active key seals.

## What is not frozen

The size cap behind `tooLarge`; the wording of any documentation or error description; the internal test seams;
the Python oracle and the fixture scripts; and `project/`.

## Dependencies in the public API

Public signatures name `SymmetricKey` from swift-crypto (keys) and, in `SealedStoreError.fileStore`, SwiftSecureFileStore's
`FileStoreError`. Both are at 1.0 or later. A new major of either that changed one of those types would be a new
major here.

## Platforms

macOS 14, iOS 17, tvOS 17, watchOS 10, visionOS 1, and Linux. Raising a minimum is a major.

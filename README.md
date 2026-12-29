# SwiftSealedStore

Shared at-rest encryption for the portfolio: seal a value or stream a file with AES-256-GCM, a versioned header, a key ID, a derived key and key commitment per seal, bound to a typed context, with optional rollback detection.

**Status:** 1.0.1 (2026-12-29; 1.0.0 was 2026-12-27), public under MIT, in production since 2026-12-27 in VaultMCP's restricted tier and in SwiftPushInbox's Mac history. The design is revision 4, approved 2026-12-22 (`project/plans/upcoming/SealedStore.md`). A separate-agent review was done before 0.1.0, and an outside review saw revision 3. The further outside look at revision 4's additions was planned before 1.0; 1.0 shipped without it, by the owner's decision (CHANGELOG). The format is version 1 and will not change incompatibly without a new version byte; what 1.x promises is in [STABILITY.md](STABILITY.md).

**Platforms:** macOS 14, iOS 17, tvOS 17, watchOS 10, visionOS 1, and Linux. The 95 tests pass on macOS, on the iOS, tvOS, watchOS and visionOS simulators, and on Linux (Swift 6.4.3).

```swift
let keys = try SealingKeyRing(active: masterKey)
let context = try SealingContext(namespace: "myapp", purpose: "history", subject: "user-42")
let sealed = try SealedValue.seal(plaintext, context: context, keys: keys)
let opened = try SealedValue.open(sealed, context: context, keys: keys)
```

See the DocC article **Sealing Guide** for files, streams, key rotation, freshness anchors and `SealedManifest`, and migrating from the older formats.

**What it provides:**
- `SealedValue` and `SealedFile` (whole or streamed), one format for both: a 97-byte header, then Tink's AES-GCM-HKDF streaming segments, with HKDF-SHA384 and a 32-byte key commitment.
- `SealingKeyRing`: one active key and retired keys with an optional expiry; `reseal` moves a blob to the active key.
- `FreshnessAnchor` and `SealedManifest` to detect an older file put back in place.
- `LegacyFormat`: opt-in reading of the unheadered `AES.GCM` `combined` blobs swift-oauth, SwiftMCPClient and SwiftPushInbox wrote.

**Tested against independent references:** Wycheproof (HKDF-SHA384, AES-GCM), RFC 4231, Tink's own streaming ciphertexts, a Python `cryptography` oracle for the whole format, and legacy blobs made by each consumer's own code. Provenance: `Tests/SwiftSealedStoreTests/Fixtures/README.md`.

**What it is not:** a key store. Where a key lives is the application's decision. This package never depends on SwiftKeychain.

**Dependencies:** swift-crypto 5.2.0 or later (no algorithm is implemented here) and SwiftSecureFileStore 1.2.0 or later.

## License

MIT; see [LICENSE](LICENSE). Test vectors from other projects keep their own licenses, listed in [NOTICE.md](NOTICE.md).

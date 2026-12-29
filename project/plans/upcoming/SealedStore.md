# Design Proposal: SwiftSealedStore, shared at-rest encryption

**Status:** **Approved**, revision 4, 2026-12-22 (the owner: "ok, this is good", with answers to every section 15 question; key commitment and `SealedManifest` added on those answers). **This is the live copy.** **Implemented in 0.1.0** (2026-12-22): see "Implementation notes" and "The separate-agent review" near the end for where the code settled or corrected this text.
**Written by:** the SwiftSealedStore sessions of 2026-12-21 and 2026-12-22. Claims about the existing implementations are from reading their source; UNVERIFIED marks the rest.
**Reads with:** `development-guidelines-project/plans/proposals/PostQuantumMigration.md` (rules 1 to 9, the algorithm table, owner decision 7); `project/docs/technical/reviews/` (the outside review and its triage); `project/docs/technical/StandardConstructionsInvestigation.md` (Tink, age and the other standard constructions); stack-map gap `seal` (#15), capability `sealed-store`.
**Estimate:** about 4 to 6 agent-days for the package (streaming and freshness anchors roughly double revision 3's scope), its Linux and Apple-platform runs, and SwiftSecureFileStore 1.2.0. The five migrations are separate. UNVERIFIED guess.

## Revision history

| Rev | Date | What changed | Why |
|---|---|---|---|
| 1 | 2026-12-21 | Sealing inside SwiftSecureFileStore; random nonces under the master key | First draft |
| 2 | 2026-12-21 | Sibling package; fingerprint key IDs; a derived key per seal; swift-crypto | Owner's answers |
| 3 | 2026-12-22 | Typed `SealingContext`; tvOS and watchOS suites run | Owner: "why not do the typed version now?" |
| **4** | **2026-12-22** | **SHA-384** for HKDF and the key ID; **context and header bound in HKDF only**; **unknown key ID a distinct error**; **one segmented format** for values and streams (Tink's segment layer under our header; header and context bound in HKDF, segments without AAD); **freshness anchors** against rollback; **retired keys expire**; **VaultMCP is a consumer**; SwiftSecureFileStore 1.2.0 for streamed I/O | Outside review (`reviews/2026-12-22_outside-review_crypto-audit-v2.md`), the owner's answers to it, and `StandardConstructionsInvestigation.md`, all 2026-12-22 (Section 15) |
| 4, approved | 2026-12-22 | **Key commitment** (32 bytes, AWS v2 pattern; header 97 bytes); **`SealedManifest`** in the package; anchors approved; 1.0 does not wait for VaultMCP; a further outside look at revision 4's additions before 1.0 | Owner's answers to 15.10 to 15.16 |

Revision 3 is commit `85ea2f8` (`git show 85ea2f8:project/plans/proposals/SealedStore.md`).

## 1. Objective

One reviewed way to encrypt a value or a file at rest with a symmetric key, so every package that seals local data does it the same way. The post-quantum proposal fixes the shape: **AES-256-GCM only**, a **versioned header carrying an algorithm identifier and a key ID**, **two keys live during rotation**, **each value bound to a context**, and **migration of the existing formats**. Revision 4 adds three things the outside review and the owner asked for: **large files streamed** rather than held in memory, **detection of a file rolled back** to an older valid copy, and **retired keys that stop working** after a date.

**Master Plan Reference:** stack-map gap #15; post-quantum migration step 7 ("planned packages adopt from birth: sealed store #15").

## 2. Motivation

**Current situation (read from source 2026-12-21; VaultMCP read 2026-12-22).** Four packages seal data with `AES.GCM`, each separately; a fifth, VaultMCP, needs to and does not yet:

| Package | Type | What it seals | Format | Context (AAD) | Key custody | Platforms declared |
|---|---|---|---|---|---|---|
| swift-oauth | `EncryptedFileClientStorage` | the whole credential file | `combined`, no header | none | caller supplies a `SymmetricKey` | macOS 14, iOS 17 |
| SwiftMCPClient | `EncryptedFileRegistrationStore` | the whole registration file | same | none | **the same key as the swift-oauth file** (`CredentialStoreKey`) | macOS 14, iOS 17, **tvOS 17, watchOS 10** |
| SwiftPushInbox | `AESGCMSealer` (`HistorySealer.swift`) | push history | same | none | Keychain, this device only | macOS 15, iOS 17, visionOS 1, **watchOS 10** |
| SwiftIdentity | `SealingKey` | TOTP secrets, per value | `combined` as `[UInt8]` | the subject | key file or Keychain | macOS 14, iOS 17, visionOS 1 |
| **VaultMCP** | none yet | the **restricted tier**: one Markdown file per document (`parent/`, `private/`: banking, insurance, credentials, medical) | n/a | n/a | not decided (its plan item 4.2: a passkey step-up) | server |

The "Platforms declared" column answers the outside review's claim that no consumer runs on tvOS or watchOS: two do.

**Pain points, ranked by what can go wrong:**
1. **No header, so no key ID and no rotation.** Replacing a key orphans everything sealed under it.
2. **Same key, no context, two files.** swift-oauth's and SwiftMCPClient's files share a key with no authenticated context; one opens as the other and fails only at decode.
3. **Four copies to review.** A pen test should read one.
4. **No algorithm control.** Nothing records which algorithm made a blob.
5. **Nothing stops a rollback.** A file replaced by an older valid copy opens cleanly. For the vault's restricted documents that means an old banking note or a superseded credential can be put back silently.
6. **Everything is read into memory.** The vault's restricted tier may hold scanned documents; the 16 MiB read cap and whole-file sealing do not fit them.
7. *(Distant.)* Random 96-bit nonces under one long-lived key are bounded at 2^32 encryptions per key (NIST SP 800-38D). For these stores that bound is far off; it is a ceiling, not a near risk.

## 3. Proposed Architecture

**A sibling package, `SwiftSealedStore`,** above SwiftSecureFileStore (file mechanics, no external dependencies) and swift-crypto (every primitive). Key custody stays with the consumers.

**Package layout:** library product `SwiftSealedStore`, one target, a test target. Dependencies: `SwiftSecureFileStore` **`from: "1.2.0"`** (new: streamed read and replace, Section 9), `swift-crypto` `from: "5.2.0"`, `swift-docc-plugin`. **No SwiftKeychain** (0.5.1; release train Rule 6).

**Platforms: macOS 14, iOS 17, tvOS 17, watchOS 10, visionOS 1, and Linux** (owner, confirmed again 2026-12-22: "it's free and useful"). SwiftSecureFileStore's 42 tests pass on all five Apple simulators and its 40 on Linux (2026-12-22).

**Files (Sources/SwiftSealedStore/):**
- `SealedFormat.swift`: the 65-byte header; parse and write.
- `SealingKeyID.swift`, `SealingKeyRing.swift`: fingerprints; the active key and retired keys with expiry.
- `SealingContext.swift`: the typed context and its encoding.
- `SealedValue.swift`: seal, open, reseal in memory.
- `SealedSegments.swift`: the segment layer (Tink's, exactly), shared by values and streams; `SealedStreamWriter` and `SealedStreamReader`.
- `SealedFile.swift`: whole-file and streamed files through SwiftSecureFileStore, with an optional freshness anchor.
- `FreshnessAnchor.swift`: the protocol a consumer implements to detect rollback (Section 4.4).
- `SealedManifest.swift`: a sealed, anchored map of entry names to `SealID`s; a `FreshnessAnchor` for many files under one root anchor.
- `SealedHeader.swift`: an **unauthenticated** peek at a blob's format, algorithm and key ID, for finding blobs a retired key still holds.
- `LegacyFormat.swift`: the opt-in reader for the three deployed legacy formats.
- `SealedStoreError.swift`: the package's own error type (Section 4.6).
- `SwiftSealedStore.docc/SealingGuide.md` (Section 16).

### 3.1 Key custody is not here

Where a key lives is the application's decision. The package takes a `SealingKeyRing` built from `SymmetricKey` values the caller loads (`CredentialStoreKey`, `KeychainHistoryKey`, a key file, or for VaultMCP whatever its unlock design produces). The same holds for a freshness anchor's storage: the package defines the protocol; the consumer stores the anchor somewhere the attacker it fears cannot write.

## 4. API Surface

The full API, byte strings and swift-crypto calls are in `project/docs/technical/AdversarialReview-CodeAppendix.txt` (revision 4 section). In outline:

```swift
public struct SealingKeyID: Hashable, Sendable, CustomStringConvertible    // HMAC-SHA-384, first 16 bytes
public struct RetiredSealingKey: Sendable {
    public init(_ key: SymmetricKey, notAfter: Date? = nil)                 // nil = no expiry
}
public struct SealingKeyRing: Sendable {
    public init(active: SymmetricKey, retired: [RetiredSealingKey] = []) throws(SealedStoreError)
    public var activeID: SealingKeyID { get }
    public var retiredIDs: [SealingKeyID] { get }
}
public struct SealedAlgorithmPolicy: Sendable {
    public static let aes256GCM: SealedAlgorithmPolicy          // algorithm 0x01 only
}
public struct SealingContext: Hashable, Sendable {
    public init(namespace: String, purpose: String, subject: String? = nil) throws(SealedStoreError)
}
public struct SealID: Hashable, Sendable                        // the seal's 32-byte salt; public, not secret

public enum SealedValue {
    public static func seal(_ plaintext: Data, context: SealingContext, keys: SealingKeyRing) throws(SealedStoreError) -> Data
    public static func open(_ sealed: Data, context: SealingContext, keys: SealingKeyRing,
                            policy: SealedAlgorithmPolicy = .aes256GCM, legacy: LegacyFormat? = nil,
                            asOf now: Date = Date()) throws(SealedStoreError) -> Opened
    public static func reseal(_ sealed: Data, context: SealingContext, keys: SealingKeyRing,
                              legacy: LegacyFormat? = nil, asOf now: Date = Date()) throws(SealedStoreError) -> Data
    public struct Opened: Sendable { plaintext: Data; keyID: SealingKeyID; sealID: SealID; needsResealing: Bool }
}

public enum SealedHeader {
    /// Unauthenticated: reads format, algorithm and key ID without a key. For inventory only.
    public static func peek(_ prefix: Data) throws(SealedStoreError) -> Summary
}

public protocol FreshnessAnchor: Sendable {
    func state(for context: SealingContext) throws -> AnchorState?        // nil: never written
    func willReplace(_ context: SealingContext, with next: SealID) throws  // records `pending`
    func didReplace(_ context: SealingContext, with next: SealID) throws   // `current = next`, clears `pending`
    func didRemove(_ context: SealingContext) throws
}
public struct AnchorState: Sendable, Equatable { public var current: SealID; public var pending: SealID? }

public final class SealedManifest: FreshnessAnchor {
    public init(path: String, context: SealingContext, keys: SealingKeyRing, root: any FreshnessAnchor) throws(SealedStoreError)
}

public enum SealedFile {
    public static func read(_ path: String, context: SealingContext, keys: SealingKeyRing,
                            anchor: (any FreshnessAnchor)? = nil, legacy: LegacyFormat? = nil,
                            maxSize: Int = 16 * 1024 * 1024, asOf now: Date = Date()) throws(SealedStoreError) -> SealedValue.Opened?
    public static func write(_ plaintext: Data, to path: String, context: SealingContext, keys: SealingKeyRing,
                             anchor: (any FreshnessAnchor)? = nil) throws(SealedStoreError)
    public static func writeStream(to path: String, context: SealingContext, keys: SealingKeyRing,
                                   anchor: (any FreshnessAnchor)? = nil) throws(SealedStoreError) -> SealedStreamWriter
    public static func readStream(_ path: String, context: SealingContext, keys: SealingKeyRing,
                                  anchor: (any FreshnessAnchor)? = nil, asOf now: Date = Date()) throws(SealedStoreError) -> SealedStreamReader?
}
public final class SealedStreamWriter { func write(_ chunk: Data) throws(SealedStoreError); func finish() throws(SealedStoreError) }
public final class SealedStreamReader { func next() throws(SealedStoreError) -> Data?   /* nil only after the final segment authenticates */ }
```

### 4.1 A derived key for every seal (owner decision; hash and binding changed in revision 4)

The ring's key is a **master key**, never used to encrypt directly. Each seal draws a fresh 32-byte salt and derives a one-use key:

`okm = HKDF-SHA384(ikm: masterKey, salt: header[33..<65], info: "SwiftSealedStore v1" ‖ header[0..<33] ‖ encodedContext, outputByteCount: 64)`

`sealKey = okm[0..<32]` encrypts the segments; `commitment = okm[32..<64]` is stored in the header (Section 4.3, key commitment).

**SHA-384, not SHA-256** (revision 4): the portfolio rules call for SHA-384/512 in new formats where we control both ends, and the owner's 2026-12-07 decision says the same. Nothing is deployed, so this costs nothing on disk. Independent vectors exist (Wycheproof `hkdf_sha384_test.json`, 83 tests). The key ID uses HMAC-SHA-384 for the same reason (Section 4.2).

**`encodedContext`** is `0x01`, a 1-byte length and the namespace, a 1-byte length and the purpose, then `0x00` (no subject) or `0x01`, a 1-byte length and the subject. Namespace and purpose: 1 to 64 characters from `a-z 0-9 . -`. Subject: 0 to 128 UTF-8 bytes. Length-prefixing means `("a", "b:c")` and `("a:b", "c")` never encode alike.

**Everything is bound in the derivation; segments carry no AAD** (revision 4). Every header byte except the salt and the commitment is in the HKDF info, the salt is the HKDF salt, and the commitment is an HKDF output checked before decryption, so any change to the header or the context derives a different key (or, for the nonce prefix, a different nonce) and every tag fails. This follows the outside review's finding 3.3 (bind the context once, in the key) and goes one step further, as Tink's streaming design does: with the header in the info as well, the segments need no AAD at all, which is what lets Tink's published vectors test the segment layer (Section 4.3).

**Why keep the derived key**, given its first reason (the nonce bound) is distant: it is now the single place the header and context are bound; a leaked one-use key exposes one blob, not the master; and streaming needs a per-stream key anyway.

### 4.2 Key ID and key ring

`SealingKeyID = HMAC-SHA-384(key: masterKey, message: "SwiftSealedStore key id v1")[0..<16]`. 128 bits; the ring refuses two keys with one ID. The outside review (3.2) found this adequate. **Keys must be random 256-bit values**, not derived from a password: the fingerprint and the GCM tag each let an attacker with a file test a guessed weak key offline.

**Retired keys expire (revision 4, owner decision).** A `RetiredSealingKey` carries an optional `notAfter` date. Opening a blob whose key ID names a retired key past its `notAfter` fails with `retiredKeyExpired(keyID)`; the active key never expires. Notes:
- The check uses the device clock (`asOf`, defaulting to now). Setting the clock back delays expiry; it cannot make an expired key work early. Documented, not defended.
- Expiry stops *use*; **removal** is the caller dropping the key from the ring. The package makes removal safe to do: `Opened.needsResealing` is true for any blob opened with a retired key, `reseal` rewrites it under the active key, and `SealedHeader.peek` lists which key each stored blob uses without decrypting, so a consumer can confirm nothing still needs a retired key before dropping it.
- This parallels post-quantum rule 3 (interim algorithms carry a removal date and fail closed after it), applied to keys.

### 4.3 The wire format: one segmented format for values and streams (revised after the investigation)

`StandardConstructionsInvestigation.md` found that no standard format meets rules 1 and 5, and that the right construction is **STREAM** (Hoang, Reyhanitabar, Rogaway, Vizár, 2015) in the exact form **Tink's AES-GCM-HKDF streaming** uses. Revision 4 therefore has **one format**: a value is a short stream held in memory; a file may be written and read segment by segment. Nothing is deployed, so revision 3's separate single-value layout is dropped rather than kept beside it.

**Header, 97 bytes, all integers big-endian:**

| Offset | Size | Field | Bound by |
|---|---|---|---|
| 0 | 4 | magic `SEAL` (`53 45 41 4C`) | HKDF info |
| 4 | 1 | format `0x01` | HKDF info |
| 5 | 1 | algorithm `0x01` = AES-256-GCM segments, HKDF-SHA384 (`0x00` and unknown values refused) | HKDF info |
| 6 | 16 | key ID (fingerprint of the master key) | HKDF info |
| 22 | 4 | segment size, in ciphertext bytes (written as 65,536) | HKDF info |
| 26 | 7 | nonce prefix, random | HKDF info and every nonce |
| 33 | 32 | salt, random (also the `SealID`) | HKDF salt |
| 65 | 32 | key commitment: `okm[32..<64]` | compared in constant time before any segment is opened |
| 97 | | segments | |

**Segments, Tink's layer exactly:**
- Segment *i* is `AES.GCM.seal(chunk, using: sealKey, nonce: prefix ‖ be32(i) ‖ last, authenticating: empty)`, written as ciphertext ‖ 16-byte tag; `last` is `0x01` on the final segment and `0x00` otherwise.
- Segment 0 holds at most `segmentSize − 97 − 16` plaintext bytes; later segments at most `segmentSize − 16`. Every segment but the last is full. Only segment 0 may be empty (an empty plaintext is one empty final segment). At most 2^32 segments.
- A reader releases a segment's plaintext only after its tag verifies, and reports the end only after a segment flagged final verifies: a stream cut at a boundary, a dropped, duplicated, reordered or swapped segment, or a misplaced final flag all fail `authenticationFailed`.
- The reader accepts only the segment size this version writes (65,536); an internal test seam accepts others so Tink's vectors (segment sizes 64 to 128) can run.

**Sizes.** A 5-byte value is 97 + 5 + 16 = 118 bytes. Overhead is 113 bytes, plus 16 per further 65,520 bytes.

**The nonce prefix stays random** although the key is one-use (outside review 3.6): if the salt source ever repeated, the prefix still keeps nonces apart. (The review's other reason, that CryptoKit cannot take a chosen nonce, is not right: `AES.GCM.seal` takes `nonce:`.)

**Two ways in.** `SealedValue` seals and opens whole values in memory (bounded by the 16 MiB default cap on reads). `SealedFile.writeStream` and `readStream` move a file a segment at a time; a stream is written to a temporary file in the same directory and moved into place with the same atomic replace as a whole file, so a reader never sees half a stream at the final path.

**Key commitment (owner decision, 2026-12-22).** AES-GCM is not key-committing: a ciphertext can be crafted to open under two different keys. The outside review judged that out of reach for single-owner rings; the owner chose to close it anyway, because it cannot be added later without a new format version. Following the AWS Encryption SDK v2 pattern, the HKDF output is 64 bytes: the first 32 are the segment key, the last 32 the **commitment**, stored at header bytes 65 to 96. A reader derives both and compares the commitment in constant time (an XOR-accumulate over all 32 bytes, no early exit) **before opening any segment**; a mismatch is `authenticationFailed`. Two master keys, salts or contexts that gave the same commitment would be a collision in 256 bits of HKDF-SHA384 output. The commitment is not secret: it is a function of the key and reveals nothing more than the GCM tags already do. The Tink-vector seam (Section 10) works below this layer and is unaffected.

### 4.4 Freshness anchors: detecting rollback (new in revision 4)

**The problem.** A sealed file replaced by an older valid copy, sealed for the same context under a key still in the ring, authenticates. No format change can detect that: the old file is genuine. Detection needs a record of which seal is current, kept somewhere the attacker cannot write.

**Why not a counter in the subject** (the outside review's recommendation 4.2): the reader must rebuild the exact context to open a blob, so it must already know the counter, and that knowledge has to live in a store the attacker cannot write. Once that store exists, the counter in the subject adds nothing, and without it the scheme fails silently: a reader that tries "the latest counter it can find" opens the rolled-back file. A timestamp in the subject has the same flaw.

**The design.** Every seal already carries a unique, authenticated 32-byte salt; revision 4 names it the `SealID`. A consumer that cares about rollback passes a `FreshnessAnchor`, its own small store of "the current SealID for this context" (Keychain on Apple platforms, a row in a database the attacker cannot reach, a server). Then:

- **Write:** `willReplace(context, next)` records `pending = next`; the file is atomically replaced; `didReplace(context, next)` sets `current = next` and clears `pending`.
- **Read:** after the blob authenticates, its `SealID` must equal the anchor's `current` or `pending`; otherwise the read fails with `staleFile`. `pending` makes a crash between the replace and the anchor update read as success, not as a false rollback.
- **Delete detection:** an anchor with a `current` and no file fails with `missingFile` rather than reading as "no data yet".
- **No anchor, no check:** passing none keeps revision 3's behaviour, and the guide says plainly what that does not defend.

**Many files under one anchor.** VaultMCP will seal many documents; an anchor entry per document may not fit its store. The pattern for that case is a **sealed manifest** (path to SealID), itself one anchored file: one trusted entry covers the whole set. **`SealedManifest` is in the package** (owner, 2026-12-22): a sealed file mapping entry names to `SealID`s, itself read and written through `SealedFile` with the consumer's single root anchor. It conforms to `FreshnessAnchor`, so a consumer passes the manifest as the anchor for each document: `willReplace` rewrites the manifest with the entry's `pending`, the document is replaced, `didReplace` rewrites it with `current`. That is two manifest writes per document write, acceptable at a vault's write rate and stated in the guide. Entries are keyed by the document's context subject (its path, for VaultMCP).

**What anchors do not defend:** an attacker who can write the anchor's store too, or a restore of the whole device from a backup that carries both (Keychain items marked "this device only" are not restored to another device, UNVERIFIED for every backup path).

### 4.5 Opening, in order

1. Length at least 113 bytes; magic `SEAL`; format `0x01`; algorithm in the policy; segment size the one this version writes. Otherwise `unsupportedFormat` or `algorithmNotAllowed`.
2. Look up the key ID. Not in the ring: `unknownKeyID(id)` (revision 4: a distinct error; the ID is public, so naming it leaks nothing, outside review 3.5). A retired key past `notAfter`: `retiredKeyExpired(id)`.
3. Derive the key and the commitment; compare the commitment in constant time; then open segment by segment. Any failure here (wrong key, wrong context, edited header, edited commitment, ciphertext or tag, a segment dropped, repeated or out of order, a stream cut short): **`authenticationFailed`**, one case for all of them.
4. With an anchor: compare the `SealID`. Mismatch: `staleFile`.
5. A blob not starting `SEAL`, or one that starts `SEAL` and fails step 3: tried as legacy **only if** the caller passed `legacy:`; then `needsResealing = true`.

### 4.6 Errors

`SealedStoreError`, a new type (a new case on SwiftSecureFileStore's public `FileStoreError` would break its callers' exhaustive switches): `invalidKey` (not 256-bit), `duplicateKey`, `invalidContext`, `unsupportedFormat`, `algorithmNotAllowed`, `unknownKeyID(SealingKeyID)`, `retiredKeyExpired(SealingKeyID)`, `authenticationFailed`, `tooLarge`, `staleFile`, `missingFile`, `anchorFailed`, `fileStore(FileStoreError)`. No case carries plaintext, a key, a derived key or a salt in its description.

## 5. MCP Schema

N/A. A Swift library; secrets must not pass through an AI tool call.

## 6. Migration of the existing formats

Each existing format is `AES.GCM.combined` with no header. A legacy blob opens **only when the caller passes `legacy:`**, returns `needsResealing = true`, and the caller writes it back in the sealed format. When a store's legacy window has closed, a legacy blob is `unsupportedFormat`. During the window the consumer's existing key is both the master key for new blobs and the raw AES-GCM key for old ones; it is only ever used raw to **decrypt**, never to encrypt, which is acceptable and is now written down.

| # | Consumer | Change | Context | Legacy path | Anchor |
|---|---|---|---|---|---|
| 1 | swift-oauth `EncryptedFileClientStorage` | the sealed format; `init(url:key:)` kept; a key-ring initializer added | `(swift-oauth, client-storage)` | yes | consumer's choice; the guide recommends one |
| 2 | SwiftMCPClient `EncryptedFileRegistrationStore` | same, key still from `CredentialStoreKey` | `(swiftmcpclient, registration-store)` | yes | as #1 |
| 3 | SwiftPushInbox `AESGCMSealer` | a new conformance behind `HistorySealer` | `(swiftpushinbox, history)` | yes | optional |
| 4 | SwiftIdentity `SealingKey` | seal per value | ~~`(swiftidentity, totp-key, subject)`~~ `(swiftidentity, totp-key.<parameters identifier>, subject)`: the parameters stay bound, as they are today (owner, 2026-12-29; SwiftIdentity `SealedStoreAdoption.md` §3.2) | **none**: no deployed blobs (owner, 2026-12-22) | n/a (values in its own store) |
| **5** | **VaultMCP restricted tier** | **new**: restricted documents sealed at rest, large ones streamed | `(vaultmcp, restricted-document, <document path>)` (provisional) | none: nothing sealed today | **yes**, through a sealed manifest (Section 4.4) |

**Order:** #3 first, then #4, then #1 and #2 together. **#5 follows VaultMCP's own restricted-tier decisions** (its plan items 4.1, on-disk shape, and 4.2, the unlock that must yield or release the key); its needs shape this package's 0.x API now, but its adoption is its own release. Each migration is a release of its own package; this proposal performs none.

**Real consumer for 1.0 (Rule 5):** the first migration that ships, most likely #3. The package stays 0.x until one resolves the tag from a clean resolve and passes its own tests. **1.0 does not wait for VaultMCP** (owner, 2026-12-22: "let's get it done"), although it is the only consumer of streaming and the manifest; those parts are held to the same tests and the further outside look (15.11).

## 7. Source & API Compatibility

- **SwiftSecureFileStore 1.2.0** gains streamed read and replace (Section 9), additively. Its existing API is unchanged.
- SwiftSealedStore is new: no existing callers. Consumers adopt one at a time, each additively.
- Rule 6: no 0.x type in the public API.

## 8. Backend Abstraction

N/A. swift-crypto is the only backend on every platform (CryptoKit on Apple platforms, BoringSSL on Linux).

## 9. Dependencies

**Internal:** SwiftSecureFileStore **1.2.0** (new, additive): a streamed atomic replace (create a 0600 temporary file in the target's directory, write in chunks, full fsync, rename over the target under the existing lock) and a streamed read (the existing permission and ownership checks, then bounded reads). Today it offers only whole-`Data` `read` and `replace` (checked 2026-12-22). **External:** `swift-crypto` `from: "5.2.0"`, `swift-docc-plugin`.

## 10. Test Strategy

**Reference truth, independent of our code:**
1. **AES-GCM known-answer vectors** under a fixed key and nonce through an internal seam: Wycheproof `aes_gcm_test.json`, filtered to 96-bit IVs (swift-crypto refuses shorter nonces), and the NIST SP 800-38D cases with 256-bit keys.
2. **HKDF-SHA384 vectors:** Wycheproof `testvectors_v1/hkdf_sha384_test.json` (83 tests; confirmed 2026-12-22). RFC 5869 has SHA-256 vectors only.
3. **HMAC-SHA-384 vectors** for the key ID: RFC 4231 test cases and Wycheproof `hmac_sha384_test.json`.
4. **A Python `cryptography` oracle** that produces and opens sealed values and multi-segment streams from this specification; the package must open its output and it must open the package's. Fixtures record the script that made them.
5. **Legacy fixtures** from the real legacy code at the commit before each migration.
6. **Tink's AES-GCM-HKDF streaming vectors** (tink-java `AesGcmHkdfStreamingTestUtil.java`) for the segment layer: the test derives Tink's key with Tink's HKDF and passes it, the prefix and the segment size to the internal segment seam; the ciphertext must match byte for byte.

**Validation trace (required).** Master key `00 01 … 1F`, context `(test, ctx)`, plaintext `"hello"`, salt `C0 … DF`, nonce `A0 … AB`: the whole blob, byte for byte, computed by the Python oracle and recorded with its script. Not written here: it would be invented.

**Categories:**
- **Values:** round trip at 0 bytes, 1 byte, 1 MiB; the 16 MiB cap; context validation; `encodedContext` golden bytes; the `("a", "b:c")` / `("a:b", "c")` pair.
- **Tampering:** flip each header, ciphertext and tag byte; truncate at every offset; each fails with `authenticationFailed` (or `unsupportedFormat` before the key step) and never returns plaintext.
- **Context binding:** a blob for A refuses B; #1's file refuses to open as #2's.
- **Key ring:** a retired key opens with `needsResealing`; `unknownKeyID` names the ID; an expired retired key fails `retiredKeyExpired` at `notAfter` + 1 s and opens at `notAfter` − 1 s (clock injected); the active key never expires; non-256-bit and duplicate keys refused; `reseal` moves a blob to the active key; `SealedHeader.peek` reports the key ID of a sealed blob and refuses anything else.
- **Segments and streams:** round trip at 0 bytes, 1 byte, exactly one segment, one segment + 1 byte, many segments, through both `SealedValue` and the stream types (same bytes for the same inputs); truncation at every segment boundary and mid-segment; a dropped, duplicated, reordered or swapped segment; the final flag on a non-final segment; a segment spliced from another stream under the same key; the reader releases nothing from a segment before it authenticates; memory stays bounded for a stream larger than the 16 MiB cap.
- **Key commitment:** flipping any commitment byte fails `authenticationFailed` and no segment is decrypted (spy on the seam); commitments differ across master keys, salts and contexts; the comparison takes the same path for every mismatch position (a structural test of the loop, not a timing test).
- **Manifest:** documents anchored through a `SealedManifest`; a rolled-back document fails `staleFile`; a rolled-back manifest fails against the root anchor; a crash after the document replace and before the manifest's `didReplace` still reads.
- **Anchors:** current matches; pending matches (crash simulated between replace and `didReplace`); an older valid file fails `staleFile`; anchored but missing fails `missingFile`; no anchor, no check; an anchor whose store throws fails `anchorFailed` and returns no plaintext.
- **Algorithm policy:** `0x00`, `0x02` and unknown values refused.
- **Legacy:** each fixture; refused without `legacy:`; the `SEAL`-prefixed collision case.
- **Files:** atomic replace for whole and streamed files; a 0644 file refused; two writers under the lock.
- **Platforms:** the five Apple simulators and Linux on Starscream.
- **No secret in the record:** a planted-secret test over every diagnostic and error description.

## 11. Architecture Decision Review

- [ ] ADR: "Sealing is its own package above SwiftSecureFileStore."
- [ ] ADR: "One derived key per seal (HKDF-SHA384 with a stored salt); the ring's keys are master keys; the context is bound in the derivation only."
- [ ] ADR: "Key IDs are HMAC-SHA-384 fingerprints; retired keys may carry an expiry."
- [ ] ADR: "Every seal carries a 32-byte key commitment from the same HKDF output, checked before decryption."
- [ ] ADR: "Rollback is detected by a consumer-held freshness anchor over SealIDs, not by data in the blob."
- [ ] ADR: "One segmented format for values and streams: Tink's AES-GCM-HKDF streaming segment layer under our header."
- Implements post-quantum rules 1, 2, 4 and 5; rule 3's removal-date idea applied to keys.

## 12. Adversarial Review

**Outside review** (owner-designated, 2026-12-22): `project/docs/technical/reviews/2026-12-22_outside-review_crypto-audit-v2.md`. A second set of recommendations from the same day is filed beside it. Triage, as decided by the owner on 2026-12-22:

| Review finding | Outcome in revision 4 |
|---|---|
| 3.1 info string unambiguous | Accepted; no change |
| 3.2 16-byte HMAC key ID adequate | Accepted; no change |
| 3.3 context in HKDF and AAD redundant | **Accepted** and extended: context and header bound in HKDF only; segments carry no AAD (4.1, 4.3) |
| 3.4 key commitment unnecessary for single-user rings | Accepted; condition recorded (12, item 3) |
| 3.5 unknown key ID may be distinct | **Accepted**: `unknownKeyID` (4.5) |
| 3.6 keep the random nonce | Accepted for the defence-in-depth reason; the "CryptoKit needs a wrapper" reason corrected (4.3) |
| 3.7 legacy `SEAL` fallback safe if opt-in | Accepted; no change |
| 3.8 custom composition validated against Tink and age | **Not accepted as written**: no evaluation shown and some facts wrong (age's payload is symmetric; Tink's streaming format has no 4-byte key prefix). Investigated (`StandardConstructionsInvestigation.md`): no format adopted; Tink's segment layer adopted under our header (4.3) |
| 4.1 SHA-384 | **Accepted** (4.1, 4.2) |
| 4.2 rollback: counter or timestamp in the subject | **Rejected as a mechanism**: it needs a trusted store anyway and fails silently without one. Replaced by freshness anchors (4.4) |
| 4.3 reviewer before 0.1.0 | Done: this review |
| 4.4 streaming | **Accepted** (4.3), in 0.1.0, as one format with values |
| 4.5 vault requirements in 0.1.0 | **Accepted**: VaultMCP is consumer #5 (2, 6) |
| 4.6 drop tvOS and watchOS | **Rejected**: SwiftMCPClient and SwiftPushInbox declare them; owner keeps both |
| 4.7 retired-key expiry | **Accepted** with the clock caveat (4.2) |

**Where this design is most likely wrong now.**
1. *The header, derivation and anchors are still our composition, and the outside review saw revision 3, not this.* The segment layer is now Tink's, tested against Tink's vectors; what remains ours is the 97-byte header, the info layout, the key/commitment split, the anchor protocol and the manifest. The owner expects another outside look at these before 1.0 (15.11).
2. *The anchor's guarantee is only as good as its store,* and the package cannot see that store. A consumer that anchors in a file beside the sealed file gains nothing. The guide must say so with examples.
3. *Key commitment* is now in the format (4.3). What is ours is the split of one HKDF output into key and commitment and the constant-time comparison; both are tested (Section 10).
4. *Context choice is still the caller's;* two packages that pick the same namespace and purpose recreate pain point 2. Convention (namespace = package) and a per-migration test.
5. *Expiry depends on the clock* and only fails closed forwards.
6. *A fingerprint in the clear* lets an attacker test a guessed weak key; keys must be random.

## 13. Alternatives Considered

1. **Fix the four in place.** Rejected as the end state; kept as the fallback.
2. **A second product inside SwiftSecureFileStore.** Rejected by the owner (2026-12-21).
3. **ChaCha20-Poly1305.** Allowed by the portfolio rules, but every target has AES hardware and one algorithm is one review. The algorithm byte leaves room.
4. **The Keychain for the values themselves.** Rejected: an item per credential, no Linux, no files.
5. **Random nonces under the master key, no derivation (revision 1).** Rejected by the owner.
6. **A counter or timestamp in the context subject for rollback** (outside review). Rejected in 4.4.
7. **Adopt Tink's, age's or the AWS SDK's format wholesale.** Rejected after investigation (13.1).
8. **Keep a separate single-value format beside the stream format.** Rejected: two layouts, two sets of vectors, and the chance of opening one as the other, for a saving of a few bytes.

### 13.1 Standard constructions (investigated 2026-12-22)

`project/docs/technical/StandardConstructionsInvestigation.md` evaluated Tink (streaming AEAD and its key prefixes), the AWS Encryption SDK v2, age v1, libsodium secretstream and the STREAM/CHAIN paper against rules 1, 2, 4 and 5, context binding, streaming, key commitment, swift-crypto implementability and test vectors, from primary sources. **No format fits:** each fails rule 1 (no key ID or no algorithm ID), and none has a Swift implementation inside rule 5. **The construction does:** STREAM, in Tink's exact segment layout, buildable from `HKDF` and `AES.GCM` alone, with Tink's published vectors for the segment layer. AWS v2's key-commitment pattern is adopted (15.15). age and libsodium are references only.

## 14. Future Directions

- A second algorithm under the algorithm byte, or AES-GCM-SIV if swift-crypto offers it.
- A key-recovery companion (gap #16) that wraps the ring.
- A conformance suite consumers run against their own stores.

## 15. Open Questions

**Answered by the owner, 2026-12-21:** sibling package; fingerprint key IDs; a derived key per seal; swift-crypto accepted; tvOS, watchOS and visionOS in scope.

**Answered 2026-12-22, before the review:** migrations after this ships, in the order of Section 6; typed context; package name; two-stage review; SwiftSecureFileStore 1.1.0 released. SwiftIdentity has no deployed sealed blobs ("There are no deployed sealed blobs").

**Answered 2026-12-22, after the review:**
1. The outside review is `2026-12-22_outside-review_crypto-audit-v2.md`.
2. SHA-384: yes.
3. tvOS and watchOS stay ("it's free and useful").
4. Rollback: the counter in the subject is not enough; revision 4 proposes anchors (4.4). **The anchor design itself is proposed, not yet approved.**
5. Tink and age: investigate thoroughly; the owner is not leaning either way. Done: Section 13.1.
6. Streaming: yes.
7. VaultMCP is a consumer.
8. Retired keys have a removal mechanism (4.2).
9. The corrections to the review's reasoning (zero nonce, retired-key clock, revoked-secret replay) stand.

**Answered 2026-12-22, on revision 4:**
10. Freshness anchors (4.4), opt-in per call: **yes**.
11. A further outside look at revision 4's additions (header and info layout, commitment, segment layer, anchors, manifest) before 1.0: **"probably, let's confirm"**. ~~Planned; the reviewer and timing are to be confirmed with the owner before 1.0.~~ **Owner, 2026-12-27: not a gate.** 1.0.0 was released without it; the packet (`b5b237a`) stays ready, and a later finding becomes a patch release or a new format version.
12. `SealedManifest` in the package now: **yes** (4.4).
13. 1.0 waits for VaultMCP: **no**, "let's get it done".
14. Segment size 65,536 ciphertext bytes: **ok**.
15. Key commitment: **yes** (4.3).
16. One format for values and streams: **yes**.

**Still open:** who does the further outside look (11), and when.

## 16. Documentation Strategy

**Narrative article required:** `SealingGuide.md`. It covers the wire formats; why a context and how to choose one; key rotation, expiry and removal (with the `peek` inventory); streaming; rollback and how to choose an anchor's store, with a wrong example (anchor beside the file); migration from each legacy format; and what the package does not defend (Section 12 and 4.4). README states platforms, that keys must be random, and that rollback detection requires an anchor.

## Implementation notes (decisions made while building, 2026-12-22)

Where building settled something this text left open, or found it wrong. Each is in the code's
documentation too.

- **Validation trace nonce (Section 10):** the trace's `A0 … AB` is a 12-byte nonce left over from
  revision 3. Revision 4's prefix is 7 bytes, so the trace uses `A0 … A6`
  (`Tests/SwiftSealedStoreTests/Fixtures/README.md`).
- **The context pair (Section 4.1):** `("a", "b:c")` / `("a:b", "c")` cannot be built, because `:` is not
  in the allowed characters. The tests use `("ab", "c")` / `("a", "bc")`, which shows the same thing.
- **Segment counts are 64-bit:** watchOS on arm64_32 has a 32-bit `Int`, where 2^32 does not fit.
- **`SealedHeader.peek`** needs 22 bytes, the magic and format `0x01` (the key ID's position is
  defined by the format), and reports the algorithm byte without checking it.
- **`SealedValue.reseal`** always makes a new seal, with a new `SealID`, even for a blob already under
  the active key.
- **Anchor errors:** a `SealedStoreError` an anchor throws reaches the caller unchanged (so a
  rolled-back manifest reports `staleFile`); any other error is `anchorFailed`.
- **A file the anchor has never recorded is `staleFile`** (fails closed). A consumer adopting an anchor
  for existing files reads them without it once and writes them back with it.
- **Streamed reads check the anchor at `readStream`,** before any segment: once the commitment
  matches, the header's `SealID` is bound to the key, so a stale stream releases no plaintext.
- **`SealedFile.remove(_:context:anchor:)` added** (not in Section 4): the protocol's `didRemove`
  needed a caller, and a vault deletes documents. It deletes the file, then tells the anchor; a crash
  between them reads as `missingFile`, which errs closed.
- **`SealedManifest` keys entries by the whole encoded context,** not the subject alone, so two
  purposes with one subject never share an entry. Its contents are JSON (version 1), sealed.
- **`SealedStreamReader` also reports `keyID`, `sealID` and `needsResealing`,** as `Opened` does.
- **`LegacyFormat` carries its own key,** `.combinedAESGCM(key:authenticating:)`, not the ring's:
  swift-oauth accepted any AES key, so a legacy key may be 128-bit and could never be a master.
  An opened legacy value reports `keyID = SealingKeyID(master: legacyKey)` and
  `sealID = SHA-256(blob)`. When both paths fail, the sealed path's error is thrown.
- **`readStream` takes no `legacy:`.** Every deployed legacy store wrote whole, small files; read them
  with `read(legacy:)`.

### The separate-agent review (order of work, step 3), 2026-12-22

An agent with no stake in the code reviewed the header, info layout, segment layer, anchors and
legacy path. It found the cryptography sound (HKDF info unambiguous, commitment constant-time and
checked first on every path, segment boundaries and 32-bit arithmetic correct, nonces unique) and
the defects in the anchor state machine. Each fixed finding has a test that played out its scenario
and failed first (`ReviewFindingsTests.swift`).

1. **Fixed: a landed pending seal was never promoted.** After a write crashed between the replace
   and `didReplace`, the older seal stayed acceptable indefinitely, and a later write that failed
   made the genuine file `staleFile`. Now a read that finds the pending seal promotes it, and every
   anchored write first promotes a pending seal that is on disk.
2. **Fixed: `AnchorState.current` is optional.** A first write recorded `current = next` before the
   file existed, so a failed first write read `missingFile` forever. Now it records
   `current: nil, pending: next`, and `missingFile` needs a recorded `current`. (Public API change,
   before 0.1.0.)
3. **Documented: legacy blobs are bound to no context.** While `legacy:` is passed, without an anchor,
   a legacy blob moved between stores sharing a key, or an old copy put back, opens, and `reseal`
   would bind it. With an anchor it reads `staleFile` (its seal ID was never recorded). Keep windows
   short; don't reseal automatically during one unless an anchor is in use. On `LegacyFormat`.
4. **Fixed: the header's first six bytes are bound as read,** not as this version's constants, so a
   future policy admitting another algorithm byte cannot leave it unbound.
5. **Documented: streamed plaintext is tentative until `next()` returns `nil`** (a cut stream gives up
   its first segments, then fails). On `SealedStreamReader`.
6. **Fixed: subjects are normalized to NFC** before encoding; NFD and NFC paths name one context.
7. **Noted:** errors carry paths (from `FileStoreError`), never plaintext, keys or salts.
8. **Documented:** `anchorFailed` from `didReplace` comes after the file was replaced; the write took
   effect and is promoted by the next read or write.
9. **Documented:** an anchored read racing a writer can see a false `staleFile` (fails closed); hold
   the same lock for reads.

## Order of work, once approved

1. SwiftSecureFileStore 1.2.0: streamed read and replace, tested on all platforms. A release of its own.
2. Red tests from the fixtures (Section 10), then green: the header, key ID and ring (with expiry), context, `SealedValue`, `SealedHeader`, `SealedFile`, anchors, the segment layer and the stream types, `LegacyFormat`, errors.
3. The separate-agent review of the header, info layout, segment layer and anchors (decision 9, stage 1); fix what it finds.
4. Linux and the five Apple simulators; gate 0/0; `SealingGuide.md`; README, CHANGELOG, master plan reconciled.
5. Tag 0.1.0. Migrate #3; the further outside look (15.11); then 1.0.0.

## Review checklist

- [x] Module placement: sibling package (owner)
- [x] tvOS and watchOS build and tests of SwiftSecureFileStore (2026-12-22)
- [x] Outside review of revision 3 (2026-12-22) and its triage
- [x] Standard-constructions investigation (2026-12-22); construction settled (4.3)
- [ ] ADRs drafted (Section 11)
- [ ] Reference-truth fixtures with sources (AES-GCM, HKDF-SHA384, HMAC-SHA-384, Python oracle)
- [x] SwiftSecureFileStore 1.2.0 (2026-12-22: `beginReplace`/`StreamedReplace`, `openForReading`/`StreamedRead`; design `SwiftSecureFileStore/project/plans/upcoming/StreamedIO.md`)
- [ ] Separate-agent review of header, info layout, segment layer and anchors
- [ ] Linux run on Starscream
- [ ] Gate 0 errors and 0 warnings, no suppressions
- [x] Owner approval (2026-12-22), moved to `upcoming/`

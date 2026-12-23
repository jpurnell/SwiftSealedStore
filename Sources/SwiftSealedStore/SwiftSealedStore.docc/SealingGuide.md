# Sealing Guide

Seal values and files, rotate keys, detect rollback, and migrate an older store.

## Overview

Every seal derives a one-use key from a master key, a fresh random salt and the context the
value is for, then encrypts with AES-256-GCM in 64 KiB segments. The result carries a 97-byte
header naming its format, algorithm and key, and a key commitment checked before anything is
decrypted. A value and a file use the same format: a file written whole can be read a segment
at a time, and the reverse.

Where a key lives is your decision. Load it from the Keychain, a file or a secrets manager and
pass it in; this package never stores or fetches one.

### Seal and open a value

The examples in this article form one program: names declared here are used in later sections.

A ``SealingContext`` names what the value is for. A value sealed for one context never opens as
another, so name each kind of value separately.

```swift
import Crypto
import Foundation
import SwiftSealedStore

let masterKey = SymmetricKey(size: .bits256)          // in practice, loaded from your key store
let keys = try SealingKeyRing(active: masterKey)
let context = try SealingContext(namespace: "myapp", purpose: "history", subject: "user-42")

let sealed = try SealedValue.seal(Data("hello".utf8), context: context, keys: keys)
let opened = try SealedValue.open(sealed, context: context, keys: keys)
// opened.plaintext == Data("hello".utf8)
```

A wrong key, a wrong context, and any edited, shortened or spliced blob all fail the same way,
with ``SealedStoreError/authenticationFailed``. That is deliberate: the error does not say
which.

### Rotate keys

Make the new key active and keep the old one as retired. New seals use the active key; old blobs
still open, with ``SealedValue/Opened/needsResealing`` set, so you can write them back under the
new key.

```swift
let oldKey = SymmetricKey(size: .bits256)
let newKey = SymmetricKey(size: .bits256)
let blob = try SealedValue.seal(Data("v".utf8), context: context, keys: try SealingKeyRing(active: oldKey))

let rotated = try SealingKeyRing(
    active: newKey,
    retired: [RetiredSealingKey(oldKey, notAfter: Date().addingTimeInterval(90 * 24 * 3600))]
)
if try SealedValue.open(blob, context: context, keys: rotated).needsResealing {
    let resealed = try SealedValue.reseal(blob, context: context, keys: rotated)
    // store `resealed` in place of `blob`
}
```

After `notAfter`, a blob under the retired key is ``SealedStoreError/retiredKeyExpired(_:)``;
once every blob has been resealed, drop the key from the ring. ``SealedHeader/peek(_:)`` reads
a blob's key ID without a key, to find the ones still to reseal.

### Files

``SealedFile`` writes owner-only files by atomic replace, through SwiftSecureFileStore, and
checks ownership and permissions on read.

```swift
let settingsContext = try SealingContext(namespace: "myapp", purpose: "settings")
let settingsPath = NSTemporaryDirectory() + "settings.sealed"

try SealedFile.write(Data("{}".utf8), to: settingsPath, context: settingsContext, keys: keys)
let settings = try SealedFile.read(settingsPath, context: settingsContext, keys: keys)   // nil if there is no file
```

``SealedFile/read(_:context:keys:anchor:legacy:maxSize:asOf:)`` reads at most 16 MiB into memory
by default. For larger files, stream:

```swift
let archiveContext = try SealingContext(namespace: "myapp", purpose: "archive")
let archivePath = NSTemporaryDirectory() + "archive.sealed"
let chunks = [Data(repeating: 1, count: 1 << 20), Data(repeating: 2, count: 1 << 20)]

let writer = try SealedFile.writeStream(to: archivePath, context: archiveContext, keys: keys)
for chunk in chunks { try writer.write(chunk) }
try writer.finish()                       // the file changes only here

if let reader = try SealedFile.readStream(archivePath, context: archiveContext, keys: keys) {
    var received = Data()
    while let segment = try reader.next() { received.append(segment) }
    // complete only now: next() returned nil
}
```

Each segment is authenticated before it is returned, but the stream is known to be complete
only when ``SealedStreamReader/next()`` returns `nil`. A file cut at a segment boundary yields
its first segments and then fails, so treat what you have read as tentative until the end.

Locking is yours: hold a `FileStoreLock` around writes when writers can race, and around
anchored reads as well.

### Detect rollback with a freshness anchor

An older genuine file put back in place authenticates too. To notice it, keep the current seal's
ID somewhere an attacker who can write the files cannot: implement ``FreshnessAnchor`` over the
Keychain, a database or a server, and pass it to every ``SealedFile`` call for that context.

- A file that is not the recorded one is ``SealedStoreError/staleFile``.
- A recorded file that is gone is ``SealedStoreError/missingFile``.
- A write that crashed after the file was replaced reads as success, and the next read or write
  records it as current.

For many files under one trusted entry, use ``SealedManifest``: a sealed map of each file's seal
IDs, itself guarded by one root anchor.

A file the anchor has never recorded is ``SealedStoreError/staleFile``. When adopting an anchor
for files that already exist, read each once without it and write it back with it.

### Migrate from the older formats

Before this package, swift-oauth, SwiftMCPClient and SwiftPushInbox each sealed with
`AES.GCM.seal(plaintext, using: key).combined` and no header. While a store migrates, pass
``LegacyFormat/combinedAESGCM(key:authenticating:)`` with the old key: such blobs then open with
`needsResealing` set, and ``SealedValue/reseal(_:context:keys:legacy:asOf:)`` moves each one to
the sealed format.

```swift
let legacyKey = SymmetricKey(size: .bits256)            // the store's existing key
let migrationKeys = try SealingKeyRing(active: legacyKey) // a 256-bit legacy key can also be the master
let oldBlob = try AES.GCM.seal(Data("v".utf8), using: legacyKey).combined ?? Data()

let legacy = LegacyFormat.combinedAESGCM(key: legacyKey)
let migrated = try SealedValue.reseal(oldBlob, context: context, keys: migrationKeys, legacy: legacy)
```

Without `legacy:`, an old blob is ``SealedStoreError/unsupportedFormat``. A legacy blob is bound
to no context, so during the window one copied from another store under the same key, or an old
copy put back, would open. Keep windows short, and close each one by no longer passing `legacy:`.

### What is not defended

- An attacker who can write both the sealed files and the anchor's store.
- Restoring a whole device from a backup that carries both.
- Anything once the master key is known.
- Who reads the plaintext after it is opened.
- The length of what was sealed: a blob's size gives it exactly.

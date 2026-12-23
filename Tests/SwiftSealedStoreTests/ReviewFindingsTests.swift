import Crypto
import Foundation
import Testing
@testable import SwiftSealedStore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// Regression tests for the separate-agent review of 2026-12-22 (design, order of work step 3).
// Each test plays out the reviewer's failure scenario; each failed before its fix.

@Suite("Review finding 1: a pending seal that landed is promoted, not left open")
struct PendingPromotionTests {
    let fixture = FileFixture()

    /// Plays out a write that crashed after the replace and before didReplace: the anchor holds
    /// current = old, pending = new, and the file on disk is new.
    func crashedWrite(_ path: String, anchor: InMemoryAnchor) throws -> (old: Data, new: Data) {
        try SealedFile.write(Data("old".utf8), to: path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        let old = try TestDirectory.bytes(path)
        let blob = try SealedValue.seal(Data("new".utf8), context: try fixture.context(), keys: try fixture.ring())
        try anchor.willReplace(try fixture.context(), with: try SealedHeaderFields.parse(blob, policy: .aes256GCM).sealID)
        try TestDirectory.plant(blob, at: path)
        return (old, blob)
    }

    @Test("Reading the landed pending file promotes it, so the older file is stale from then on")
    func readPromotes() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc"
        let anchor = InMemoryAnchor()
        let (old, new) = try crashedWrite(path, anchor: anchor)
        #expect(try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)?.plaintext == Data("new".utf8))
        let newID = try SealedHeaderFields.parse(new, policy: .aes256GCM).sealID
        #expect(anchor.stored(try fixture.context()) == AnchorState(current: newID, pending: nil))
        try TestDirectory.plant(old, at: path)
        #expect(throws: SealedStoreError.staleFile) {
            _ = try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        }
    }

    @Test("readStream promotes a landed pending seal too")
    func readStreamPromotes() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc"
        let anchor = InMemoryAnchor()
        let (_, new) = try crashedWrite(path, anchor: anchor)
        _ = try SealedFile.readStream(path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        #expect(anchor.stored(try fixture.context())?.current == (try SealedHeaderFields.parse(new, policy: .aes256GCM).sealID))
    }

    @Test("After a crash, a later write that fails does not make the genuine file stale")
    func crashThenFailedWrite() throws {
        let dir = try TestDirectory.make()
        defer {
            _ = chmod(dir, 0o700)
            TestDirectory.remove(dir)
        }
        let path = dir + "/doc"
        let anchor = InMemoryAnchor()
        _ = try crashedWrite(path, anchor: anchor)
        // The next write fails at the replace: the directory no longer takes new files.
        #expect(chmod(dir, 0o500) == 0)
        #expect(throws: SealedStoreError.self) {
            try SealedFile.write(Data("third".utf8), to: path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        }
        #expect(chmod(dir, 0o700) == 0)
        let opened = try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        #expect(opened?.plaintext == Data("new".utf8))
    }

    @Test("A streamed write promotes a landed pending seal before recording its own")
    func streamedWritePromotesFirst() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc"
        let anchor = InMemoryAnchor()
        let (_, new) = try crashedWrite(path, anchor: anchor)
        let writer = try SealedFile.writeStream(to: path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        try writer.write(Data("third".utf8))
        // Abandon it: the promotion must already have happened, independent of this write.
        _ = writer
        let newID = try SealedHeaderFields.parse(new, policy: .aes256GCM).sealID
        #expect(anchor.stored(try fixture.context())?.current == newID)
    }
}

@Suite("Review finding 2: a first write that fails leaves the context unwritten")
struct FirstWriteTests {
    let fixture = FileFixture()

    @Test("A failed first anchored write reads as nil afterwards, not missingFile")
    func failedFirstWrite() throws {
        let dir = try TestDirectory.make()
        defer {
            _ = chmod(dir, 0o700)
            TestDirectory.remove(dir)
        }
        let path = dir + "/doc"
        let anchor = InMemoryAnchor()
        #expect(chmod(dir, 0o500) == 0)
        #expect(throws: SealedStoreError.self) {
            try SealedFile.write(Data("first".utf8), to: path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        }
        #expect(chmod(dir, 0o700) == 0)
        #expect(anchor.stored(try fixture.context())?.current == nil)
        #expect(try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor) == nil)
    }
}

@Suite("Review finding 4: the header bytes are bound as read, not as constants")
struct HeaderBindingTests {
    @Test("A parsed header's derivation prefix is the blob's own first 33 bytes, whatever the policy admits")
    func boundAsRead() throws {
        let vectors = try OracleVectors.load()
        let blob = try Hex.data(try #require(vectors.seals.first?.blob))
        var changed = blob
        changed[5] = 0x02
        // A wider policy than version 1 has, built only to show the binding does not assume 0x01.
        let wide = SealedAlgorithmPolicy(allowed: [0x01, 0x02])
        let header = try SealedHeaderFields.parse(changed, policy: wide)
        #expect(header.derivationPrefix == changed.prefix(33))
        #expect(header.serialized() == changed.prefix(97))
    }
}

@Suite("Review finding 6: subjects are normalized to NFC")
struct SubjectNormalizationTests {
    @Test("A subject in NFD and the same subject in NFC encode alike, so a value sealed under one opens under the other")
    func normalization() throws {
        let composed = "caf\u{E9}.md"            // é as one scalar (NFC)
        let decomposed = "cafe\u{301}.md"         // e + combining acute (NFD)
        let nfc = try SealingContext(namespace: "vaultmcp", purpose: "restricted-document", subject: composed)
        let nfd = try SealingContext(namespace: "vaultmcp", purpose: "restricted-document", subject: decomposed)
        // Hand-derived: 0x01, then subject length 8 and the NFC bytes 63 61 66 c3 a9 2e 6d 64.
        #expect(nfd.encoded.suffix(10) == (try Hex.data("01 08 636166c3a92e6d64")))
        #expect(nfd.encoded == nfc.encoded)
        #expect(nfd == nfc)
        let ring = try SealingKeyRing(active: SymmetricKey(data: Data(repeating: 0x42, count: 32)))
        let sealed = try SealedValue.seal(Data("x".utf8), context: nfd, keys: ring)
        #expect(try SealedValue.open(sealed, context: nfc, keys: ring).plaintext == Data("x".utf8))
    }
}

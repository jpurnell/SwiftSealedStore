import Crypto
import Foundation
import Testing
@testable import SwiftSealedStore

// Slice 4 of revision 4: finding blobs a retired key still holds (SealedHeader.peek) and moving
// them to the active key (SealedValue.reseal), so a retired key can be removed (design 4.2).

@Suite("SealedHeader.peek: an unauthenticated inventory")
struct SealedHeaderPeekTests {

    func traceBlob() throws -> (Data, OracleVectors) {
        let vectors = try OracleVectors.load()
        let trace = try #require(vectors.seals.first { $0.name == "validation trace: hello" })
        return (try Hex.data(try #require(trace.blob)), vectors)
    }

    @Test("Peek reports format, algorithm and the oracle's key ID, from the first 22 bytes alone")
    func peekOracleBlob() throws {
        let (blob, vectors) = try traceBlob()
        let expectedID = try SealingKeyID(rawValue: try Hex.data(vectors.keyIDs[0].keyID))
        for length in [22, 97, blob.count] {
            let summary = try SealedHeader.peek(blob.prefix(length))
            #expect(summary.format == 0x01)
            #expect(summary.algorithm == 0x01)
            #expect(summary.keyID == expectedID, "prefix of \(length) bytes")
        }
    }

    @Test("Peek refuses fewer than 22 bytes, a wrong magic and an unknown format")
    func peekRefuses() throws {
        let (blob, _) = try traceBlob()
        #expect(throws: SealedStoreError.unsupportedFormat) { _ = try SealedHeader.peek(blob.prefix(21)) }
        #expect(throws: SealedStoreError.unsupportedFormat) { _ = try SealedHeader.peek(Data("not sealed at all, just text".utf8)) }
        var format2 = blob
        format2[4] = 0x02
        #expect(throws: SealedStoreError.unsupportedFormat) { _ = try SealedHeader.peek(format2) }
    }

    @Test("Peek is unauthenticated: it reports an edited key ID or algorithm as written, where open would refuse")
    func peekIsUnauthenticated() throws {
        let (blob, _) = try traceBlob()
        var edited = blob
        edited[6] ^= 0xFF
        edited[5] = 0x02
        let summary = try SealedHeader.peek(edited)
        #expect(summary.keyID.rawValue == edited[6..<22])
        #expect(summary.algorithm == 0x02)
        let ring = try SealingKeyRing(active: SymmetricKey(data: Data((0..<32).map { UInt8($0) })))
        let context = try SealingContext(namespace: "test", purpose: "ctx")
        #expect(throws: SealedStoreError.algorithmNotAllowed) { _ = try SealedValue.open(edited, context: context, keys: ring) }
    }
}

@Suite("SealedValue.reseal and removing a retired key")
struct ResealTests {
    let old = SymmetricKey(data: Data((0..<32).map { UInt8($0) }))
    let new = SymmetricKey(data: Data((0..<32).map { UInt8(0x40 + $0) }))

    func context() throws -> SealingContext { try SealingContext(namespace: "swiftpushinbox", purpose: "history") }

    @Test("Reseal moves a blob to the active key: same plaintext, new seal ID, no longer needs resealing")
    func resealMovesToActive() throws {
        let blob = try SealedValue.seal(Data("message".utf8), context: try context(), keys: try SealingKeyRing(active: old))
        let rotated = try SealingKeyRing(active: new, retired: [RetiredSealingKey(old)])
        let before = try SealedValue.open(blob, context: try context(), keys: rotated)
        #expect(before.needsResealing)
        let resealed = try SealedValue.reseal(blob, context: try context(), keys: rotated)
        let after = try SealedValue.open(resealed, context: try context(), keys: rotated)
        #expect(after.plaintext == Data("message".utf8))
        #expect(after.keyID == SealingKeyID(master: new))
        #expect(!after.needsResealing)
        #expect(after.sealID != before.sealID)
        #expect(try SealedHeader.peek(resealed).keyID == SealingKeyID(master: new))
    }

    @Test("Reseal refuses what open refuses: a wrong context, an expired key, an unknown key")
    func resealRefuses() throws {
        let blob = try SealedValue.seal(Data("message".utf8), context: try context(), keys: try SealingKeyRing(active: old))
        let notAfter = Date(timeIntervalSince1970: 1_800_000_000)
        let rotated = try SealingKeyRing(active: new, retired: [RetiredSealingKey(old, notAfter: notAfter)])
        let wrong = try SealingContext(namespace: "swiftpushinbox", purpose: "drafts")
        #expect(throws: SealedStoreError.authenticationFailed) { _ = try SealedValue.reseal(blob, context: wrong, keys: rotated, asOf: notAfter) }
        #expect(throws: SealedStoreError.retiredKeyExpired(SealingKeyID(master: old))) {
            _ = try SealedValue.reseal(blob, context: try context(), keys: rotated, asOf: notAfter.addingTimeInterval(1))
        }
        #expect(throws: SealedStoreError.unknownKeyID(SealingKeyID(master: old))) {
            _ = try SealedValue.reseal(blob, context: try context(), keys: try SealingKeyRing(active: new))
        }
    }

    @Test("The removal workflow: peek finds the blobs on the retired key, reseal moves them, then a ring without it opens everything")
    func removalWorkflow() throws {
        let oldRing = try SealingKeyRing(active: old)
        var store = try (0..<5).map { index in
            try SealedValue.seal(Data("item \(index)".utf8), context: try context(), keys: oldRing)
        }
        let rotated = try SealingKeyRing(active: new, retired: [RetiredSealingKey(old)])
        store.append(try SealedValue.seal(Data("item 5".utf8), context: try context(), keys: rotated))
        let oldID = SealingKeyID(master: old)
        #expect(try store.filter { try SealedHeader.peek($0).keyID == oldID }.count == 5)
        store = try store.map { blob in
            try SealedHeader.peek(blob).keyID == oldID ? try SealedValue.reseal(blob, context: try context(), keys: rotated) : blob
        }
        #expect(try store.filter { try SealedHeader.peek($0).keyID == oldID }.isEmpty)
        let withoutOld = try SealingKeyRing(active: new)
        for (index, blob) in store.enumerated() {
            #expect(try SealedValue.open(blob, context: try context(), keys: withoutOld).plaintext == Data("item \(index)".utf8))
        }
    }
}

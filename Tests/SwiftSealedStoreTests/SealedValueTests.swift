import Crypto
import Foundation
import Testing
@testable import SwiftSealedStore

// Slice 3 of revision 4: whole values sealed and opened, with the key commitment.
// Expected bytes come from the Python oracle; expected errors follow from the header table in
// design section 4.3 and the opening order in section 4.5, region by region.

@Suite("SealedValue against the oracle")
struct SealedValueOracleTests {

    func inputs(_ item: OracleVectors.SealCase) throws -> (SealingKeyRing, SealingContext, Data) {
        let ring = try SealingKeyRing(active: SymmetricKey(data: try Hex.data(item.master)))
        let context = try SealingContext(namespace: item.namespace, purpose: item.purpose, subject: item.subject)
        return (ring, context, try item.plaintextData())
    }

    @Test("Sealing with the oracle's salt and nonce prefix gives the oracle's exact blob, for every case")
    func sealMatchesOracle() throws {
        let vectors = try OracleVectors.load()
        #expect(vectors.seals.count == 6)
        for item in vectors.seals {
            let (ring, context, plaintext) = try inputs(item)
            let blob = try SealedValue.seal(
                plaintext, context: context, keys: ring, salt: try Hex.data(item.salt), noncePrefix: try Hex.data(item.noncePrefix)
            )
            #expect(blob.count == item.blobLength, "\(item.name)")
            #expect(Hex.string(Data(SHA384.hash(data: blob))) == item.blobSHA384, "\(item.name)")
            if let expected = item.blob {
                #expect(blob == (try Hex.data(expected)), "\(item.name)")
            }
        }
    }

    @Test("Opening the oracle's blobs gives back the plaintext, the key ID and the seal ID")
    func openOracleBlobs() throws {
        let vectors = try OracleVectors.load()
        for item in vectors.seals {
            let (ring, context, plaintext) = try inputs(item)
            let blob = try SealedValue.seal(
                plaintext, context: context, keys: ring, salt: try Hex.data(item.salt), noncePrefix: try Hex.data(item.noncePrefix)
            )
            #expect(Hex.string(Data(SHA384.hash(data: blob))) == item.blobSHA384, "the blob opened is the oracle's: \(item.name)")
            let opened = try SealedValue.open(blob, context: context, keys: ring)
            #expect(opened.plaintext == plaintext, "\(item.name)")
            #expect(opened.keyID == ring.activeID)
            #expect(opened.sealID.rawValue == (try Hex.data(item.salt)))
            #expect(!opened.needsResealing)
        }
    }
}

@Suite("SealedValue behaviour")
struct SealedValueTests {
    let master = SymmetricKey(data: Data((0..<32).map { UInt8($0) }))
    let other = SymmetricKey(data: Data((0..<32).map { UInt8(0x40 + $0) }))

    func context(_ purpose: String = "ctx") throws -> SealingContext { try SealingContext(namespace: "test", purpose: purpose) }

    /// The oracle's validation-trace blob: "hello" for (test, ctx) under key 00..1f.
    func traceBlob() throws -> Data {
        let vectors = try OracleVectors.load()
        let trace = try #require(vectors.seals.first { $0.name == "validation trace: hello" })
        return try Hex.data(try #require(trace.blob))
    }

    @Test("Round trips at 0 bytes, 1 byte and 1 MiB with a fresh salt; the same plaintext seals differently each time")
    func roundTrips() throws {
        let ring = try SealingKeyRing(active: master)
        for length in [0, 1, 1 << 20] {
            let plaintext = Data((0..<length).map { UInt8($0 % 251) })
            let one = try SealedValue.seal(plaintext, context: try context(), keys: ring)
            let two = try SealedValue.seal(plaintext, context: try context(), keys: ring)
            #expect(one != two, "a fresh salt and nonce prefix every time")
            #expect(one[SealedFormat.saltRange] != two[SealedFormat.saltRange])
            #expect(try SealedValue.open(one, context: try context(), keys: ring).plaintext == plaintext)
            // Length: 97 header + plaintext + 16 per segment (closed form, section 4.3).
            let segments = try SealedSegments.segmentCount(plaintextLength: UInt64(length), segmentSize: 65_536, headerLength: 97)
            #expect(one.count == 97 + length + 16 * Int(segments))
        }
    }

    @Test("Flipping each byte of a sealed value fails with the error its header region calls for")
    func everyByteFlipped() throws {
        let blob = try traceBlob()
        let ring = try SealingKeyRing(active: master)
        #expect(blob.count == 118)
        for position in blob.indices {
            var changed = blob
            changed[position] ^= 0x01
            let expected: SealedStoreError
            switch position {
            case 0..<5, 22..<26: expected = .unsupportedFormat           // magic, format, segment size
            case 5: expected = .algorithmNotAllowed                       // 0x01 becomes 0x00
            case 6..<22: expected = .unknownKeyID(try SealingKeyID(rawValue: changed[6..<22]))
            default: expected = .authenticationFailed                     // prefix, salt, commitment, segments
            }
            #expect(throws: expected, "byte \(position)") { _ = try SealedValue.open(changed, context: try context(), keys: ring) }
        }
    }

    @Test("Cut to any shorter length: under 113 bytes is unsupportedFormat, from 113 up is authenticationFailed; appended bytes fail too")
    func truncatedAndExtended() throws {
        let blob = try traceBlob()
        let ring = try SealingKeyRing(active: master)
        for length in 0..<blob.count {
            let expected: SealedStoreError = length < 113 ? .unsupportedFormat : .authenticationFailed
            #expect(throws: expected, "cut to \(length)") { _ = try SealedValue.open(blob.prefix(length), context: try context(), keys: ring) }
        }
        var extended = blob
        extended.append(0x00)
        #expect(throws: SealedStoreError.authenticationFailed) { _ = try SealedValue.open(extended, context: try context(), keys: ring) }
    }

    @Test("A value sealed for one context does not open as another, including two consumers' contexts")
    func contextBinding() throws {
        let ring = try SealingKeyRing(active: master)
        let oauth = try SealingContext(namespace: "swift-oauth", purpose: "client-storage")
        let mcp = try SealingContext(namespace: "swiftmcpclient", purpose: "registration-store")
        let blob = try SealedValue.seal(Data("token".utf8), context: oauth, keys: ring)
        #expect(throws: SealedStoreError.authenticationFailed) { _ = try SealedValue.open(blob, context: mcp, keys: ring) }
        let withSubject = try SealingContext(namespace: "swift-oauth", purpose: "client-storage", subject: "")
        #expect(throws: SealedStoreError.authenticationFailed) { _ = try SealedValue.open(blob, context: withSubject, keys: ring) }
        #expect(try SealedValue.open(blob, context: oauth, keys: ring).plaintext == Data("token".utf8))
    }

    @Test("A key not in the ring is unknownKeyID; a retired key opens with needsResealing")
    func keyRing() throws {
        let blob = try SealedValue.seal(Data("v".utf8), context: try context(), keys: try SealingKeyRing(active: master))
        let stranger = try SealingKeyRing(active: other)
        #expect(throws: SealedStoreError.unknownKeyID(SealingKeyID(master: master))) {
            _ = try SealedValue.open(blob, context: try context(), keys: stranger)
        }
        let rotated = try SealingKeyRing(active: other, retired: [RetiredSealingKey(master)])
        let opened = try SealedValue.open(blob, context: try context(), keys: rotated)
        #expect(opened.needsResealing)
        #expect(opened.keyID == SealingKeyID(master: master))
        #expect(opened.plaintext == Data("v".utf8))
    }

    @Test("An expired retired key is refused before any decryption; the clock is the caller's")
    func expiredKey() throws {
        let blob = try SealedValue.seal(Data("v".utf8), context: try context(), keys: try SealingKeyRing(active: master))
        let notAfter = Date(timeIntervalSince1970: 1_800_000_000)
        let rotated = try SealingKeyRing(active: other, retired: [RetiredSealingKey(master, notAfter: notAfter)])
        _ = try SealedValue.open(blob, context: try context(), keys: rotated, asOf: notAfter.addingTimeInterval(-1))
        #expect(throws: SealedStoreError.retiredKeyExpired(SealingKeyID(master: master))) {
            _ = try SealedValue.open(blob, context: try context(), keys: rotated, asOf: notAfter.addingTimeInterval(1))
        }
    }
}

@Suite("Key commitment (design section 4.3)")
struct KeyCommitmentTests {
    let master = SymmetricKey(data: Data((0..<32).map { UInt8($0) }))

    @Test("A flipped commitment byte is refused, although every segment is still genuine: only the commitment check can refuse it")
    func commitmentIsChecked() throws {
        let vectors = try OracleVectors.load()
        let trace = try #require(vectors.seals.first { $0.name == "validation trace: hello" })
        let blob = try Hex.data(try #require(trace.blob))
        let context = try SealingContext(namespace: "test", purpose: "ctx")
        let ring = try SealingKeyRing(active: master)
        let okm = try Hex.data(trace.okm)
        for position in SealedFormat.commitmentRange {
            var changed = blob
            changed[position] ^= 0x80
            #expect(throws: SealedStoreError.authenticationFailed, "commitment byte \(position)") {
                _ = try SealedValue.open(changed, context: context, keys: ring)
            }
            // The counterfactual: the commitment is not an input to the key, so the segments of the
            // changed blob still open under the oracle's segment key. Without the check, it would open.
            let segments = try SealedSegments.open(
                Data(changed.dropFirst(97)), key: SymmetricKey(data: okm.prefix(32)),
                noncePrefix: Data(changed[SealedFormat.noncePrefixRange]), segmentSize: 65_536, headerLength: 97
            )
            #expect(segments == Data("hello".utf8))
        }
    }

    @Test("The commitment comparison is false for a difference at every position and for any other length, true only for equal bytes")
    func comparison() throws {
        let reference = Data((0..<32).map { UInt8($0) })
        #expect(ConstantTime.equal(reference, Data(reference)))
        for position in 0..<32 {
            var changed = reference
            changed[position] ^= 0x01
            #expect(!ConstantTime.equal(reference, changed), "position \(position)")
        }
        #expect(!ConstantTime.equal(reference, reference.prefix(31)))
        #expect(!ConstantTime.equal(reference, Data()))
    }

    @Test("The commitment differs when the master key, the salt or the context differs (oracle values)")
    func commitmentsDiffer() throws {
        let vectors = try OracleVectors.load()
        let commitments = Set(try vectors.seals.map { Data(try Hex.data($0.okm).suffix(32)) })
        // The six oracle seals share one salt and nonce prefix. Four are (key 00..1f, test/ctx) and
        // differ only in plaintext, which is not a derivation input: one commitment. The other two
        // are key 40..5f with two different contexts: two more. So exactly three.
        #expect(commitments.count == 3)
        // A different salt, everything else equal, gives a different commitment.
        let context = try SealingContext(namespace: "test", purpose: "ctx")
        let ring = try SealingKeyRing(active: master)
        let prefix = Data([0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6])
        let saltA = Data((0..<32).map { UInt8(0xC0 + $0) })
        let saltB = Data(repeating: 0x00, count: 32)
        let sealedA = try SealedValue.seal(Data("hello".utf8), context: context, keys: ring, salt: saltA, noncePrefix: prefix)
        let sealedB = try SealedValue.seal(Data("hello".utf8), context: context, keys: ring, salt: saltB, noncePrefix: prefix)
        #expect(sealedA[SealedFormat.commitmentRange] != sealedB[SealedFormat.commitmentRange])
    }
}

import Crypto
import Foundation
import Testing
@testable import SwiftSealedStore

// Slice 2 of revision 4: the segment layer (Tink's AES-GCM-HKDF streaming layer, exactly) and the
// HKDF-SHA384 the key derivation uses. Expected bytes are published vectors (Tink, Wycheproof) or
// closed-form segment arithmetic stated in the comments.

@Suite("Primitive vectors: Wycheproof AES-GCM and HKDF-SHA384")
struct PrimitiveVectorTests {

    @Test("Every Wycheproof AES-GCM case with a 96-bit IV and no AAD: valid ones seal and open exactly, invalid ones are refused")
    func wycheproofAESGCM() throws {
        let file = try FixtureFile.decode(WycheproofAESGCM.self, at: "wycheproof/aes_gcm_test.json")
        var valid = 0
        var invalid = 0
        for group in file.testGroups where group.ivSize == 96 {
            for item in group.tests where item.aad.isEmpty {
                let key = SymmetricKey(data: try Hex.data(item.key))
                let nonce = try Hex.data(item.iv)
                let sealedBytes = try Hex.data(item.ct + item.tag)
                if item.result == "valid" {
                    valid += 1
                    let sealed = try SealedSegments.sealOne(try Hex.data(item.msg), key: key, nonce: nonce)
                    #expect(sealed == sealedBytes, "tcId \(item.tcId)")
                    #expect(try SealedSegments.openOne(sealedBytes, key: key, nonce: nonce) == (try Hex.data(item.msg)), "tcId \(item.tcId)")
                } else {
                    invalid += 1
                    #expect(throws: SealedStoreError.authenticationFailed, "tcId \(item.tcId)") {
                        _ = try SealedSegments.openOne(sealedBytes, key: key, nonce: nonce)
                    }
                }
            }
        }
        // Counted from the file with Python on 2026-12-22: valid 22 (128-bit keys) + 21 (192) + 21 (256)
        // = 64, invalid 27 per key size = 81. Guards against the filter silently selecting nothing.
        #expect(valid == 64)
        #expect(invalid == 81)
    }

    @Test("Every Wycheproof HKDF-SHA384 case: valid ones match, the three oversize requests are refused")
    func wycheproofHKDF() throws {
        let file = try FixtureFile.decode(WycheproofHKDF.self, at: "wycheproof/hkdf_sha384_test.json")
        var checked = 0
        var refused = 0
        for group in file.testGroups {
            for item in group.tests {
                let okm = SealedDerivation.hkdfSHA384(
                    ikm: SymmetricKey(data: try Hex.data(item.ikm)),
                    salt: try Hex.data(item.salt),
                    info: try Hex.data(item.info),
                    outputByteCount: item.size
                )
                if item.result == "valid" {
                    checked += 1
                    #expect(okm == (try Hex.data(item.okm)), "tcId \(item.tcId)")
                } else {
                    refused += 1
                    #expect(okm == nil, "tcId \(item.tcId)")
                }
            }
        }
        #expect(file.numberOfTests == 83)
        #expect(checked == 80)
        #expect(refused == 3)
    }
}

@Suite("Segment layer: Tink's vectors")
struct TinkVectorTests {

    @Test("All eight Tink vectors seal to Tink's exact ciphertext and open to its plaintext")
    func tinkVectors() throws {
        let file = try FixtureFile.decode(TinkStreamingVectors.self, at: "tink/tink_streaming_vectors.json")
        #expect(file.vectors.count == 8)
        for vector in file.vectors {
            let ciphertext = try Hex.data(vector.ciphertext)
            let body = ciphertext.dropFirst(vector.headerLength)
            let key = SymmetricKey(data: try Hex.data(vector.derivedKey))
            let prefix = try Hex.data(vector.noncePrefix)
            let segments = try SealedSegments.seal(
                try Hex.data(vector.plaintext), key: key, noncePrefix: prefix,
                segmentSize: vector.segmentSize, headerLength: vector.headerLength
            )
            #expect(segments.count == vector.segments, "Tink vector \(vector.tinkVector)")
            #expect(Data(segments.joined()) == Data(body), "Tink vector \(vector.tinkVector)")
            let opened = try SealedSegments.open(
                Data(body), key: key, noncePrefix: prefix, segmentSize: vector.segmentSize, headerLength: vector.headerLength
            )
            #expect(opened == (try Hex.data(vector.plaintext)), "Tink vector \(vector.tinkVector)")
        }
    }

    @Test("Flipping any byte of Tink's three-segment vector fails authentication")
    func tinkTamper() throws {
        let file = try FixtureFile.decode(TinkStreamingVectors.self, at: "tink/tink_streaming_vectors.json")
        let vector = try #require(file.vectors.first { $0.tinkVector == 0 })
        let body = Data(try Hex.data(vector.ciphertext).dropFirst(vector.headerLength))
        let key = SymmetricKey(data: try Hex.data(vector.derivedKey))
        let prefix = try Hex.data(vector.noncePrefix)
        for position in body.indices {
            var changed = body
            changed[position] ^= 0x01
            #expect(throws: SealedStoreError.authenticationFailed, "byte \(position)") {
                _ = try SealedSegments.open(changed, key: key, noncePrefix: prefix, segmentSize: 64, headerLength: 24)
            }
        }
    }
}

@Suite("Segment layer: structure")
struct SegmentStructureTests {
    // A small layout so many segments stay cheap: 64-byte segments after a 24-byte header, as in
    // Tink's vectors. Segment 0 holds 64 - 24 - 16 = 24 plaintext bytes; later ones 64 - 16 = 48.
    let key = SymmetricKey(data: Data((0..<32).map { UInt8(0x80 + $0) }))
    let prefix = Data([0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6])
    let segmentSize = 64
    let headerLength = 24

    func plaintext(_ count: Int) -> Data { Data((0..<count).map { UInt8($0 % 251) }) }

    func seal(_ count: Int) throws -> [Data] {
        try SealedSegments.seal(plaintext(count), key: key, noncePrefix: prefix, segmentSize: segmentSize, headerLength: headerLength)
    }

    func open(_ segments: [Data]) throws -> Data {
        try SealedSegments.open(Data(segments.joined()), key: key, noncePrefix: prefix, segmentSize: segmentSize, headerLength: headerLength)
    }

    @Test("Segment counts and sizes follow the closed form: 24 bytes in segment 0, then 48 each, every segment but the last full")
    func arithmetic() throws {
        // (plaintext length, expected segment ciphertext sizes): each is plaintext in it + 16.
        let cases: [(Int, [Int])] = [
            (0, [16]),             // one empty final segment
            (1, [17]),
            (24, [40]),            // segment 0 exactly full, and final
            (25, [40, 17]),        // one byte spills into segment 1
            (72, [40, 64]),        // 24 + 48: two full segments, the second final
            (73, [40, 64, 17]),
            (24 + 48 * 3, [40, 64, 64, 64]),
        ]
        for (length, sizes) in cases {
            let segments = try seal(length)
            #expect(segments.map(\.count) == sizes, "length \(length)")
            #expect(try open(segments) == plaintext(length), "length \(length)")
        }
    }

    @Test("The nonce is prefix, big-endian segment index, then 0x01 on the final segment and 0x00 before it")
    func nonceLayout() throws {
        let nonce = try SealedSegments.nonce(prefix: prefix, index: 0x0102_0304, isLast: true)
        #expect(nonce == Data([0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0x01, 0x02, 0x03, 0x04, 0x01]))
        let notLast = try SealedSegments.nonce(prefix: prefix, index: 0, isLast: false)
        #expect(notLast == Data([0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0, 0, 0, 0, 0]))
        #expect(throws: SealedStoreError.unsupportedFormat) { _ = try SealedSegments.nonce(prefix: Data(count: 6), index: 0, isLast: true) }
    }

    @Test("A stream cut at any segment boundary, or anywhere inside a segment, fails authentication")
    func truncation() throws {
        let whole = Data(try seal(24 + 48 * 3 + 10).joined())
        for length in 0..<whole.count {
            #expect(throws: SealedStoreError.authenticationFailed, "cut to \(length)") {
                _ = try SealedSegments.open(whole.prefix(length), key: key, noncePrefix: prefix, segmentSize: segmentSize, headerLength: headerLength)
            }
        }
    }

    @Test("A dropped, duplicated, reordered or swapped segment fails authentication")
    func reordering() throws {
        let segments = try seal(24 + 48 * 3 + 10)
        #expect(segments.count == 5)
        let variants: [(String, [Data])] = [
            ("drop 1", [segments[0], segments[2], segments[3], segments[4]]),
            ("duplicate 1", [segments[0], segments[1], segments[1], segments[2], segments[3], segments[4]]),
            ("swap 1 and 2", [segments[0], segments[2], segments[1], segments[3], segments[4]]),
            ("drop the final", Array(segments.prefix(4))),
            ("final moved earlier", [segments[0], segments[1], segments[4], segments[2], segments[3]]),
        ]
        for (name, variant) in variants {
            #expect(throws: SealedStoreError.authenticationFailed, "\(name)") { _ = try open(variant) }
        }
    }

    @Test("A final flag on a segment that is not last fails, and a missing final flag fails")
    func finalFlag() throws {
        let data = plaintext(24 + 48 + 10)
        let zero = try SealedSegments.sealSegment(data.prefix(24), key: key, noncePrefix: prefix, index: 0, isLast: false)
        let earlyFinal = try SealedSegments.sealSegment(data.dropFirst(24).prefix(48), key: key, noncePrefix: prefix, index: 1, isLast: true)
        let lateFinal = try SealedSegments.sealSegment(data.dropFirst(72), key: key, noncePrefix: prefix, index: 2, isLast: true)
        #expect(throws: SealedStoreError.authenticationFailed) { _ = try open([zero, earlyFinal, lateFinal]) }
        let unflagged = try SealedSegments.sealSegment(data.dropFirst(72), key: key, noncePrefix: prefix, index: 2, isLast: false)
        let middle = try SealedSegments.sealSegment(data.dropFirst(24).prefix(48), key: key, noncePrefix: prefix, index: 1, isLast: false)
        #expect(throws: SealedStoreError.authenticationFailed) { _ = try open([zero, middle, unflagged]) }
        // And the honest version of the same three segments opens.
        #expect(try open([zero, middle, lateFinal]) == data)
    }

    @Test("A segment spliced in from another stream under the same key but another prefix fails")
    func splice() throws {
        let ours = try seal(24 + 48 + 10)
        let otherPrefix = Data([0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6])
        let theirs = try SealedSegments.seal(plaintext(24 + 48 + 10), key: key, noncePrefix: otherPrefix, segmentSize: segmentSize, headerLength: headerLength)
        #expect(throws: SealedStoreError.authenticationFailed) { _ = try open([ours[0], theirs[1], ours[2]]) }
    }

    @Test("A later segment holding no plaintext (a bare tag) is refused even if its tag is genuine")
    func emptyLaterSegment() throws {
        let data = plaintext(24)
        let zero = try SealedSegments.sealSegment(data, key: key, noncePrefix: prefix, index: 0, isLast: false)
        let emptyFinal = try SealedSegments.sealSegment(Data(), key: key, noncePrefix: prefix, index: 1, isLast: true)
        #expect(throws: SealedStoreError.authenticationFailed) { _ = try open([zero, emptyFinal]) }
    }

    @Test("At most 2^32 segments: the count is computed in 64 bits without allocating, and one more byte is tooLarge")
    func segmentLimit() throws {
        // UInt64, not Int: watchOS on arm64_32 has a 32-bit Int, where 2^32 does not fit.
        // With 65,536-byte segments and the 97-byte header: 65,423 bytes in segment 0, 65,520 after.
        let first: UInt64 = 65_423
        let later: UInt64 = 65_520
        let maximum = first + later * UInt64(UInt32.max)  // segment 0 plus 2^32 - 1 later segments
        #expect(try SealedSegments.segmentCount(plaintextLength: maximum, segmentSize: 65_536, headerLength: 97) == UInt64(UInt32.max) + 1)
        #expect(throws: SealedStoreError.tooLarge) {
            _ = try SealedSegments.segmentCount(plaintextLength: maximum + 1, segmentSize: 65_536, headerLength: 97)
        }
        // Closed form at the small end: 0 and 65,423 bytes are one segment, 65,424 two, 65,423 + 65,520 two, one more three.
        let expected: [(UInt64, UInt64)] = [(0, 1), (first, 1), (first + 1, 2), (first + later, 2), (first + later + 1, 3)]
        for (length, count) in expected {
            #expect(try SealedSegments.segmentCount(plaintextLength: length, segmentSize: 65_536, headerLength: 97) == count, "\(length)")
        }
    }

    @Test("A layout with no room for plaintext in segment 0 is refused")
    func impossibleLayout() throws {
        #expect(throws: SealedStoreError.unsupportedFormat) {
            _ = try SealedSegments.seal(Data(), key: key, noncePrefix: prefix, segmentSize: 40, headerLength: 24)
        }
    }
}

import Crypto
import Foundation
import Testing
@testable import SwiftSealedStore

// Slice 1 of revision 4: the header, the context encoding, key IDs and the key ring.
// Expected bytes come from hand derivation (stated in the comments), from RFC 4231, or from the
// Python oracle (Fixtures/oracle). None was copied from this package's output.

@Suite("Header layout (design section 4.3)")
struct HeaderLayoutTests {

    @Test("The header is 97 bytes and a sealed value adds 113 bytes to its plaintext")
    func lengths() {
        // 4 magic + 1 format + 1 algorithm + 16 key ID + 4 segment size + 7 nonce prefix
        // + 32 salt + 32 commitment = 97; plus one 16-byte tag = 113.
        #expect(SealedFormat.headerLength == 97)
        #expect(SealedFormat.minimumSealedLength == 113)
        #expect(SealedFormat.segmentSize == 65_536)
        #expect(SealedFormat.firstSegmentCapacity == 65_536 - 97 - 16)
        #expect(SealedFormat.laterSegmentCapacity == 65_536 - 16)
    }

    @Test("Field offsets match the table in section 4.3")
    func offsets() {
        #expect(SealedFormat.keyIDRange == 6..<22)
        #expect(SealedFormat.segmentSizeRange == 22..<26)
        #expect(SealedFormat.noncePrefixRange == 26..<33)
        #expect(SealedFormat.saltRange == 33..<65)
        #expect(SealedFormat.commitmentRange == 65..<97)
    }

    @Test("The oracle's validation-trace header parses to its fields and writes back to the same 97 bytes")
    func parseAndWriteOracleHeader() throws {
        let vectors = try OracleVectors.load()
        let trace = try #require(vectors.seals.first { $0.name == "validation trace: hello" })
        let blob = try Hex.data(try #require(trace.blob))
        let header = try SealedHeaderFields.parse(blob, policy: .aes256GCM)
        let master = SymmetricKey(data: try Hex.data(trace.master))
        #expect(header.keyID == SealingKeyID(master: master))
        #expect(header.segmentSize == 65_536)
        #expect(header.noncePrefix == (try Hex.data(trace.noncePrefix)))
        #expect(header.sealID.rawValue == (try Hex.data(trace.salt)))
        #expect(header.commitment == (try Hex.data(trace.okm)).suffix(32))
        #expect(header.serialized() == blob.prefix(97))
        #expect(header.derivationPrefix == blob.prefix(33))
    }

    @Test("Parsing refuses a short input, a wrong magic and a wrong format as unsupportedFormat")
    func refusesMalformed() throws {
        let vectors = try OracleVectors.load()
        let blob = try Hex.data(try #require(vectors.seals.first?.blob))
        #expect(throws: SealedStoreError.unsupportedFormat) {
            _ = try SealedHeaderFields.parse(blob.prefix(96), policy: .aes256GCM)
        }
        var badMagic = blob
        badMagic[0] = 0x54
        #expect(throws: SealedStoreError.unsupportedFormat) { _ = try SealedHeaderFields.parse(badMagic, policy: .aes256GCM) }
        for format: UInt8 in [0x00, 0x02, 0xFF] {
            var badFormat = blob
            badFormat[4] = format
            #expect(throws: SealedStoreError.unsupportedFormat) { _ = try SealedHeaderFields.parse(badFormat, policy: .aes256GCM) }
        }
    }

    @Test("Algorithm 0x01 is the only one accepted; 0x00, 0x02 and 0xFF are algorithmNotAllowed")
    func algorithmPolicy() throws {
        let vectors = try OracleVectors.load()
        let blob = try Hex.data(try #require(vectors.seals.first?.blob))
        for algorithm: UInt8 in [0x00, 0x02, 0xFF] {
            var changed = blob
            changed[5] = algorithm
            #expect(throws: SealedStoreError.algorithmNotAllowed) { _ = try SealedHeaderFields.parse(changed, policy: .aes256GCM) }
        }
    }

    @Test("A segment size other than 65,536 is unsupportedFormat")
    func segmentSizeFixed() throws {
        let vectors = try OracleVectors.load()
        let blob = try Hex.data(try #require(vectors.seals.first?.blob))
        for size: [UInt8] in [[0, 0, 0x40, 0], [0, 1, 0, 1], [0, 0, 0, 0], [0xFF, 0xFF, 0xFF, 0xFF]] {
            var changed = blob
            changed.replaceSubrange(22..<26, with: size)
            #expect(throws: SealedStoreError.unsupportedFormat) { _ = try SealedHeaderFields.parse(changed, policy: .aes256GCM) }
        }
    }
}

@Suite("Sealing context (design section 4.1)")
struct SealingContextTests {

    @Test("Encoding, derived by hand: (test, ctx, no subject) is 01 04 'test' 03 'ctx' 00")
    func handDerived() throws {
        // 0x01, then length 4 and "test" (74 65 73 74), length 3 and "ctx" (63 74 78), then 0x00 for no subject.
        let context = try SealingContext(namespace: "test", purpose: "ctx")
        #expect(context.encoded == (try Hex.data("01 04 74657374 03 637478 00")))
        // An empty subject is present-but-empty: 0x01 then length 0, not the same as no subject.
        let empty = try SealingContext(namespace: "test", purpose: "ctx", subject: "")
        #expect(empty.encoded == (try Hex.data("01 04 74657374 03 637478 01 00")))
    }

    @Test("Every oracle context encodes to the oracle's bytes")
    func matchesOracle() throws {
        let vectors = try OracleVectors.load()
        #expect(vectors.contexts.count == 6)
        for item in vectors.contexts {
            let context = try SealingContext(namespace: item.namespace, purpose: item.purpose, subject: item.subject)
            #expect(context.encoded == (try Hex.data(item.encoded)), "\(item.namespace)/\(item.purpose)")
        }
    }

    @Test("Length prefixes keep (ab, c) and (a, bc) apart")
    func lengthPrefixed() throws {
        let one = try SealingContext(namespace: "ab", purpose: "c")
        let two = try SealingContext(namespace: "a", purpose: "bc")
        #expect(one.encoded != two.encoded)
        #expect(one != two)
    }

    @Test("Namespace and purpose: 1 to 64 characters from a-z 0-9 . -; anything else is invalidContext")
    func namespaceAndPurposeRules() throws {
        let bad = ["", String(repeating: "a", count: 65), "Upper", "under_score", "slash/", "space ", "colon:", "é"]
        for value in bad {
            #expect(throws: SealedStoreError.invalidContext, "namespace \(value)") { _ = try SealingContext(namespace: value, purpose: "p") }
            #expect(throws: SealedStoreError.invalidContext, "purpose \(value)") { _ = try SealingContext(namespace: "n", purpose: value) }
        }
        _ = try SealingContext(namespace: String(repeating: "a", count: 64), purpose: "0.9-z")
    }

    @Test("Subject: at most 128 UTF-8 bytes, counted in bytes not characters")
    func subjectRules() throws {
        _ = try SealingContext(namespace: "n", purpose: "p", subject: String(repeating: "s", count: 128))
        // "é" is two bytes in UTF-8: 64 of them are 128 bytes (allowed), 65 are 130 (refused).
        _ = try SealingContext(namespace: "n", purpose: "p", subject: String(repeating: "é", count: 64))
        #expect(throws: SealedStoreError.invalidContext) {
            _ = try SealingContext(namespace: "n", purpose: "p", subject: String(repeating: "é", count: 65))
        }
        #expect(throws: SealedStoreError.invalidContext) {
            _ = try SealingContext(namespace: "n", purpose: "p", subject: String(repeating: "s", count: 129))
        }
    }
}

@Suite("Key IDs (design section 4.2)")
struct SealingKeyIDTests {

    @Test("The HMAC behind the key ID is HMAC-SHA-384: RFC 4231 test cases 1 and 2")
    func rfc4231() throws {
        // RFC 4231 section 4.2, test case 1: key 0x0b * 20, data "Hi There".
        let one = SealingKeyID.hmacSHA384(key: Data(repeating: 0x0B, count: 20), message: Data("Hi There".utf8))
        #expect(one == (try Hex.data("""
            afd03944d84895626b0825f4ab46907f15f9dadbe4101ec6
            82aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6
            """)))
        // RFC 4231 section 4.3, test case 2: key "Jefe", data "what do ya want for nothing?".
        let two = SealingKeyID.hmacSHA384(key: Data("Jefe".utf8), message: Data("what do ya want for nothing?".utf8))
        #expect(two == (try Hex.data("""
            af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47
            e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649
            """)))
    }

    @Test("Key IDs match the oracle for four master keys")
    func matchesOracle() throws {
        let vectors = try OracleVectors.load()
        #expect(vectors.keyIDs.count == 4)
        for item in vectors.keyIDs {
            let id = SealingKeyID(master: SymmetricKey(data: try Hex.data(item.master)))
            #expect(id.rawValue == (try Hex.data(item.keyID)))
            #expect(id.description == item.keyID, "the description is the public ID in hex")
        }
    }

    @Test("A key ID round-trips through its 16 raw bytes, and other lengths are refused")
    func rawValue() throws {
        let id = SealingKeyID(master: SymmetricKey(data: Data(repeating: 0x5A, count: 32)))
        #expect(try SealingKeyID(rawValue: id.rawValue) == id)
        #expect(throws: SealedStoreError.unsupportedFormat) { _ = try SealingKeyID(rawValue: Data(count: 15)) }
        #expect(throws: SealedStoreError.unsupportedFormat) { _ = try SealingKeyID(rawValue: Data(count: 17)) }
    }
}

@Suite("Key ring and retired-key expiry (design section 4.2)")
struct SealingKeyRingTests {
    let active = SymmetricKey(data: Data((0..<32).map { UInt8($0) }))
    let retired = SymmetricKey(data: Data((0..<32).map { UInt8(0x40 + $0) }))

    @Test("Only 256-bit keys are accepted, active or retired")
    func keySize() throws {
        for byteCount in [16, 24, 31, 33, 64] {
            let wrong = SymmetricKey(data: Data(repeating: 0x11, count: byteCount))
            #expect(throws: SealedStoreError.invalidKey, "\(byteCount) bytes") { _ = try SealingKeyRing(active: wrong) }
            #expect(throws: SealedStoreError.invalidKey, "\(byteCount) bytes") {
                _ = try SealingKeyRing(active: active, retired: [RetiredSealingKey(wrong)])
            }
        }
    }

    @Test("Two keys with one ID are refused: active repeated as retired, or a retired key twice")
    func duplicates() throws {
        #expect(throws: SealedStoreError.duplicateKey) { _ = try SealingKeyRing(active: active, retired: [RetiredSealingKey(active)]) }
        #expect(throws: SealedStoreError.duplicateKey) {
            _ = try SealingKeyRing(active: active, retired: [RetiredSealingKey(retired), RetiredSealingKey(retired)])
        }
    }

    @Test("activeID and retiredIDs are the keys' fingerprints, retired in the order given")
    func ids() throws {
        let ring = try SealingKeyRing(active: active, retired: [RetiredSealingKey(retired)])
        #expect(ring.activeID == SealingKeyID(master: active))
        #expect(ring.retiredIDs == [SealingKeyID(master: retired)])
    }

    @Test("An ID not in the ring is unknownKeyID, naming the ID")
    func unknown() throws {
        let ring = try SealingKeyRing(active: active)
        let stranger = SealingKeyID(master: retired)
        #expect(throws: SealedStoreError.unknownKeyID(stranger)) { _ = try ring.entry(for: stranger, asOf: Date()) }
    }

    @Test("A retired key opens until its notAfter, inclusive, and is retiredKeyExpired one second later")
    func expiry() throws {
        let notAfter = Date(timeIntervalSince1970: 1_800_000_000)
        let ring = try SealingKeyRing(active: active, retired: [RetiredSealingKey(retired, notAfter: notAfter)])
        let id = SealingKeyID(master: retired)
        let before = try ring.entry(for: id, asOf: notAfter.addingTimeInterval(-1))
        #expect(!before.isActive)
        _ = try ring.entry(for: id, asOf: notAfter)
        #expect(throws: SealedStoreError.retiredKeyExpired(id)) { _ = try ring.entry(for: id, asOf: notAfter.addingTimeInterval(1)) }
    }

    @Test("The active key never expires, and a retired key without notAfter never expires")
    func noExpiry() throws {
        let ring = try SealingKeyRing(active: active, retired: [RetiredSealingKey(retired)])
        let farFuture = Date(timeIntervalSince1970: 4_000_000_000)
        #expect(try ring.entry(for: SealingKeyID(master: active), asOf: farFuture).isActive)
        #expect(try !ring.entry(for: SealingKeyID(master: retired), asOf: farFuture).isActive)
    }
}

@Suite("Seal IDs")
struct SealIDTests {
    @Test("A SealID is exactly 32 bytes")
    func length() throws {
        let raw = Data((0..<32).map { UInt8($0) })
        #expect(try SealID(rawValue: raw).rawValue == raw)
        #expect(throws: SealedStoreError.unsupportedFormat) { _ = try SealID(rawValue: Data(count: 31)) }
        #expect(throws: SealedStoreError.unsupportedFormat) { _ = try SealID(rawValue: Data(count: 33)) }
    }
}

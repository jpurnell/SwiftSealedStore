import Crypto
import Foundation
import Testing
@testable import SwiftSealedStore

// Slice 7 of revision 4: the opt-in reader for the deployed unheadered format (design section 6).
// The fixtures were sealed by each consumer's own code (scripts/legacy-fixtures) and their
// plaintexts recovered by Python's `cryptography` (Fixtures/legacy/add_plaintexts.py).

struct LegacyFixtures: Decodable {
    struct Case: Decodable {
        let consumer: String
        let key: String
        let blob: String
        let plaintext: String
    }

    let generatedWith: String
    let cases: [Case]
}

@Suite("Legacy format: AES-GCM combined, no header")
struct LegacyFormatTests {
    let master = SymmetricKey(data: Data((0..<32).map { UInt8(0x10 + $0) }))
    let context = { () throws -> SealingContext in try SealingContext(namespace: "swiftpushinbox", purpose: "history") }

    func fixtures() throws -> [LegacyFixtures.Case] {
        try FixtureFile.decode(LegacyFixtures.self, at: "legacy/legacy_fixtures.json").cases
    }

    @Test("Every consumer's real legacy blob opens with legacy:, needs resealing, and names the legacy key")
    func opensEachConsumer() throws {
        let cases = try fixtures()
        #expect(cases.count == 4)
        for item in cases {
            let legacyKey = SymmetricKey(data: try Hex.data(item.key))
            // The ring holds some 256-bit master; the legacy key is passed separately, so a 128-bit
            // legacy key (possible for swift-oauth) still opens.
            let opened = try SealedValue.open(
                try Hex.data(item.blob), context: try context(), keys: try SealingKeyRing(active: master),
                legacy: .combinedAESGCM(key: legacyKey)
            )
            #expect(opened.plaintext == (try Hex.data(item.plaintext)), "\(item.consumer)")
            #expect(opened.needsResealing, "\(item.consumer)")
            #expect(opened.keyID == SealingKeyID(master: legacyKey), "\(item.consumer)")
        }
    }

    @Test("Without legacy:, a legacy blob is unsupportedFormat; with the wrong legacy key or an edited blob, authenticationFailed")
    func refusals() throws {
        let item = try #require(try fixtures().first)
        let blob = try Hex.data(item.blob)
        let ring = try SealingKeyRing(active: master)
        #expect(throws: SealedStoreError.unsupportedFormat) { _ = try SealedValue.open(blob, context: try context(), keys: ring) }
        let wrong = SymmetricKey(data: Data(repeating: 0x99, count: 32))
        #expect(throws: SealedStoreError.authenticationFailed) {
            _ = try SealedValue.open(blob, context: try context(), keys: ring, legacy: .combinedAESGCM(key: wrong))
        }
        let legacyKey = SymmetricKey(data: try Hex.data(item.key))
        for position in [0, 11, 12, blob.count - 17, blob.count - 1] {
            var changed = blob
            changed[position] ^= 0x01
            #expect(throws: SealedStoreError.authenticationFailed, "byte \(position)") {
                _ = try SealedValue.open(changed, context: try context(), keys: ring, legacy: .combinedAESGCM(key: legacyKey))
            }
        }
        #expect(throws: SealedStoreError.authenticationFailed, "shorter than nonce and tag") {
            _ = try SealedValue.open(blob.prefix(27), context: try context(), keys: ring, legacy: .combinedAESGCM(key: legacyKey))
        }
    }

    @Test("A sealed blob still opens as sealed when legacy: is passed; a failing one is authenticationFailed, not a legacy error")
    func sealedTakesPrecedence() throws {
        let ring = try SealingKeyRing(active: master)
        let legacy = LegacyFormat.combinedAESGCM(key: master)
        let sealed = try SealedValue.seal(Data("new".utf8), context: try context(), keys: ring)
        let opened = try SealedValue.open(sealed, context: try context(), keys: ring, legacy: legacy)
        #expect(opened.plaintext == Data("new".utf8))
        #expect(!opened.needsResealing)
        var broken = sealed
        broken[broken.count - 1] ^= 0x01
        #expect(throws: SealedStoreError.authenticationFailed) { _ = try SealedValue.open(broken, context: try context(), keys: ring, legacy: legacy) }
    }

    @Test("The one-in-2^32 case: a legacy blob whose nonce happens to start SEAL still opens with legacy:")
    func sealPrefixedLegacyBlob() throws {
        // Built here with swift-crypto as the legacy code does, but with a chosen nonce: "SEAL", then
        // format 0x01 and algorithm 0x01, so the sealed path gets as far as the key-ID lookup.
        let nonce = Data([0x53, 0x45, 0x41, 0x4C, 0x01, 0x01, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        let box = try AES.GCM.seal(Data("collides".utf8), using: master, nonce: AES.GCM.Nonce(data: nonce))
        let blob = try #require(box.combined)
        let ring = try SealingKeyRing(active: master)
        #expect(throws: SealedStoreError.self) { _ = try SealedValue.open(blob, context: try context(), keys: ring) }
        let opened = try SealedValue.open(blob, context: try context(), keys: ring, legacy: .combinedAESGCM(key: master))
        #expect(opened.plaintext == Data("collides".utf8))
        #expect(opened.needsResealing)
    }

    @Test("Associated data, when the legacy format used it, must match")
    func associatedData() throws {
        let box = try AES.GCM.seal(Data("v".utf8), using: master, authenticating: Data("aad".utf8))
        let blob = try #require(box.combined)
        let ring = try SealingKeyRing(active: master)
        let opened = try SealedValue.open(blob, context: try context(), keys: ring, legacy: .combinedAESGCM(key: master, authenticating: Data("aad".utf8)))
        #expect(opened.plaintext == Data("v".utf8))
        #expect(throws: SealedStoreError.authenticationFailed) {
            _ = try SealedValue.open(blob, context: try context(), keys: ring, legacy: .combinedAESGCM(key: master))
        }
    }

    @Test("A legacy blob's seal ID is the SHA-256 of the whole blob, so two blobs never share one")
    func legacySealID() throws {
        let item = try #require(try fixtures().first)
        let blob = try Hex.data(item.blob)
        let opened = try SealedValue.open(
            blob, context: try context(), keys: try SealingKeyRing(active: master),
            legacy: .combinedAESGCM(key: SymmetricKey(data: try Hex.data(item.key)))
        )
        #expect(opened.sealID.rawValue == Data(SHA256.hash(data: blob)))
    }

    @Test("Migration: reseal turns each legacy blob into the sealed format, which opens without legacy:")
    func resealMigrates() throws {
        let ring = try SealingKeyRing(active: master)
        for item in try fixtures() {
            let legacy = LegacyFormat.combinedAESGCM(key: SymmetricKey(data: try Hex.data(item.key)))
            let resealed = try SealedValue.reseal(try Hex.data(item.blob), context: try context(), keys: ring, legacy: legacy)
            #expect(try SealedHeader.peek(resealed).keyID == ring.activeID)
            let opened = try SealedValue.open(resealed, context: try context(), keys: ring)
            #expect(opened.plaintext == (try Hex.data(item.plaintext)), "\(item.consumer)")
            #expect(!opened.needsResealing)
        }
    }

    @Test("SealedFile.read opens a legacy file with legacy:, and refuses it without")
    func legacyFile() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let item = try #require(try fixtures().first { $0.consumer.contains("swift-oauth") && $0.consumer.contains("256") })
        let path = dir + "/credentials.sealed"
        try TestDirectory.plant(try Hex.data(item.blob), at: path)
        let ring = try SealingKeyRing(active: master)
        let legacy = LegacyFormat.combinedAESGCM(key: SymmetricKey(data: try Hex.data(item.key)))
        let opened = try #require(try SealedFile.read(path, context: try context(), keys: ring, legacy: legacy))
        #expect(opened.plaintext == (try Hex.data(item.plaintext)))
        #expect(opened.needsResealing)
        #expect(throws: SealedStoreError.unsupportedFormat) { _ = try SealedFile.read(path, context: try context(), keys: ring) }
    }
}

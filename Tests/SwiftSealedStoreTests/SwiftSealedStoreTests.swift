import Testing
@testable import SwiftSealedStore

@Suite("Sealed format layout (proposal section 4.2)")
struct SealedFormatLayoutTests {
    @Test("the header is 66 bytes and a blob adds 82 bytes to its plaintext")
    func headerAndOverhead() {
        #expect(SealedFormat.headerLength == 66)
        #expect(SealedFormat.overhead == 82)
    }

    @Test("the magic is the four ASCII bytes SEAL")
    func magicSpellsSeal() {
        #expect(SealedFormat.magic == Array("SEAL".utf8))
        #expect(SealedFormat.magic == [0x53, 0x45, 0x41, 0x4C])
    }

    @Test("field offsets add up to the documented table")
    func offsets() {
        let keyIDOffset = SealedFormat.magic.count + 2
        let saltOffset = keyIDOffset + SealedFormat.keyIDLength
        let nonceOffset = saltOffset + SealedFormat.saltLength
        #expect(keyIDOffset == 6)
        #expect(saltOffset == 22)
        #expect(nonceOffset == 54)
        #expect(nonceOffset + SealedFormat.nonceLength == 66)
    }

    @Test("version 1 and the AES-256-GCM algorithm byte are the only values this package writes")
    func versionAndAlgorithmBytes() {
        #expect(SealedFormat.version == 0x01)
        #expect(SealedFormat.algorithmAES256GCM == 0x01)
        #expect(SealedFormat.tagLength == 16)
    }
}

/// The layout of a sealed blob, format version 1.
///
/// Every number here is from `project/plans/proposals/SealedStore.md`, section 4.2. This file is the
/// first piece of the package and is deliberately small: the build session replaces it with the real
/// header reader and writer. It exists so the target compiles and so the first test pins the layout
/// to the design before any cryptography is written.
///
/// There is no public type named `SwiftSealedStore`: an enum with the module's own name shadows the
/// module, and a caller then cannot write `SwiftSealedStore.SealedValue` (SwiftMediaMerge hit exactly
/// this at 1.0 and had to remove its scaffold placeholder).
enum SealedFormat {
    /// The four magic bytes, `SEAL`.
    static let magic: [UInt8] = [0x53, 0x45, 0x41, 0x4C]

    /// The format version this package writes.
    static let version: UInt8 = 0x01

    /// The algorithm byte for AES-256-GCM, the only algorithm accepted.
    static let algorithmAES256GCM: UInt8 = 0x01

    /// Bytes in the key ID (a truncated HMAC-SHA-256 fingerprint of the master key).
    static let keyIDLength = 16

    /// Bytes in the salt that the per-seal key is derived with.
    static let saltLength = 32

    /// Bytes in the AES-GCM nonce.
    static let nonceLength = 12

    /// Bytes in the AES-GCM tag, after the ciphertext.
    static let tagLength = 16

    /// Bytes from the start of a blob to the first ciphertext byte: magic, version, algorithm, key ID, salt, nonce.
    static var headerLength: Int {
        magic.count + 1 + 1 + keyIDLength + saltLength + nonceLength
    }

    /// Bytes a blob adds to its plaintext: the header and the tag.
    static var overhead: Int { headerLength + tagLength }
}

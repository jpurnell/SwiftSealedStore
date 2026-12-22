import Crypto
import Foundation

/// The key derivation of design section 4.1: HKDF-SHA384 from the master key, with the seal's salt
/// as the HKDF salt and the label, header bytes 0..<33 and the encoded context as the info.
enum SealedDerivation {
    /// The label that opens the info, naming the format so no other use of a master key derives the
    /// same bytes.
    static let label = Data("SwiftSealedStore v1".utf8)
    /// Bytes derived per seal: a 32-byte segment key, then a 32-byte commitment.
    static let outputLength = 64
    /// HKDF-SHA384 produces at most 255 hash lengths (RFC 5869, section 2.3).
    static let maximumOutput = 255 * 48

    /// The segment key and the key commitment for one seal.
    struct Derived {
        let sealKey: SymmetricKey
        let commitment: Data
    }

    /// Derives the segment key and the commitment for the header and context.
    /// - Throws: ``SealedStoreError/unsupportedFormat`` only if HKDF refused the 64-byte length,
    ///   which it cannot; this throws rather than continuing with a key that was never derived.
    static func derive(master: SymmetricKey, header: SealedHeaderFields, context: SealingContext) throws(SealedStoreError) -> Derived {
        var info = label
        info.append(header.derivationPrefix)
        info.append(context.encoded)
        guard let okm = hkdfSHA384(ikm: master, salt: header.sealID.rawValue, info: info, outputByteCount: outputLength) else {
            throw .unsupportedFormat
        }
        return Derived(sealKey: SymmetricKey(data: okm.prefix(32)), commitment: Data(okm.suffix(32)))
    }

    /// HKDF-SHA384, or `nil` for a length HKDF cannot produce. Exposed to tests for Wycheproof's vectors.
    static func hkdfSHA384(ikm: SymmetricKey, salt: Data, info: Data, outputByteCount: Int) -> Data? {
        guard (0...maximumOutput).contains(outputByteCount) else { return nil }
        guard outputByteCount > 0 else { return Data() }
        let key = HKDF<SHA384>.deriveKey(inputKeyMaterial: ikm, salt: salt, info: info, outputByteCount: outputByteCount)
        return Data(key.withUnsafeBytes { buffer in buffer.map { $0 } })
    }
}

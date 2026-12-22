import Crypto
import Foundation

/// A master key's public fingerprint: the first 16 bytes of
/// HMAC-SHA-384(key, "SwiftSealedStore key id v1").
///
/// Written in every sealed header so the right key is found without trying each one. It is not
/// secret, but it does let someone holding a sealed blob test a guessed key offline, so master keys
/// must be random 256-bit values, never derived from a password.
public struct SealingKeyID: Hashable, Sendable, CustomStringConvertible {
    /// The 16 bytes of the fingerprint.
    public let rawValue: Data

    static let length = 16
    static let message = Data("SwiftSealedStore key id v1".utf8)

    /// The fingerprint of `master`.
    public init(master: SymmetricKey) {
        self.rawValue = Self.hmacSHA384(key: master, message: Self.message).prefix(Self.length)
    }

    /// A fingerprint read back from storage.
    /// - Throws: ``SealedStoreError/unsupportedFormat`` unless `rawValue` is 16 bytes.
    public init(rawValue: Data) throws(SealedStoreError) {
        guard rawValue.count == Self.length else { throw .unsupportedFormat }
        self.rawValue = Data(rawValue)
    }

    /// The fingerprint in lowercase hex.
    public var description: String {
        rawValue.map { byte in
            let digits = String(byte, radix: 16)
            return digits.count == 1 ? "0" + digits : digits
        }.joined()
    }

    /// HMAC-SHA-384, exposed to tests so RFC 4231's vectors can pin the hash.
    static func hmacSHA384(key: Data, message: Data) -> Data {
        hmacSHA384(key: SymmetricKey(data: key), message: message)
    }

    static func hmacSHA384(key: SymmetricKey, message: Data) -> Data {
        Data(HMAC<SHA384>.authenticationCode(for: message, using: key))
    }
}

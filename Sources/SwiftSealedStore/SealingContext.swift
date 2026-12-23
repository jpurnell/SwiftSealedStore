import Foundation

/// What a sealed value is for: bound into its key, so a value sealed for one context never opens
/// as another.
///
/// The namespace names the package or application (`swiftpushinbox`), the purpose names the kind
/// of value (`history`), and the optional subject names the one value (a user, a path).
///
/// Encoded as `0x01`, a 1-byte length and the namespace, a 1-byte length and the purpose, then
/// `0x00` for no subject or `0x01`, a 1-byte length and the subject. The lengths keep
/// `("ab", "c")` and `("a", "bc")` apart, and an empty subject apart from no subject.
///
/// The subject is normalized to Unicode NFC first, so the same name typed or stored in decomposed
/// form (`e` and a combining accent, as some file systems return paths) names the same context.
public struct SealingContext: Hashable, Sendable {
    /// The package or application, 1 to 64 characters from `a-z 0-9 . -`.
    public let namespace: String
    /// The kind of value, 1 to 64 characters from `a-z 0-9 . -`.
    public let purpose: String
    /// The one value in NFC, 0 to 128 UTF-8 bytes once normalized; `nil` when the context names a
    /// kind, not one value.
    public let subject: String?

    /// The encoding bound into the key derivation.
    let encoded: Data

    static let maximumNameLength = 64
    static let maximumSubjectBytes = 128

    /// Creates a context.
    /// - Throws: ``SealedStoreError/invalidContext`` if a part breaks the rules above.
    public init(namespace: String, purpose: String, subject: String? = nil) throws(SealedStoreError) {
        guard Self.isValidName(namespace), Self.isValidName(purpose) else { throw .invalidContext }
        let subject = subject.map { $0.precomposedStringWithCanonicalMapping }
        let subjectBytes = subject.map { Array($0.utf8) }
        if let subjectBytes, subjectBytes.count > Self.maximumSubjectBytes { throw .invalidContext }
        self.namespace = namespace
        self.purpose = purpose
        self.subject = subject
        var encoded = Data([0x01, UInt8(namespace.utf8.count)])
        encoded.append(contentsOf: namespace.utf8)
        encoded.append(UInt8(purpose.utf8.count))
        encoded.append(contentsOf: purpose.utf8)
        if let subjectBytes {
            encoded.append(contentsOf: [0x01, UInt8(subjectBytes.count)])
            encoded.append(contentsOf: subjectBytes)
        } else {
            encoded.append(0x00)
        }
        self.encoded = encoded
    }

    static func isValidName(_ name: String) -> Bool {
        let bytes = Array(name.utf8)
        guard (1...maximumNameLength).contains(bytes.count) else { return false }
        return bytes.allSatisfy { byte in
            (0x61...0x7A).contains(byte) || (0x30...0x39).contains(byte) || byte == 0x2E || byte == 0x2D
        }
    }
}

import SwiftSecureFileStore

/// Why a seal, an open or a file operation was refused.
///
/// No case carries a plaintext, a key, a derived key or a salt. The key IDs in
/// ``unknownKeyID(_:)`` and ``retiredKeyExpired(_:)`` are public fingerprints, written in every
/// sealed header, so naming them reveals nothing.
public enum SealedStoreError: Error, Equatable, Sendable {
    /// A key that is not 256 bits.
    case invalidKey
    /// Two keys in one ring with the same key ID.
    case duplicateKey
    /// A namespace, purpose or subject outside the rules of ``SealingContext``.
    case invalidContext
    /// Not a sealed blob this version reads: too short, wrong magic, format or segment size.
    case unsupportedFormat
    /// The header names an algorithm the policy does not allow.
    case algorithmNotAllowed
    /// The header's key ID is not in the ring.
    case unknownKeyID(SealingKeyID)
    /// The header's key ID names a retired key past its `notAfter` date.
    case retiredKeyExpired(SealingKeyID)
    /// The blob does not authenticate under this key and context: wrong key or context, or
    /// anything edited, cut short, reordered or spliced. One case for all of them.
    case authenticationFailed
    /// A file or value past the size cap.
    case tooLarge
    /// The file authenticates but is not the one the freshness anchor records as current.
    case staleFile
    /// The freshness anchor records a file that is not there.
    case missingFile
    /// The freshness anchor's own store failed.
    case anchorFailed
    /// The file layer refused the operation.
    case fileStore(FileStoreError)
}

import Foundation

/// An **unauthenticated** look at a sealed blob's header, for inventory only.
///
/// Use it to find which stored blobs a retired key still holds before removing that key. Nothing it
/// reports has been checked: anyone who can write the blob can make it say anything. Never use it
/// to decide whether to trust a blob; ``SealedValue/open(_:context:keys:policy:legacy:asOf:)`` does that.
public enum SealedHeader {

    /// What a header claims.
    public struct Summary: Sendable, Equatable {
        /// The format byte; this version reads `0x01`.
        public let format: UInt8
        /// The algorithm byte as written, not checked against any policy.
        public let algorithm: UInt8
        /// The key the blob claims to be sealed with.
        public let keyID: SealingKeyID
    }

    /// Reads the format, algorithm and key ID from the first 22 bytes of a blob, without a key.
    /// - Parameter prefix: The start of a sealed blob; 22 bytes are enough.
    /// - Throws: ``SealedStoreError/unsupportedFormat`` for fewer than 22 bytes, a wrong magic, or a
    ///   format this version does not read.
    public static func peek(_ prefix: Data) throws(SealedStoreError) -> Summary {
        let bytes = Data(prefix.prefix(SealedFormat.keyIDRange.upperBound))
        guard bytes.count == SealedFormat.keyIDRange.upperBound else { throw .unsupportedFormat }
        guard bytes.prefix(4) == SealedFormat.magic, bytes[4] == SealedFormat.version else { throw .unsupportedFormat }
        return Summary(format: bytes[4], algorithm: bytes[5], keyID: try SealingKeyID(rawValue: bytes[SealedFormat.keyIDRange]))
    }
}

extension SealedValue {
    /// Opens a sealed value and seals its plaintext again under the ring's active key.
    ///
    /// The result always has a new ``SealID``, even when the blob was already under the active key.
    /// A caller with a freshness anchor must record it, as `SealedFile` does.
    /// A legacy blob (with `legacy:`) is moved to the sealed format the same way.
    /// - Throws: Whatever ``open(_:context:keys:policy:legacy:asOf:)`` throws.
    public static func reseal(
        _ sealed: Data, context: SealingContext, keys: SealingKeyRing, legacy: LegacyFormat? = nil, asOf now: Date = Date()
    ) throws(SealedStoreError) -> Data {
        let opened = try open(sealed, context: context, keys: keys, legacy: legacy, asOf: now)
        return try seal(opened.plaintext, context: context, keys: keys)
    }
}

import Crypto
import Foundation

/// Seals and opens whole values in memory.
///
/// A sealed value is a 97-byte header followed by AES-256-GCM segments, under a key derived for this
/// one seal from the ring's master key, the header and the ``SealingContext``. Opening checks the
/// header, finds the key by its ID, compares the key commitment, and only then opens the segments.
///
/// ```swift
/// import Crypto
/// import SwiftSealedStore
///
/// let masterKey = SymmetricKey(size: .bits256)  // in practice, loaded from the caller's key store
/// let keys = try SealingKeyRing(active: masterKey)
/// let context = try SealingContext(namespace: "swiftpushinbox", purpose: "history")
/// let sealed = try SealedValue.seal(Data("hello".utf8), context: context, keys: keys)
/// let opened = try SealedValue.open(sealed, context: context, keys: keys)
/// ```
public enum SealedValue {

    /// What opening a sealed value gives back.
    public struct Opened: Sendable {
        /// The authenticated plaintext.
        public let plaintext: Data
        /// The key the value was sealed with.
        public let keyID: SealingKeyID
        /// This seal's identity, for a freshness anchor.
        public let sealID: SealID
        /// True when the value was sealed with a retired key or is in a legacy format: write it back
        /// with ``reseal(_:context:keys:legacy:asOf:)``.
        public let needsResealing: Bool
    }

    /// Seals `plaintext` for `context` under the ring's active key, with a fresh random salt and
    /// nonce prefix.
    /// - Throws: ``SealedStoreError/tooLarge`` past 2^32 segments.
    public static func seal(_ plaintext: Data, context: SealingContext, keys: SealingKeyRing) throws(SealedStoreError) -> Data {
        try seal(plaintext, context: context, keys: keys, salt: randomBytes(SealedFormat.saltLength), noncePrefix: randomBytes(7))
    }

    /// Opens a sealed value.
    /// - Parameters:
    ///   - sealed: The blob ``seal(_:context:keys:)`` produced.
    ///   - context: The context it was sealed for.
    ///   - keys: A ring holding the key it was sealed with, active or retired.
    ///   - policy: The algorithms accepted.
    ///   - legacy: A pre-package format to accept as well, during a migration window. A blob that
    ///     does not start `SEAL`, or one that does and fails as a sealed blob, is then tried as
    ///     legacy; if that fails too, the sealed path's error is thrown.
    ///   - now: The moment retired keys' expiry is judged at.
    /// - Throws: In the order checked: ``SealedStoreError/unsupportedFormat`` or
    ///   ``SealedStoreError/algorithmNotAllowed`` from the header; ``SealedStoreError/unknownKeyID(_:)``
    ///   or ``SealedStoreError/retiredKeyExpired(_:)`` from the ring; then
    ///   ``SealedStoreError/authenticationFailed`` for anything else.
    public static func open(
        _ sealed: Data, context: SealingContext, keys: SealingKeyRing,
        policy: SealedAlgorithmPolicy = .aes256GCM, legacy: LegacyFormat? = nil, asOf now: Date = Date()
    ) throws(SealedStoreError) -> Opened {
        guard let legacy else { return try openSealed(sealed, context: context, keys: keys, policy: policy, asOf: now) }
        guard sealed.prefix(4) == SealedFormat.magic else { return try legacy.open(sealed) }
        do {
            return try openSealed(sealed, context: context, keys: keys, policy: policy, asOf: now)
        } catch {
            // One legacy blob in 2^32 starts `SEAL` by chance: try it as legacy before giving up,
            // and if that fails as well, report the sealed path's error.
            do {
                return try legacy.open(sealed)
            } catch _ {
                throw error
            }
        }
    }

    /// The sealed format alone: design section 4.5, steps 1 to 3.
    static func openSealed(
        _ sealed: Data, context: SealingContext, keys: SealingKeyRing, policy: SealedAlgorithmPolicy, asOf now: Date
    ) throws(SealedStoreError) -> Opened {
        guard sealed.count >= SealedFormat.minimumSealedLength else { throw .unsupportedFormat }
        let header = try SealedHeaderFields.parse(sealed, policy: policy)
        let entry = try keys.entry(for: header.keyID, asOf: now)
        let derived = try SealedDerivation.derive(master: entry.key, header: header, context: context)
        guard ConstantTime.equal(derived.commitment, header.commitment) else { throw .authenticationFailed }
        let plaintext = try SealedSegments.open(
            Data(sealed.dropFirst(SealedFormat.headerLength)), key: derived.sealKey, noncePrefix: header.noncePrefix,
            segmentSize: SealedFormat.segmentSize, headerLength: SealedFormat.headerLength
        )
        return Opened(plaintext: plaintext, keyID: header.keyID, sealID: header.sealID, needsResealing: !entry.isActive)
    }

    /// Seals with a given salt and nonce prefix: the oracle's vectors are made this way. Never used
    /// with fixed values outside tests.
    static func seal(
        _ plaintext: Data, context: SealingContext, keys: SealingKeyRing, salt: Data, noncePrefix: Data
    ) throws(SealedStoreError) -> Data {
        let header = try makeHeader(keys: keys, context: context, salt: salt, noncePrefix: noncePrefix)
        var blob = header.fields.serialized()
        let segments = try SealedSegments.seal(
            plaintext, key: header.sealKey, noncePrefix: noncePrefix,
            segmentSize: SealedFormat.segmentSize, headerLength: SealedFormat.headerLength
        )
        for segment in segments { blob.append(segment) }
        return blob
    }

    /// The header for a new seal under the active key, and the segment key it derives.
    static func makeHeader(
        keys: SealingKeyRing, context: SealingContext, salt: Data, noncePrefix: Data
    ) throws(SealedStoreError) -> (fields: SealedHeaderFields, sealKey: SymmetricKey) {
        guard noncePrefix.count == 7 else { throw .unsupportedFormat }
        let unsigned = SealedHeaderFields(
            keyID: keys.activeID, segmentSize: SealedFormat.segmentSize, noncePrefix: noncePrefix,
            sealID: try SealID(rawValue: salt), commitment: Data(count: 32)
        )
        let derived = try SealedDerivation.derive(master: keys.active.key, header: unsigned, context: context)
        let fields = SealedHeaderFields(
            keyID: unsigned.keyID, segmentSize: unsigned.segmentSize, noncePrefix: noncePrefix,
            sealID: unsigned.sealID, commitment: derived.commitment
        )
        return (fields, derived.sealKey)
    }

    /// `count` bytes from swift-crypto's random source (a fresh random key's bytes).
    static func randomBytes(_ count: Int) -> Data {
        let key = SymmetricKey(size: .bits256)
        return Data(key.withUnsafeBytes { buffer in buffer.prefix(count).map { $0 } })
    }
}

/// Byte comparison whose work does not depend on where two inputs differ.
enum ConstantTime {
    /// True only when `lhs` and `rhs` have the same length and bytes. Every byte is visited and
    /// combined with XOR and OR, with no early exit; only the lengths, which are public, can end it early.
    static func equal(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var difference: UInt8 = 0
        for (left, right) in zip(lhs, rhs) {
            difference |= left ^ right
        }
        return difference == 0
    }
}

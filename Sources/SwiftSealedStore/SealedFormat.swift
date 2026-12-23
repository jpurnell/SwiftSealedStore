import Foundation

/// The layout of a sealed blob, format version 1 (design revision 4, section 4.3).
///
/// There is no public type named `SwiftSealedStore`: an enum with the module's own name shadows the
/// module, and a caller then cannot write `SwiftSealedStore.SealedValue`.
enum SealedFormat {
    /// The four magic bytes, `SEAL`.
    static let magic = Data([0x53, 0x45, 0x41, 0x4C])
    /// The format version this package writes and reads.
    static let version: UInt8 = 0x01
    /// The algorithm byte for AES-256-GCM segments keyed by HKDF-SHA384.
    static let algorithmAES256GCM: UInt8 = 0x01

    static let keyIDRange = 6..<22
    static let segmentSizeRange = 22..<26
    static let noncePrefixRange = 26..<33
    static let saltRange = 33..<65
    static let commitmentRange = 65..<97

    /// Bytes from the start of a blob to the first segment.
    static let headerLength = 97
    /// Bytes in each AES-GCM tag.
    static let tagLength = 16
    /// The shortest sealed blob: the header and one empty final segment's tag.
    static let minimumSealedLength = headerLength + tagLength
    /// Ciphertext bytes per segment, the header counting toward segment 0. The only size this
    /// version writes or reads.
    static let segmentSize = 65_536
    /// Plaintext bytes segment 0 holds when full.
    static let firstSegmentCapacity = segmentSize - headerLength - tagLength
    /// Plaintext bytes every later segment holds when full.
    static let laterSegmentCapacity = segmentSize - tagLength
    /// Bytes in the salt, which is also the seal's ``SealID``.
    static let saltLength = 32
}

/// The 97 header bytes of a sealed blob, parsed and checked against the format and policy.
///
/// Parsing checks only what needs no key: length, magic, format, algorithm and segment size.
/// Nothing here is authenticated until the commitment is compared and the segments open.
struct SealedHeaderFields: Equatable, Sendable {
    let keyID: SealingKeyID
    let segmentSize: Int
    let noncePrefix: Data
    let sealID: SealID
    let commitment: Data
    /// Header bytes 0..<6 (magic, format, algorithm) exactly as written or read, so the derivation
    /// binds the bytes on disk rather than this version's constants (review finding 4).
    let leading: Data

    init(
        keyID: SealingKeyID, segmentSize: Int, noncePrefix: Data, sealID: SealID, commitment: Data,
        algorithm: UInt8 = SealedFormat.algorithmAES256GCM
    ) {
        var leading = SealedFormat.magic
        leading.append(contentsOf: [SealedFormat.version, algorithm])
        self.leading = leading
        self.keyID = keyID
        self.segmentSize = segmentSize
        self.noncePrefix = noncePrefix
        self.sealID = sealID
        self.commitment = commitment
    }

    /// Reads the header at the start of `blob`.
    /// - Throws: ``SealedStoreError/unsupportedFormat`` for a short input, wrong magic, format or
    ///   segment size; ``SealedStoreError/algorithmNotAllowed`` for an algorithm the policy refuses.
    static func parse(
        _ blob: Data, policy: SealedAlgorithmPolicy, segmentSize expectedSegmentSize: Int = SealedFormat.segmentSize
    ) throws(SealedStoreError) -> SealedHeaderFields {
        let bytes = Data(blob.prefix(SealedFormat.headerLength))
        guard bytes.count == SealedFormat.headerLength else { throw .unsupportedFormat }
        guard bytes.prefix(4) == SealedFormat.magic, bytes[4] == SealedFormat.version else { throw .unsupportedFormat }
        guard policy.allows(bytes[5]) else { throw .algorithmNotAllowed }
        let size = bytes[SealedFormat.segmentSizeRange].reduce(0) { ($0 << 8) | Int($1) }
        guard size == expectedSegmentSize else { throw .unsupportedFormat }
        return SealedHeaderFields(
            keyID: try SealingKeyID(rawValue: bytes[SealedFormat.keyIDRange]),
            segmentSize: size,
            noncePrefix: Data(bytes[SealedFormat.noncePrefixRange]),
            sealID: try SealID(rawValue: bytes[SealedFormat.saltRange]),
            commitment: Data(bytes[SealedFormat.commitmentRange]),
            algorithm: bytes[5]
        )
    }

    /// Header bytes 0..<33, bound into the key derivation's info.
    var derivationPrefix: Data {
        var out = leading
        out.append(keyID.rawValue)
        let size = UInt32(truncatingIfNeeded: segmentSize)
        out.append(contentsOf: [UInt8(size >> 24), UInt8((size >> 16) & 0xFF), UInt8((size >> 8) & 0xFF), UInt8(size & 0xFF)])
        out.append(noncePrefix)
        return out
    }

    /// All 97 header bytes.
    func serialized() -> Data {
        var out = derivationPrefix
        out.append(sealID.rawValue)
        out.append(commitment)
        return out
    }
}

/// The algorithms a reader accepts. Version 1 has exactly one.
public struct SealedAlgorithmPolicy: Sendable {
    let allowed: Set<UInt8>

    /// AES-256-GCM segments keyed by HKDF-SHA384 (algorithm byte `0x01`), the only algorithm in
    /// format version 1.
    public static let aes256GCM = SealedAlgorithmPolicy(allowed: [SealedFormat.algorithmAES256GCM])

    func allows(_ algorithm: UInt8) -> Bool { allowed.contains(algorithm) }
}

/// One seal's identity: its random 32-byte salt, authenticated as part of the blob.
///
/// Not secret. A freshness anchor stores the current one for a context, so an older genuine file
/// put back in place is noticed.
public struct SealID: Hashable, Sendable {
    /// The 32 bytes.
    public let rawValue: Data

    /// A seal ID read back from storage.
    /// - Throws: ``SealedStoreError/unsupportedFormat`` unless `rawValue` is 32 bytes.
    public init(rawValue: Data) throws(SealedStoreError) {
        guard rawValue.count == SealedFormat.saltLength else { throw .unsupportedFormat }
        self.rawValue = Data(rawValue)
    }
}

import Crypto
import Foundation

/// The segment layer of design section 4.3: Tink's AES-GCM-HKDF streaming layer, exactly.
///
/// Segment *i* is AES-GCM under the seal's one-use key, with the nonce
/// `prefix ‖ be32(i) ‖ last` and no associated data (the header and context are bound in the key).
/// Segment 0 shares its ciphertext size with the header; every segment but the last is full; only
/// segment 0 may be empty; at most 2^32 segments.
///
/// Values and streams both use this. The segment size and header length are parameters so Tink's
/// published vectors (segment sizes 64 to 128, a 24- or 40-byte header) can test it; the format
/// itself always uses 65,536 and 97.
enum SealedSegments {
    static let tagLength = 16
    static let noncePrefixLength = 7
    static let maximumSegments = UInt64(UInt32.max) + 1

    /// Plaintext capacity of segment 0 and of every later segment.
    /// - Throws: ``SealedStoreError/unsupportedFormat`` if segment 0 would hold no plaintext.
    static func capacities(segmentSize: Int, headerLength: Int) throws(SealedStoreError) -> (first: Int, later: Int) {
        let first = segmentSize - headerLength - tagLength
        let later = segmentSize - tagLength
        guard headerLength >= 0, first >= 1, later >= 1 else { throw .unsupportedFormat }
        return (first, later)
    }

    /// How many segments a plaintext of this length takes, in 64 bits so 2^32 fits on every platform.
    /// - Throws: ``SealedStoreError/tooLarge`` past 2^32 segments.
    static func segmentCount(plaintextLength: UInt64, segmentSize: Int, headerLength: Int) throws(SealedStoreError) -> UInt64 {
        let (first, later) = try capacities(segmentSize: segmentSize, headerLength: headerLength)
        let firstCapacity = UInt64(first)
        guard plaintextLength > firstCapacity else { return 1 }
        let laterCapacity = UInt64(later)  // at least 1, checked by capacities
        let rest = plaintextLength - firstCapacity
        let count = 1 + rest / laterCapacity + (rest % laterCapacity == 0 ? 0 : 1)
        guard count <= maximumSegments else { throw .tooLarge }
        return count
    }

    /// The 12-byte nonce for segment `index`.
    static func nonce(prefix: Data, index: UInt32, isLast: Bool) throws(SealedStoreError) -> Data {
        guard prefix.count == noncePrefixLength else { throw .unsupportedFormat }
        var nonce = Data(prefix)
        nonce.append(contentsOf: [UInt8(index >> 24), UInt8((index >> 16) & 0xFF), UInt8((index >> 8) & 0xFF), UInt8(index & 0xFF)])
        nonce.append(isLast ? 0x01 : 0x00)
        return nonce
    }

    /// Seals a whole plaintext into its segments, each `ciphertext ‖ tag`.
    static func seal(
        _ plaintext: Data, key: SymmetricKey, noncePrefix: Data, segmentSize: Int, headerLength: Int
    ) throws(SealedStoreError) -> [Data] {
        let (first, later) = try capacities(segmentSize: segmentSize, headerLength: headerLength)
        let count = try segmentCount(plaintextLength: UInt64(plaintext.count), segmentSize: segmentSize, headerLength: headerLength)
        var segments: [Data] = []
        var offset = plaintext.startIndex
        var index: UInt64 = 0
        while index < count {
            let end = min(offset + (index == 0 ? first : later), plaintext.endIndex)
            let isLast = index == count - 1
            segments.append(try sealSegment(plaintext[offset..<end], key: key, noncePrefix: noncePrefix, index: UInt32(truncatingIfNeeded: index), isLast: isLast))
            offset = end
            index += 1
        }
        return segments
    }

    /// Opens the segments that follow the header, releasing plaintext only after each tag verifies
    /// and reporting success only after a segment flagged final verifies at the end.
    /// - Throws: ``SealedStoreError/authenticationFailed`` for anything cut, edited, dropped, repeated,
    ///   reordered or spliced.
    static func open(
        _ body: Data, key: SymmetricKey, noncePrefix: Data, segmentSize: Int, headerLength: Int
    ) throws(SealedStoreError) -> Data {
        let (first, later) = try capacities(segmentSize: segmentSize, headerLength: headerLength)
        var plaintext = Data()
        var offset = body.startIndex
        var index: UInt64 = 0
        repeat {
            let remaining = body.endIndex - offset
            let take = min((index == 0 ? first : later) + tagLength, remaining)
            let isLast = take == remaining
            // A segment is at least a tag; only segment 0 may be a bare tag.
            guard take >= tagLength, index == 0 || take > tagLength, index < maximumSegments else { throw .authenticationFailed }
            let segment = body[offset..<(offset + take)]
            plaintext.append(try openSegment(segment, key: key, noncePrefix: noncePrefix, index: UInt32(truncatingIfNeeded: index), isLast: isLast))
            offset += take
            index += 1
        } while offset < body.endIndex
        return plaintext
    }

    /// Seals one segment.
    static func sealSegment(_ chunk: Data, key: SymmetricKey, noncePrefix: Data, index: UInt32, isLast: Bool) throws(SealedStoreError) -> Data {
        try sealOne(chunk, key: key, nonce: try nonce(prefix: noncePrefix, index: index, isLast: isLast))
    }

    /// Opens one segment.
    static func openSegment(_ segment: Data, key: SymmetricKey, noncePrefix: Data, index: UInt32, isLast: Bool) throws(SealedStoreError) -> Data {
        try openOne(segment, key: key, nonce: try nonce(prefix: noncePrefix, index: index, isLast: isLast))
    }

    /// AES-GCM with a given 12-byte nonce and no associated data: `ciphertext ‖ tag`.
    static func sealOne(_ plaintext: Data, key: SymmetricKey, nonce: Data) throws(SealedStoreError) -> Data {
        do {
            let box = try AES.GCM.seal(plaintext, using: key, nonce: AES.GCM.Nonce(data: nonce))
            var out = Data(box.ciphertext)
            out.append(box.tag)
            return out
        } catch {
            // Only a key or nonce of the wrong size reaches here; nothing secret is in the error.
            throw .unsupportedFormat
        }
    }

    /// Opens `ciphertext ‖ tag` with a given 12-byte nonce and no associated data.
    static func openOne(_ sealed: Data, key: SymmetricKey, nonce: Data) throws(SealedStoreError) -> Data {
        guard sealed.count >= tagLength else { throw .authenticationFailed }
        do {
            let box = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: nonce),
                ciphertext: sealed.prefix(sealed.count - tagLength),
                tag: sealed.suffix(tagLength)
            )
            return try AES.GCM.open(box, using: key)
        } catch {
            throw .authenticationFailed
        }
    }
}

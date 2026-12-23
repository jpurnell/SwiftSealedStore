import Crypto
import Foundation
import SwiftSecureFileStore

/// Writes a sealed file a segment at a time. Created by
/// ``SealedFile/writeStream(to:context:keys:anchor:)``.
///
/// Plaintext is buffered until a full segment is known not to be the last; memory stays within one
/// segment plus the chunk being written. ``finish()`` seals the final segment, records the anchor's
/// pending seal, replaces the file atomically and records it as current. A writer dropped without
/// ``finish()``, or one that failed, leaves the file as it was and no temporary file behind.
///
/// Single-owner and synchronous: not `Sendable`.
public final class SealedStreamWriter {
    private let path: String
    private let context: SealingContext
    private let anchor: (any FreshnessAnchor)?
    private let replacement: StreamedReplace
    private let sealID: SealID
    private let sealKey: SymmetricKey
    private let noncePrefix: Data
    private var buffer = Data()
    private var index: UInt32 = 0
    private var isOpen = true

    init(
        path: String, context: SealingContext, anchor: (any FreshnessAnchor)?, replacement: StreamedReplace,
        header: SealedHeaderFields, sealKey: SymmetricKey
    ) throws(SealedStoreError) {
        self.path = path
        self.context = context
        self.anchor = anchor
        self.replacement = replacement
        self.sealID = header.sealID
        self.sealKey = sealKey
        self.noncePrefix = header.noncePrefix
        do {
            try replacement.write(header.serialized())
        } catch {
            replacement.abandon()
            throw SealedFile.mapped(error)
        }
    }

    /// Appends plaintext.
    /// - Throws: ``SealedStoreError/fileStore(_:)`` if the file layer fails or after ``finish()``;
    ///   ``SealedStoreError/tooLarge`` past 2^32 segments. A failure abandons the write.
    public func write(_ chunk: Data) throws(SealedStoreError) {
        guard isOpen else { throw .fileStore(.writeFailed(path)) }
        buffer.append(chunk)
        while buffer.count > capacity {
            let size = capacity
            guard index < UInt32.max else { return try fail(.tooLarge) }
            try emit(Data(buffer.prefix(size)), isLast: false)
            buffer = Data(buffer.dropFirst(size))
            index += 1
        }
    }

    /// Seals what remains as the final segment and puts the file in place.
    /// - Throws: As ``write(_:)``, and ``SealedStoreError/anchorFailed``. When that comes from
    ///   recording the new seal as current, the file has already been replaced: the write took
    ///   effect, its seal is pending, and the next read or write promotes it.
    public func finish() throws(SealedStoreError) {
        guard isOpen else { throw .fileStore(.writeFailed(path)) }
        try emit(buffer, isLast: true)
        buffer = Data()
        if let anchor {
            do {
                try AnchorCall.run { try anchor.willReplace(context, with: sealID) }
            } catch {
                return try fail(error)
            }
        }
        do {
            try replacement.commit()
        } catch {
            return try fail(SealedFile.mapped(error))
        }
        isOpen = false
        if let anchor { try AnchorCall.run { try anchor.didReplace(context, with: sealID) } }
    }

    private var capacity: Int { index == 0 ? SealedFormat.firstSegmentCapacity : SealedFormat.laterSegmentCapacity }

    private func emit(_ plaintext: Data, isLast: Bool) throws(SealedStoreError) {
        let segment: Data
        do {
            segment = try SealedSegments.sealSegment(plaintext, key: sealKey, noncePrefix: noncePrefix, index: index, isLast: isLast)
            try replacement.write(segment)
        } catch let error as SealedStoreError {
            return try fail(error)
        } catch {
            return try fail(SealedFile.mapped(error))
        }
    }

    private func fail(_ error: SealedStoreError) throws(SealedStoreError) {
        isOpen = false
        replacement.abandon()
        throw error
    }
}

/// Reads a sealed file a segment at a time. Created by
/// ``SealedFile/readStream(_:context:keys:anchor:asOf:)``, which has already checked the header,
/// key, commitment and anchor.
///
/// Each call to ``next()`` returns one segment's plaintext, only after its tag verifies, and `nil`
/// only after the final segment has verified. A stream cut short, or with a segment dropped,
/// repeated, reordered or edited, fails with ``SealedStoreError/authenticationFailed`` and stays failed.
///
/// Each segment is authentic, but the stream is not known to be complete until ``next()`` returns
/// `nil`: a file cut at a segment boundary yields its first segments, then fails. Treat what has
/// been read as tentative until then, or buffer it.
///
/// Single-owner and synchronous: not `Sendable`.
public final class SealedStreamReader {
    /// The key the file was sealed with.
    public let keyID: SealingKeyID
    /// This seal's identity.
    public let sealID: SealID
    /// True when the file was sealed with a retired key.
    public let needsResealing: Bool

    private enum State {
        case reading
        case finished
        case failed
    }

    private let file: StreamedRead
    private let sealKey: SymmetricKey
    private let noncePrefix: Data
    private var remaining: Int64
    private var index: UInt32 = 0
    private var state = State.reading

    init(
        file: StreamedRead, sealKey: SymmetricKey, noncePrefix: Data, remaining: Int64,
        keyID: SealingKeyID, sealID: SealID, needsResealing: Bool
    ) {
        self.file = file
        self.sealKey = sealKey
        self.noncePrefix = noncePrefix
        self.remaining = remaining
        self.keyID = keyID
        self.sealID = sealID
        self.needsResealing = needsResealing
    }

    /// The next segment's plaintext, or `nil` once the final segment has authenticated.
    /// - Throws: ``SealedStoreError/authenticationFailed``, now and on every later call.
    public func next() throws(SealedStoreError) -> Data? {
        switch state {
        case .finished: return nil
        case .failed: throw .authenticationFailed
        case .reading: break
        }
        let capacity = (index == 0 ? SealedFormat.firstSegmentCapacity : SealedFormat.laterSegmentCapacity) + SealedSegments.tagLength
        let take = min(Int64(capacity), remaining)
        let isLast = take == remaining
        guard take >= Int64(SealedSegments.tagLength), index == 0 || take > Int64(SealedSegments.tagLength) else {
            throw markFailed()
        }
        let segment: Data
        do {
            segment = try file.read(upToCount: Int(take))
        } catch {
            // A read error mid-stream: the remaining segments cannot be verified.
            throw markFailed()
        }
        guard Int64(segment.count) == take else { throw markFailed() }
        let plaintext: Data
        do {
            plaintext = try SealedSegments.openSegment(segment, key: sealKey, noncePrefix: noncePrefix, index: index, isLast: isLast)
        } catch {
            throw markFailed()
        }
        remaining -= take
        if isLast {
            state = .finished
            file.close()
            return plaintext.isEmpty ? nil : plaintext
        }
        guard index < UInt32.max else { throw markFailed() }
        index += 1
        return plaintext
    }

    /// Fails the reader for good and gives the error to throw.
    private func markFailed() -> SealedStoreError {
        state = .failed
        file.close()
        return .authenticationFailed
    }
}

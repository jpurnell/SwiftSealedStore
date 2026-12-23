import Crypto
import Foundation
import SwiftSecureFileStore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Sealed values in files: owner-only, written by atomic replace, read with the ownership and
/// permission checks of SwiftSecureFileStore, and optionally checked against a ``FreshnessAnchor``.
///
/// Whole files go through ``write(_:to:context:keys:anchor:)`` and
/// ``read(_:context:keys:anchor:legacy:maxSize:asOf:)``; large ones through
/// ``writeStream(to:context:keys:anchor:)`` and ``readStream(_:context:keys:anchor:asOf:)``, a
/// segment at a time. Both produce the same bytes for the same plaintext.
///
/// Locking is the caller's: hold a `FileStoreLock` around a write when writers can race, and around
/// an anchored read too, which otherwise can see the anchor before a concurrent write and the file
/// after it, and report a false ``SealedStoreError/staleFile``.
public enum SealedFile {

    /// Reads and opens a sealed file.
    /// - Parameters:
    ///   - path: The file, named absolutely.
    ///   - context: The context it was sealed for.
    ///   - keys: A ring holding the key it was sealed with.
    ///   - anchor: When given, the file must be the one it records as current or pending.
    ///   - legacy: A pre-package format to accept as well, during a migration window.
    ///   - maxSize: The largest file read into memory; use ``readStream(_:context:keys:anchor:asOf:)``
    ///     for larger ones.
    ///   - now: The moment retired keys' expiry is judged at.
    /// - Returns: The opened value, or `nil` if there is no file and the anchor (if any) records none.
    /// - Throws: ``SealedStoreError/missingFile`` if the anchor records a file that is not there;
    ///   ``SealedStoreError/staleFile`` if the file is not the recorded one; ``SealedStoreError/tooLarge``;
    ///   ``SealedStoreError/fileStore(_:)``; and whatever ``SealedValue/open(_:context:keys:policy:legacy:asOf:)`` throws.
    public static func read(
        _ path: String, context: SealingContext, keys: SealingKeyRing, anchor: (any FreshnessAnchor)? = nil,
        legacy: LegacyFormat? = nil, maxSize: Int = 16 * 1024 * 1024, asOf now: Date = Date()
    ) throws(SealedStoreError) -> SealedValue.Opened? {
        let recorded = try recordedState(anchor, context)
        guard try exists(path) else {
            if recorded?.current != nil { throw .missingFile }
            return nil
        }
        let data: Data
        do {
            data = try SecureFileStore.read(path, maxSize: maxSize)
        } catch {
            throw mapped(error)
        }
        let opened = try SealedValue.open(data, context: context, keys: keys, legacy: legacy, asOf: now)
        if let anchor { try AnchorCall.check(opened.sealID, against: recorded, anchor: anchor, context: context) }
        return opened
    }

    /// Seals `plaintext` and atomically replaces the file with it, recording the new seal in the
    /// anchor around the replace.
    /// - Throws: ``SealedStoreError/anchorFailed``: the file is untouched if `willReplace` failed; if
    ///   `didReplace` failed, the file was replaced and the next read or write promotes its seal;
    ///   ``SealedStoreError/fileStore(_:)``, or a seal error.
    public static func write(
        _ plaintext: Data, to path: String, context: SealingContext, keys: SealingKeyRing, anchor: (any FreshnessAnchor)? = nil
    ) throws(SealedStoreError) {
        let salt = SealedValue.randomBytes(SealedFormat.saltLength)
        let blob = try SealedValue.seal(plaintext, context: context, keys: keys, salt: salt, noncePrefix: SealedValue.randomBytes(7))
        let sealID = try SealID(rawValue: salt)
        if let anchor {
            try settlePending(path, context: context, anchor: anchor)
            try AnchorCall.run { try anchor.willReplace(context, with: sealID) }
        }
        do {
            try SecureFileStore.replace(path, with: blob)
        } catch {
            throw mapped(error)
        }
        if let anchor { try AnchorCall.run { try anchor.didReplace(context, with: sealID) } }
    }

    /// Begins writing a sealed file a segment at a time. Nothing at `path` changes until
    /// ``SealedStreamWriter/finish()``; a writer dropped without it leaves the file as it was.
    public static func writeStream(
        to path: String, context: SealingContext, keys: SealingKeyRing, anchor: (any FreshnessAnchor)? = nil
    ) throws(SealedStoreError) -> SealedStreamWriter {
        try writeStream(
            to: path, context: context, keys: keys, anchor: anchor,
            salt: SealedValue.randomBytes(SealedFormat.saltLength), noncePrefix: SealedValue.randomBytes(7)
        )
    }

    /// ``writeStream(to:context:keys:anchor:)`` with a given salt and nonce prefix, for tests.
    static func writeStream(
        to path: String, context: SealingContext, keys: SealingKeyRing, anchor: (any FreshnessAnchor)?, salt: Data, noncePrefix: Data
    ) throws(SealedStoreError) -> SealedStreamWriter {
        let header = try SealedValue.makeHeader(keys: keys, context: context, salt: salt, noncePrefix: noncePrefix)
        if let anchor { try settlePending(path, context: context, anchor: anchor) }
        let replacement: StreamedReplace
        do {
            replacement = try SecureFileStore.beginReplace(path)
        } catch {
            throw mapped(error)
        }
        return try SealedStreamWriter(
            path: path, context: context, anchor: anchor, replacement: replacement, header: header.fields, sealKey: header.sealKey
        )
    }

    /// Opens a sealed file to read a segment at a time.
    ///
    /// The header, key, commitment and anchor are all checked here, before any segment is read; each
    /// segment is then released only after it authenticates.
    /// - Returns: A reader, or `nil` if there is no file and the anchor (if any) records none.
    /// - Throws: As ``read(_:context:keys:anchor:legacy:maxSize:asOf:)``, except that there is no size cap.
    public static func readStream(
        _ path: String, context: SealingContext, keys: SealingKeyRing, anchor: (any FreshnessAnchor)? = nil, asOf now: Date = Date()
    ) throws(SealedStoreError) -> SealedStreamReader? {
        let recorded = try recordedState(anchor, context)
        guard try exists(path) else {
            if recorded?.current != nil { throw .missingFile }
            return nil
        }
        let file: StreamedRead
        let headerBytes: Data
        do {
            file = try SecureFileStore.openForReading(path)
            headerBytes = file.size >= Int64(SealedFormat.minimumSealedLength) ? try file.read(upToCount: SealedFormat.headerLength) : Data()
        } catch {
            throw mapped(error)
        }
        guard headerBytes.count == SealedFormat.headerLength else { throw .unsupportedFormat }
        let header = try SealedHeaderFields.parse(headerBytes, policy: .aes256GCM)
        let entry = try keys.entry(for: header.keyID, asOf: now)
        let derived = try SealedDerivation.derive(master: entry.key, header: header, context: context)
        guard ConstantTime.equal(derived.commitment, header.commitment) else { throw .authenticationFailed }
        if let anchor { try AnchorCall.check(header.sealID, against: recorded, anchor: anchor, context: context) }
        return SealedStreamReader(
            file: file, sealKey: derived.sealKey, noncePrefix: header.noncePrefix,
            remaining: file.size - Int64(SealedFormat.headerLength), keyID: header.keyID, sealID: header.sealID,
            needsResealing: !entry.isActive
        )
    }

    /// Deletes a sealed file, then tells the anchor. Removing a file that is not there is not an error.
    /// - Throws: ``SealedStoreError/fileStore(_:)`` if the file could not be deleted;
    ///   ``SealedStoreError/anchorFailed``.
    public static func remove(_ path: String, context: SealingContext, anchor: (any FreshnessAnchor)? = nil) throws(SealedStoreError) {
        guard isSafe(path) else { throw .fileStore(.unsafePath(path)) }
        guard unlink(path) == 0 || errno == ENOENT else { throw .fileStore(.writeFailed(path)) }
        if let anchor { try AnchorCall.run { try anchor.didRemove(context) } }
    }

    // MARK: - Helpers

    static func recordedState(_ anchor: (any FreshnessAnchor)?, _ context: SealingContext) throws(SealedStoreError) -> AnchorState? {
        guard let anchor else { return nil }
        return try AnchorCall.run { try anchor.state(for: context) }
    }

    /// Promotes the anchor's pending seal if it is the one on disk: an earlier write landed and
    /// crashed before ``FreshnessAnchor/didReplace(_:with:)``. Called before every anchored write, so
    /// that write's own pending seal never displaces a landed one (review finding 1).
    ///
    /// The on-disk seal ID is read from the header without authenticating it. A forged header
    /// carrying the pending ID can only make the anchor stricter: the older seal stops being
    /// accepted, and the forged file still fails to open.
    static func settlePending(_ path: String, context: SealingContext, anchor: any FreshnessAnchor) throws(SealedStoreError) {
        guard let pending = try AnchorCall.run({ try anchor.state(for: context) })?.pending else { return }
        guard try exists(path), try headerSealID(path) == pending.rawValue else { return }
        try AnchorCall.run { try anchor.didReplace(context, with: pending) }
    }

    /// The seal ID bytes in the header of the file at `path`, or `nil` if it does not start with a
    /// sealed header (a legacy or short file). Unauthenticated; see ``settlePending(_:context:anchor:)``.
    /// - Throws: ``SealedStoreError/fileStore(_:)`` if the file layer refuses the file.
    static func headerSealID(_ path: String) throws(SealedStoreError) -> Data? {
        let file: StreamedRead
        do {
            file = try SecureFileStore.openForReading(path)
        } catch {
            throw mapped(error)
        }
        defer { file.close() }
        let bytes: Data
        do {
            bytes = try file.read(upToCount: SealedFormat.headerLength)
        } catch {
            throw mapped(error)
        }
        guard bytes.count == SealedFormat.headerLength, bytes.prefix(4) == SealedFormat.magic else { return nil }
        return Data(bytes[SealedFormat.saltRange])
    }

    /// Whether anything is at `path` (a link counts, and is refused later by the file layer).
    static func exists(_ path: String) throws(SealedStoreError) -> Bool {
        guard isSafe(path) else { throw .fileStore(.unsafePath(path)) }
        return SecureFileStore.stamp(of: path) != nil
    }

    /// SwiftSecureFileStore's rule for a secure path: absolute, and never climbing upwards.
    static func isSafe(_ path: String) -> Bool {
        path.hasPrefix("/") && !path.contains("..")
    }

    /// The file layer's error as this package's: its size refusal is ``SealedStoreError/tooLarge``,
    /// everything else is wrapped.
    static func mapped(_ error: any Error) -> SealedStoreError {
        guard let fileError = error as? FileStoreError else { return .fileStore(.unreadable("")) }
        if case .tooLarge = fileError { return .tooLarge }
        return .fileStore(fileError)
    }
}

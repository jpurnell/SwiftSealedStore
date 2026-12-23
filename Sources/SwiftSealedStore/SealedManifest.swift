import Foundation

/// A freshness anchor for many sealed files, kept as one sealed file under one root anchor
/// (design section 4.4).
///
/// When an anchor entry per file does not fit the trusted store (a vault of many documents), the
/// manifest maps each document's context to its current and pending seal IDs, and the root anchor
/// guards only the manifest. Pass the manifest as the `anchor:` of each document's ``SealedFile``
/// call. Rolling back a document is caught by the manifest; rolling back the manifest too is caught
/// by the root.
///
/// **Cost:** every document write is two manifest writes (pending, then current), each an atomic
/// replace of the whole manifest. **Locking:** hold one `FileStoreLock` around each document write
/// and its manifest updates when writers can race; the manifest reads and rewrites itself without
/// one.
///
/// Entries are keyed by the whole encoded context, so documents differing only in namespace or
/// purpose never share one. The manifest is sealed: names do not appear in clear on disk.
public final class SealedManifest: FreshnessAnchor {
    /// Where the manifest is stored.
    public let path: String
    private let context: SealingContext
    private let keys: SealingKeyRing
    private let root: any FreshnessAnchor

    /// Creates a manifest at `path`, sealed for `context`, guarded by `root`. Nothing is read or
    /// written until the first use; a missing manifest that `root` has never recorded is empty.
    /// - Throws: ``SealedStoreError/fileStore(_:)`` for a path that is not absolute.
    public init(path: String, context: SealingContext, keys: SealingKeyRing, root: any FreshnessAnchor) throws(SealedStoreError) {
        guard SealedFile.isSafe(path) else { throw .fileStore(.unsafePath(path)) }
        self.path = path
        self.context = context
        self.keys = keys
        self.root = root
    }

    /// The recorded state for a document.
    public func state(for context: SealingContext) throws -> AnchorState? {
        try load()[Self.key(context)]
    }

    /// Records a document write as pending.
    public func willReplace(_ context: SealingContext, with next: SealID) throws {
        var entries = try load()
        let key = Self.key(context)
        entries[key] = AnchorState(current: entries[key]?.current, pending: next)
        try save(entries)
    }

    /// Records a document write as current.
    public func didReplace(_ context: SealingContext, with next: SealID) throws {
        var entries = try load()
        entries[Self.key(context)] = AnchorState(current: next, pending: nil)
        try save(entries)
    }

    /// Forgets a document.
    public func didRemove(_ context: SealingContext) throws {
        var entries = try load()
        guard entries.removeValue(forKey: Self.key(context)) != nil else { return }
        try save(entries)
    }

    // MARK: - Storage

    private struct Entry: Codable {
        let context: String
        let current: String?
        let pending: String?
    }

    private struct Contents: Codable {
        let version: Int
        let entries: [Entry]
    }

    private static func key(_ context: SealingContext) -> String { hex(context.encoded) }

    private func load() throws(SealedStoreError) -> [String: AnchorState] {
        guard let opened = try SealedFile.read(path, context: context, keys: keys, anchor: root, maxSize: Int.max) else { return [:] }
        let contents: Contents
        do {
            contents = try JSONDecoder().decode(Contents.self, from: opened.plaintext)
        } catch {
            throw .unsupportedFormat
        }
        guard contents.version == 1 else { throw .unsupportedFormat }
        var entries: [String: AnchorState] = [:]
        for entry in contents.entries {
            let current = try entry.current.map { text throws(SealedStoreError) in try SealID(rawValue: try Self.bytes(text)) }
            let pending = try entry.pending.map { text throws(SealedStoreError) in try SealID(rawValue: try Self.bytes(text)) }
            entries[entry.context] = AnchorState(current: current, pending: pending)
        }
        return entries
    }

    private func save(_ entries: [String: AnchorState]) throws(SealedStoreError) {
        let list = entries.keys.sorted().compactMap { key in
            entries[key].map { Entry(context: key, current: $0.current.map { Self.hex($0.rawValue) }, pending: $0.pending.map { Self.hex($0.rawValue) }) }
        }
        let data: Data
        do {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            data = try encoder.encode(Contents(version: 1, entries: list))
        } catch {
            throw .unsupportedFormat
        }
        try SealedFile.write(data, to: path, context: context, keys: keys, anchor: root)
    }

    private static func hex(_ data: Data) -> String {
        data.map { byte in
            let digits = String(byte, radix: 16)
            return digits.count == 1 ? "0" + digits : digits
        }.joined()
    }

    private static func bytes(_ text: String) throws(SealedStoreError) -> Data {
        let characters = Array(text.utf8)
        guard characters.count.isMultiple(of: 2) else { throw .unsupportedFormat }
        var out = Data(capacity: characters.count / 2)
        var index = 0
        while index < characters.count {
            guard let byte = UInt8(String(decoding: characters[index..<(index + 2)], as: UTF8.self), radix: 16) else { throw .unsupportedFormat }
            out.append(byte)
            index += 2
        }
        return out
    }
}

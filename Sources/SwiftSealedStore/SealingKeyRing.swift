import Crypto
import Foundation

/// A key that no longer seals but still opens, until an optional date.
///
/// Expiry stops a retired key's use; removing it is dropping it from the ring. Before removing one,
/// find the blobs it still opens with ``SealedHeader/peek(_:)`` and move them to the active key
/// with ``SealedValue/reseal(_:context:keys:legacy:asOf:)``.
public struct RetiredSealingKey: Sendable {
    let key: SymmetricKey
    /// The last moment, inclusive, this key opens anything; `nil` for no expiry.
    public let notAfter: Date?

    /// Wraps a retired master key.
    /// - Parameters:
    ///   - key: A random 256-bit master key.
    ///   - notAfter: The last moment, inclusive, it may open a blob. `nil` means it never expires.
    public init(_ key: SymmetricKey, notAfter: Date? = nil) {
        self.key = key
        self.notAfter = notAfter
    }
}

/// The active master key, which seals and opens, and any retired keys, which only open.
///
/// Where the keys come from is the caller's decision (a Keychain item, a key file, an unlock
/// step); this package only uses them. Every key must be a random 256-bit value.
public struct SealingKeyRing: Sendable {
    struct Entry: Sendable {
        let id: SealingKeyID
        let key: SymmetricKey
        let notAfter: Date?
        let isActive: Bool
    }

    let active: Entry
    let retired: [Entry]

    /// Creates a ring.
    /// - Throws: ``SealedStoreError/invalidKey`` if any key is not 256 bits;
    ///   ``SealedStoreError/duplicateKey`` if two keys share a key ID.
    public init(active: SymmetricKey, retired: [RetiredSealingKey] = []) throws(SealedStoreError) {
        guard active.bitCount == 256 else { throw .invalidKey }
        let activeEntry = Entry(id: SealingKeyID(master: active), key: active, notAfter: nil, isActive: true)
        var seen: Set<SealingKeyID> = [activeEntry.id]
        var retiredEntries: [Entry] = []
        for item in retired {
            guard item.key.bitCount == 256 else { throw .invalidKey }
            let entry = Entry(id: SealingKeyID(master: item.key), key: item.key, notAfter: item.notAfter, isActive: false)
            guard seen.insert(entry.id).inserted else { throw .duplicateKey }
            retiredEntries.append(entry)
        }
        self.active = activeEntry
        self.retired = retiredEntries
    }

    /// The key ID new seals are written with.
    public var activeID: SealingKeyID { active.id }

    /// The retired keys' IDs, in the order given.
    public var retiredIDs: [SealingKeyID] { retired.map(\.id) }

    /// The key a header names, if it may be used at `now`.
    /// - Throws: ``SealedStoreError/unknownKeyID(_:)`` or ``SealedStoreError/retiredKeyExpired(_:)``.
    func entry(for id: SealingKeyID, asOf now: Date) throws(SealedStoreError) -> Entry {
        if id == active.id { return active }
        guard let entry = retired.first(where: { $0.id == id }) else { throw .unknownKeyID(id) }
        if let notAfter = entry.notAfter, now > notAfter { throw .retiredKeyExpired(id) }
        return entry
    }
}

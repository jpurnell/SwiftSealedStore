import Foundation

/// What a freshness anchor records for one context: the seal that is current, and the one a write
/// in progress is about to make current.
public struct AnchorState: Sendable, Equatable {
    /// The seal ID of the file last written through the anchor; `nil` while the first write of the
    /// context is still pending.
    public var current: SealID?
    /// The seal ID of a write that recorded ``FreshnessAnchor/willReplace(_:with:)`` and has not yet
    /// recorded ``FreshnessAnchor/didReplace(_:with:)``.
    public var pending: SealID?

    /// Creates a state.
    public init(current: SealID?, pending: SealID? = nil) {
        self.current = current
        self.pending = pending
    }
}

/// A small trusted store that says which seal of a context is current, so a genuine but older
/// sealed file put back in place is detected (design section 4.4).
///
/// A sealed file cannot prove it is the latest one: an old copy authenticates too. The anchor
/// lives somewhere an attacker who can write the sealed files cannot: the Keychain, a database out
/// of their reach, a server. ``SealedFile`` calls it in this order:
///
/// - **Write:** ``willReplace(_:with:)``, the atomic replace, then ``didReplace(_:with:)``.
/// - **Read:** ``state(for:)``; the file's seal ID must be `current` or `pending`, else
///   ``SealedStoreError/staleFile``. A context with a recorded `current` whose file is gone is
///   ``SealedStoreError/missingFile``; a file the anchor has never recorded is
///   ``SealedStoreError/staleFile``. A file whose seal is `pending` is promoted with
///   ``didReplace(_:with:)``: that write landed, and the older seal is no longer accepted.
/// - **Before a write:** if a `pending` seal is the one on disk, it is promoted the same way, so a
///   crashed write followed by a failed one never leaves the genuine file stale.
/// - **Remove:** the file is deleted, then ``didRemove(_:)``.
///
/// `pending` makes a crash between the replace and ``didReplace(_:with:)`` read as success rather
/// than as a rollback.
///
/// A ``SealedStoreError`` an anchor throws reaches the caller unchanged; any other error becomes
/// ``SealedStoreError/anchorFailed``. ``SealedManifest`` is an anchor for many files under one.
///
/// **Not defended:** an attacker who can also write the anchor's store, or a restore of a whole
/// device from a backup that carries both.
public protocol FreshnessAnchor: Sendable {
    /// The recorded state, or `nil` if nothing was ever written for `context`.
    func state(for context: SealingContext) throws -> AnchorState?
    /// Records `next` as pending, keeping the current seal (or none, for a first write) and
    /// replacing any earlier pending seal: one that landed has already been promoted.
    func willReplace(_ context: SealingContext, with next: SealID) throws
    /// Records `next` as current and clears pending.
    func didReplace(_ context: SealingContext, with next: SealID) throws
    /// Forgets `context`.
    func didRemove(_ context: SealingContext) throws
}

enum AnchorCall {
    /// Runs an anchor call, passing a ``SealedStoreError`` through and turning anything else into
    /// ``SealedStoreError/anchorFailed``.
    static func run<T>(_ body: () throws -> T) throws(SealedStoreError) -> T {
        do {
            return try body()
        } catch let error as SealedStoreError {
            throw error
        } catch {
            throw .anchorFailed
        }
    }

    /// Fails with ``SealedStoreError/staleFile`` unless `sealID` is the recorded current or pending
    /// seal; promotes it when it is the pending one.
    static func check(
        _ sealID: SealID, against recorded: AnchorState?, anchor: any FreshnessAnchor, context: SealingContext
    ) throws(SealedStoreError) {
        guard let recorded, recorded.current == sealID || recorded.pending == sealID else { throw .staleFile }
        if recorded.pending == sealID, recorded.current != sealID {
            try run { try anchor.didReplace(context, with: sealID) }
        }
    }
}

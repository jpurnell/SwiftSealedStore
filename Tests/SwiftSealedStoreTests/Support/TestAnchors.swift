import Foundation
import SwiftSealedStore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// A fresh owner-only directory per test, removed by the caller's `defer`.
enum TestDirectory {
    struct SetupFailure: Error {}

    static func make() throws -> String {
        let path = NSTemporaryDirectory() + "sealed-\(UUID().uuidString)"
        guard mkdir(path, 0o700) == 0 else { throw SetupFailure() }
        return path
    }

    static func remove(_ path: String) {
        try? FileManager.default.removeItem(atPath: path)
    }

    static func mode(of path: String) -> Int? {
        var info = stat()
        guard lstat(path, &info) == 0 else { return nil }
        return Int(info.st_mode) & 0o777
    }

    /// Bytes on disk, read without the package.
    static func bytes(_ path: String) throws -> Data {
        try Data(contentsOf: URL(fileURLWithPath: path))
    }

    /// Puts bytes back on disk as an attacker with write access would: owner-only, no anchor.
    static func plant(_ data: Data, at path: String) throws {
        try data.write(to: URL(fileURLWithPath: path))
        guard chmod(path, 0o600) == 0 else { throw SetupFailure() }
    }
}

/// A freshness anchor held in memory: the trusted store a real consumer keeps in the Keychain or a
/// database. Counts each call so tests can see the write protocol.
// Justification: every stored property is read and written only while holding `lock`.
final class InMemoryAnchor: FreshnessAnchor, @unchecked Sendable {
    private let lock = NSLock()
    private var states: [SealingContext: AnchorState] = [:]
    private var calls: [String] = []

    func state(for context: SealingContext) throws -> AnchorState? {
        lock.lock()
        defer { lock.unlock() }
        calls.append("state")
        return states[context]
    }

    func willReplace(_ context: SealingContext, with next: SealID) throws {
        lock.lock()
        defer { lock.unlock() }
        calls.append("willReplace")
        if var existing = states[context] {
            existing.pending = next
            states[context] = existing
        } else {
            states[context] = AnchorState(current: next, pending: next)
        }
    }

    func didReplace(_ context: SealingContext, with next: SealID) throws {
        lock.lock()
        defer { lock.unlock() }
        calls.append("didReplace")
        states[context] = AnchorState(current: next, pending: nil)
    }

    func didRemove(_ context: SealingContext) throws {
        lock.lock()
        defer { lock.unlock() }
        calls.append("didRemove")
        states[context] = nil
    }

    /// The calls made so far, in order, excluding reads of state.
    var writes: [String] {
        lock.lock()
        defer { lock.unlock() }
        return calls.filter { $0 != "state" }
    }

    func stored(_ context: SealingContext) -> AnchorState? {
        lock.lock()
        defer { lock.unlock() }
        return states[context]
    }
}

/// An anchor whose store is down.
final class FailingAnchor: FreshnessAnchor {
    struct StoreDown: Error {}

    func state(for context: SealingContext) throws -> AnchorState? { throw StoreDown() }
    func willReplace(_ context: SealingContext, with next: SealID) throws { throw StoreDown() }
    func didReplace(_ context: SealingContext, with next: SealID) throws { throw StoreDown() }
    func didRemove(_ context: SealingContext) throws { throw StoreDown() }
}

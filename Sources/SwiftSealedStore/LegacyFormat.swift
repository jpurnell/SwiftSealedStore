import Crypto
import Foundation

/// A format sealed before this package, opened only when a caller asks (design section 6).
///
/// swift-oauth's `EncryptedFileClientStorage`, SwiftMCPClient's `EncryptedFileRegistrationStore` and
/// SwiftPushInbox's `HistorySealer` each wrote `AES.GCM.seal(plaintext, using: key).combined`: a
/// 12-byte nonce, the ciphertext and a 16-byte tag, with no header. Pass one of these while a
/// store's migration window is open; an opened legacy value has `needsResealing` set, so the
/// caller writes it back in the sealed format. When the window closes, stop passing it and legacy
/// blobs are ``SealedStoreError/unsupportedFormat``.
///
/// **A legacy blob is bound to no context.** While a format is passed, a legacy blob copied from
/// another store under the same key, or an old copy put back over a migrated file, opens; and
/// ``SealedValue/reseal(_:context:keys:legacy:asOf:)`` would then bind it to this context. With a
/// ``FreshnessAnchor`` a legacy file reads ``SealedStoreError/staleFile``, since its seal ID was
/// never recorded: migrate a store's files once, before adopting an anchor. Keep windows short, and
/// do not reseal automatically during one unless the store's files are otherwise out of reach.
///
/// The legacy key is only ever used to decrypt, never to encrypt. It is carried here rather than
/// taken from the ring because it need not be a 256-bit master key: swift-oauth accepted any AES key.
public struct LegacyFormat: Sendable {
    let key: SymmetricKey
    let authenticating: Data?

    /// swift-crypto's AES-GCM `combined` form under `key`, with the associated data the legacy
    /// code used (none, for all three deployed stores).
    public static func combinedAESGCM(key: SymmetricKey, authenticating: Data? = nil) -> LegacyFormat {
        LegacyFormat(key: key, authenticating: authenticating)
    }

    /// Opens a legacy blob.
    /// - Throws: ``SealedStoreError/authenticationFailed`` for anything that does not open.
    func open(_ blob: Data) throws(SealedStoreError) -> SealedValue.Opened {
        let plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(combined: blob)
            if let authenticating {
                plaintext = try AES.GCM.open(box, using: key, authenticating: authenticating)
            } else {
                plaintext = try AES.GCM.open(box, using: key)
            }
        } catch {
            throw .authenticationFailed
        }
        // A legacy blob has no salt; its identity is the SHA-256 of the whole blob.
        let sealID = try SealID(rawValue: Data(SHA256.hash(data: blob)))
        return SealedValue.Opened(plaintext: plaintext, keyID: SealingKeyID(master: key), sealID: sealID, needsResealing: true)
    }
}

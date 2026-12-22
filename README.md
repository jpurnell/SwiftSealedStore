# SwiftSealedStore

Shared at-rest encryption for the portfolio: seal a value or a file with AES-256-GCM, a versioned header, a key ID and a derived key per seal, bound to a typed context.

**Status:** pre-release, design proposed. Only the format constants exist; there is no sealing API yet. See `project/plans/proposals/SealedStore.md` (design, revision 3) and `HANDOFF.md`.

**Platforms (planned):** macOS 14, iOS 17, tvOS 17, watchOS 10, visionOS 1, and Linux.

**What it is not:** a key store. Where a key lives is the application's decision. This package never depends on SwiftKeychain.

# SwiftSealedStore

Shared at-rest encryption for the portfolio: seal a value or stream a file with AES-256-GCM, a versioned header, a key ID, a derived key and key commitment per seal, bound to a typed context, with optional rollback detection.

**Status:** pre-release, design approved (revision 4, 2026-12-22). There is no sealing API yet. See `project/plans/upcoming/SealedStore.md` and `HANDOFF.md`.

**Platforms (planned):** macOS 14, iOS 17, tvOS 17, watchOS 10, visionOS 1, and Linux.

**What it is not:** a key store. Where a key lives is the application's decision. This package never depends on SwiftKeychain.

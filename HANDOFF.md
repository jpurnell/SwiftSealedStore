# SwiftSealedStore — HANDOFF

**Written:** 2026-12-22, by the session that managed the 12-21 releases. **Use:** `/recover`, pointing at this file.
**Read next, in order:** `project/plans/proposals/SealedStore.md` (the design, revision 3; read all of it, sections 4, 6, 10 and 12 twice), `project/master_plan.md`, `CLAUDE.md`, then `../development-guidelines-project/plans/proposals/PostQuantumMigration.md` (its "Rules" list, rules 1, 2, 4, 5, and the symmetric-key table).
**Goal:** build SwiftSealedStore to 0.1.0, then 1.0.0 against its first real consumer. **Not on the 12-21 list; no date.** Strict TDD. This is cryptographic code: correctness and review matter more than speed.

## Status of the design: PROPOSED, NOT APPROVED

The proposal is complete but the owner has not approved it or moved it to `project/plans/upcoming/`. **Ask for that first** and do not write cryptographic code before it. Everything in "Decisions" below is the owner's own and is not to be reopened.

## Decisions the owner has made (2026-12-21 and 2026-12-22)

1. **A sibling package**, `SwiftSealedStore`, not part of SwiftSecureFileStore.
2. **Key ID is a fingerprint** (16 bytes: HMAC-SHA-256 of the key under a fixed label, truncated).
3. **A derived key for every seal:** HKDF-SHA256 with a fresh 32-byte salt stored in the header; the ring's keys are master keys. This changed the wire format from revision 1 (header is a fixed 66 bytes).
4. **swift-crypto 5.2.0 or later** is the dependency; no algorithm is implemented in this package.
5. **A typed `SealingContext`** (namespace, purpose, optional subject), length-prefixed so two contexts never encode alike.
6. **Platforms:** macOS 14, iOS 17, tvOS 17, watchOS 10, visionOS 1, and Linux.
7. **No SwiftIdentity sealed blobs are deployed**, so its migration has no legacy path (the owner said "no, not yet"; the proposal asks you to confirm).
8. **Migrations come after this ships**, each in its own package and release, in this order: SwiftPushInbox, SwiftIdentity, then swift-oauth and SwiftMCPClient together. **Not part of this package's work.**
9. **Independent review in two stages:** a separate agent reviews the derivation and AAD layout before 0.1.0; an outside reviewer with cryptographic experience looks before 1.0. Do not tag 1.0.0 without the second; say so to the owner.

## State (verified 2026-12-22)

- Scaffolded today with the development guidelines v2.6.2 (`update.sh --into`, then `setup.swift` with its defaults). **Uncommitted at the time of writing: check `git status`.** No remote: `gh repo create jpurnell/SwiftSealedStore --private --source=. --push` is the owner's call (outward-facing).
- `Package.swift` (tools 6.2) declares the five Apple platforms and depends on SwiftSecureFileStore `from: "1.1.0"` (`git@github.com:`), swift-crypto `from: "5.2.0"` and swift-docc-plugin. It builds. `Sources/SwiftSealedStore/SealedFormat.swift` holds the header constants; 3 tests pass (header 66 bytes, overhead 82, magic `SEAL`).
- **There is deliberately no public type named `SwiftSealedStore`.** An enum with the module's name shadows the module, and callers could not write `SwiftSealedStore.SealedValue` (SwiftMediaMerge hit this at 1.0). The scaffold's placeholder was replaced.
- SwiftSecureFileStore **1.1.0** (tagged 2026-12-22) is the first release that declares tvOS and watchOS. Its 42-test suite passes on macOS, the tvOS, watchOS and visionOS simulators, and on Linux (40; two tests are Darwin-only).
- Corpus registration: `.quality-gate.yml` carries the consistency block; run `quality-gate --check safety` once, or the dashboard shows the package unmeasured.

## Order of work (proposal, "Order of work, once approved")

1. Get approval; commit the scaffold and the proposal.
2. **Red tests from independent fixtures (proposal section 10).** Reference truth must not be your own code: NIST AES-GCM known-answer vectors (SP 800-38D / McGrew and Viega, 256-bit key with AAD), RFC 5869 HKDF-SHA256 vectors, and **a Python `cryptography` oracle** (`HKDF`, `AESGCM`, HMAC) that produces blobs in this format and opens this package's blobs. **Record each fixture's source and the script that produced it; never write expected bytes from memory** (the proposal's validation trace deliberately does not).
3. Green, in this order: `SealedFormat` reader and writer; `SealingKeyID` and `SealingKeyRing`; `SealingContext` with its encoding; `SealedValue` (derive, seal, open, tamper and truncation behaviour); `SealedFile` over `SecureFileStore.read` and `.replace`; `LegacyFormat`; `SealedStoreError`.
4. The legacy fixtures (proposal 10.4) need blobs made by the **real** existing code (swift-oauth, SwiftMCPClient, SwiftPushInbox) at the commit before migration, recorded as bytes. Generate them from those repos; do not fake them.
5. Independent review of the derivation and AAD layout (decision 9); fix what it finds.
6. Linux on Starscream and the five Apple simulators; gate 0 errors and 0 warnings; DocC `SealingGuide.md`; README, CHANGELOG, master plan reconciled.
7. Tag `0.1.0`. Migrate SwiftPushInbox against it (a separate session in that package); when that clean resolve passes, tag `1.0.0` (after the outside review). Overlay: the `seal` gap closes through `provides: sealed-store`; propose, do not write.

## Running the other platforms (verified 2026-12-21)

- **Apple simulators:** the tvOS 27.2 and watchOS 27.2 runtimes are installed but **no devices exist** (they were deleted). Create them: `xcrun simctl create "X tvOS" com.apple.CoreSimulator.SimDeviceType.Apple-TV-4K-3rd-generation-4K com.apple.CoreSimulator.SimRuntime.tvOS-27-2` and `... "X watchOS" com.apple.CoreSimulator.SimDeviceType.Apple-Watch-Series-12-46mm com.apple.CoreSimulator.SimRuntime.watchOS-27-2`; the Vision Pro simulator exists. `xcodebuild test -scheme SwiftSealedStore -destination 'platform=tvOS Simulator,name=<name>'`. Delete the devices afterwards. Do not leave created simulators behind.
- **Linux:** Starscream (`100.118.248.47`, reached with `ssh 100.118.248.47`). `~/starscream-env.sh` is **on Starscream**, not on this Mac (an earlier note that it was missing was the wrong host). Procedure: release train item 20 (`development-guidelines-project/plans/proposals/ShippedBarAndReleaseTrain.md`): rsync a scratch copy with no `.git` and no `.build`, `. ~/starscream-env.sh`, `swift package --disable-dependency-cache resolve`, then build and test detached (`nohup ... > log 2>&1 < /dev/null &`) and poll. Add `PATH=$HOME/.local/bin:$HOME/.local/share/swiftly/bin:$PATH`. This package's dependency on SwiftSecureFileStore is by `git@` URL; the override in the env file rewrites it.

## Owner-only

Approving the proposal; creating the GitHub remote; the outside cryptographic review; which package migrates first and when; the stack-map overlay approval; whether SwiftIdentity really has no deployed blobs.

## Do not forget

- **Strict gate:** one warning blocks a commit. `quality-gate --check all --no-cache`; never `QG_SKIP`, suppression comments or config exclusions. No force unwraps, no `try!`. `export PATH=$HOME/.swiftly/bin:$PATH`. Manifest stays tools 6.2.
- **Never log a plaintext, a key, a derived key or a salt.** Errors name what failed, never contents. A planted-secret test is in the proposal.
- **A new failure is a new case on `SealedStoreError`, never a case on `FileStoreError`** (a new case on a public enum breaks callers' exhaustive switches).
- **A mismatched context, wrong key and tampered header all report one `authenticationFailed`:** do not make them distinguishable.
- **Every size is checked before memory is reserved** on read (the 16 MiB default cap), as in SwiftSecureFileStore.
- Commit with a pathspec if another session has staged files. Never wait silently on a process over 2 minutes.

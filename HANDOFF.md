# SwiftSealedStore — HANDOFF

**Written:** 2026-12-22, by the session that managed the 12-21 releases. **Use:** `/recover`, pointing at this file.
**Read next, in order:** `project/plans/upcoming/SealedStore.md` (the design, **revision 4**; read all of it, sections 4, 10, 12 and 15 twice), `project/docs/technical/StandardConstructionsInvestigation.md`, `project/docs/technical/reviews/` (the outside review), `project/master_plan.md`, `CLAUDE.md`, then `../development-guidelines-project/plans/proposals/PostQuantumMigration.md` (its "Rules" list, rules 1, 2, 4, 5, and the symmetric-key table).
**Goal:** build SwiftSealedStore to 0.1.0, then 1.0.0 against its first real consumer. **Not on the 12-21 list; no date.** Strict TDD. This is cryptographic code: correctness and review matter more than speed.

## Status of the design: APPROVED (revision 4, 2026-12-22)

Revision 4 is approved (2026-12-22) and lives in `project/plans/upcoming/SealedStore.md`. Section 15 records every answer; only the reviewer and timing for the further outside look before 1.0 are open. SwiftSecureFileStore **1.2.0 shipped** (2026-12-22, tag `1.2.0`, `023f1a7`): `beginReplace`/`StreamedReplace` and `openForReading`/`StreamedRead`, synchronous single-owner handles, no default size cap; 72/72 on macOS and the iOS, tvOS, watchOS and visionOS simulators, 70/70 on Linux (Starscream). **Next: TDD of SwiftSealedStore per revision 4**, starting with the dependency bump to `from: "1.2.0"` and the 97-byte header constants. The scaffold's `SealedFormat.swift` constants (66-byte header) describe revision 3 and must change: the header is now 97 bytes (key commitment added).

## Decisions the owner has made (2026-12-21 and 2026-12-22)

1. **A sibling package**, `SwiftSealedStore`, not part of SwiftSecureFileStore.
2. **Key ID is a fingerprint** (16 bytes: ~~HMAC-SHA-256~~ HMAC-SHA-384 of the key under a fixed label, truncated).
3. **A derived key for every seal:** ~~HKDF-SHA256~~ HKDF-SHA384 with a fresh 32-byte salt stored in the header; the ring's keys are master keys. Revision 4's header is 97 bytes, ending in a 32-byte key commitment (Tink's segment layer under our header; see the proposal, 4.3).
4. **swift-crypto 5.2.0 or later** is the dependency; no algorithm is implemented in this package.
5. **A typed `SealingContext`** (namespace, purpose, optional subject), length-prefixed so two contexts never encode alike.
6. **Platforms:** macOS 14, iOS 17, tvOS 17, watchOS 10, visionOS 1, and Linux.
7. **No SwiftIdentity sealed blobs are deployed**, so its migration has no legacy path (confirmed by the owner 2026-12-22).
8. **Migrations come after this ships**, each in its own package and release, in this order: SwiftPushInbox, SwiftIdentity, then swift-oauth and SwiftMCPClient together, then VaultMCP's restricted tier after its own items 4.1 and 4.2. **Not part of this package's work.**
9. **Independent review in two stages:** a separate agent reviews the derivation and segment layout before 0.1.0; an outside reviewer before 1.0. The owner designated `reviews/2026-12-22_outside-review_crypto-audit-v2.md` as the outside review (it covers revision 3). The owner expects a further outside look at revision 4's additions before 1.0 (15.11); reviewer and timing to confirm.
10. **After the review (2026-12-22):** SHA-384; tvOS and watchOS stay; streaming in 0.1.0; **VaultMCP is a consumer** (1.0 does not wait for it); retired keys have a removal mechanism; Tink and age investigated thoroughly (no format adopted); freshness anchors, `SealedManifest`, key commitment and one format for values and streams approved.

## State (verified 2026-12-22)

- Scaffolded today with the development guidelines v2.6.2 (`update.sh --into`, then `setup.swift` with its defaults). Committed as `d106a60`. Remote created 2026-12-22 at the owner's request: `github.com/jpurnell/SwiftSealedStore` (private), `main` tracks `origin/main`.
- Revision 4 needs SwiftSecureFileStore **1.2.0** (streamed read and replace; released 2026-12-22; this package still pins `from: "1.1.0"` until the bump). `Package.swift` (tools 6.2) declares the five Apple platforms and depends on SwiftSecureFileStore `from: "1.1.0"` (`git@github.com:`), swift-crypto `from: "5.2.0"` and swift-docc-plugin. It builds. `Sources/SwiftSealedStore/SealedFormat.swift` holds the header constants; 3 tests pass (header 66 bytes, overhead 82, magic `SEAL`).
- **There is deliberately no public type named `SwiftSealedStore`.** An enum with the module's name shadows the module, and callers could not write `SwiftSealedStore.SealedValue` (SwiftMediaMerge hit this at 1.0). The scaffold's placeholder was replaced.
- SwiftSecureFileStore **1.1.0** (tagged 2026-12-22) is the first release that declares tvOS and watchOS. Its 42-test suite passes on macOS, the tvOS, watchOS and visionOS simulators, and on Linux (40; two tests are Darwin-only).
- Corpus registration: `.quality-gate.yml` carries the consistency block; run `quality-gate --check safety` once, or the dashboard shows the package unmeasured.

## Order of work (proposal revision 4, "Order of work, once approved")

1. ~~Get approval of revision 4~~ Done 2026-12-22.
2. ~~**SwiftSecureFileStore 1.2.0** (streamed read and replace), a release of its own, on all platforms.~~ Done 2026-12-22 (tag `1.2.0`).
3. **Red tests from independent fixtures (proposal section 10)**: Wycheproof `hkdf_sha384_test.json`, `hmac_sha384_test.json`, `aes_gcm_test.json` (96-bit IVs only); Tink's streaming vectors (tink-java `AesGcmHkdfStreamingTestUtil.java`) through the internal segment seam; a Python `cryptography` oracle for the whole format. **Record each fixture's source and script; never write expected bytes from memory.**
4. Green: header; key ID and ring (expiry); context; segment layer; `SealedValue`; `SealedHeader`; `SealedFile` with anchors and streams; `LegacyFormat`; `SealedStoreError`.
5. Legacy fixtures from the **real** existing code (swift-oauth, SwiftMCPClient, SwiftPushInbox) at the commit before migration.
6. Separate-agent review of the header, info layout, segment layer and anchors; fix what it finds.
7. Linux on Starscream and the five Apple simulators; gate 0/0; DocC `SealingGuide.md`; README, CHANGELOG, master plan reconciled.
8. Tag `0.1.0`. Migrate SwiftPushInbox against it (a separate session there). The further outside look; then 1.0.0 (not waiting for VaultMCP).

## Running the other platforms (verified 2026-12-21)

- **Apple simulators:** the tvOS 27.2 and watchOS 27.2 runtimes are installed but **no devices exist** (they were deleted). Create them: `xcrun simctl create "X tvOS" com.apple.CoreSimulator.SimDeviceType.Apple-TV-4K-3rd-generation-4K com.apple.CoreSimulator.SimRuntime.tvOS-27-2` and `... "X watchOS" com.apple.CoreSimulator.SimDeviceType.Apple-Watch-Series-12-46mm com.apple.CoreSimulator.SimRuntime.watchOS-27-2`; the Vision Pro simulator exists. `xcodebuild test -scheme SwiftSealedStore -destination 'platform=tvOS Simulator,name=<name>'`. Delete the devices afterwards. Do not leave created simulators behind.
- **Linux:** Starscream (`100.118.248.47`, reached with `ssh 100.118.248.47`). `~/starscream-env.sh` is **on Starscream**, not on this Mac (an earlier note that it was missing was the wrong host). Procedure: release train item 20 (`development-guidelines-project/plans/proposals/ShippedBarAndReleaseTrain.md`): rsync a scratch copy with no `.git` and no `.build`, `. ~/starscream-env.sh`, `swift package --disable-dependency-cache resolve`, then build and test detached (`nohup ... > log 2>&1 < /dev/null &`) and poll. Add `PATH=$HOME/.local/bin:$HOME/.local/share/swiftly/bin:$PATH`. This package's dependency on SwiftSecureFileStore is by `git@` URL; the override in the env file rewrites it.

## Owner-only

Approving the proposal; the outside cryptographic review; which package migrates first and when; the stack-map overlay approval.

## Do not forget

- **Strict gate:** one warning blocks a commit. `quality-gate --check all --no-cache`; never `QG_SKIP`, suppression comments or config exclusions. No force unwraps, no `try!`. `export PATH=$HOME/.swiftly/bin:$PATH`. Manifest stays tools 6.2.
- **Never log a plaintext, a key, a derived key or a salt.** Errors name what failed, never contents. A planted-secret test is in the proposal.
- **A new failure is a new case on `SealedStoreError`, never a case on `FileStoreError`** (a new case on a public enum breaks callers' exhaustive switches).
- **A mismatched context, wrong key and tampered header all report one `authenticationFailed`:** do not make them distinguishable.
- **Every size is checked before memory is reserved** on read (the 16 MiB default cap), as in SwiftSecureFileStore.
- Commit with a pathspec if another session has staged files. Never wait silently on a process over 2 minutes.

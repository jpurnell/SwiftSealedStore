# SwiftSealedStore — HANDOFF

**Written:** 2026-12-22 (evening), by the session that built 0.1.0. **Use:** `/recover`, pointing at this file.
**Read next, in order:** `project/plans/upcoming/SealedStore.md` (the design, revision 4, including "Implementation notes" and "The separate-agent review" near the end), `Sources/SwiftSealedStore/SwiftSealedStore.docc/SealingGuide.md`, `project/master_plan.md`, `CLAUDE.md`.
**Update 2026-12-29: 1.0.1** (`STABILITY.md`, MIT license, repository public; no code change). Next: swift-oauth and SwiftMCPClient migrations (#1, #2) are built on their `feat/sealed-store` branches; SwiftIdentity's (#4) is proposed there (`project/plans/proposals/SealedStoreAdoption.md`). The outside look at revision 4 (15.11) is still worth doing now the code is public.

**Update 2026-12-27, later: 1.0.0 released** (0.1.0 promoted, no code change), without the further outside look at revision 4's additions, by the owner's decision; the packet stays ready. SwiftPushInbox's real-Mac legacy check passed. Next: each consumer moves its pin to 1.0 in its own release.

**Update 2026-12-27: shipped.** 0.1.0 is in production in VaultMCP 0.12.0's restricted tier (Teletran 2), and SwiftPushInbox's migration is merged (PR #4). Rule 5 is met. **What 1.0 needs:** the outside look at revision 4's additions (question 15.11; packet `b5b237a`, reviewer and date to confirm, or the owner's decision that it is not required), then an API freeze and the doc reconciliation. `project/master_plan.md`, Current Status.

**Goal then (2026-12-22):** 0.1.0 is built. Next is the first consumer migration (SwiftPushInbox, in a session there), the outside review of revision 4's additions, then 1.0.0. Strict TDD. This is cryptographic code: correctness and review matter more than speed.

## Status: 0.1.0 built (2026-12-22)

Every slice of revision 4 is in, test-first, gate 0/0 at each commit: header and constants; HKDF-SHA384 derivation with key commitment; Tink's segment layer; `SealedValue` (seal, open, reseal); `SealedHeader.peek`; `SealedFile` whole and streamed with freshness anchors and `SealedManifest`; `LegacyFormat`. 95 tests pass on macOS and the iOS 27.3, tvOS 27.2, watchOS 27.2 and visionOS 27.3 simulators (throwaway devices, created for the run and deleted after it). Linux (Starscream, Swift 6.4.3) passes all 95 too, including NFC normalization through Linux Foundation's `precomposedStringWithCanonicalMapping`. The separate-agent review found the cryptography sound and four defects in the anchor bookkeeping and header binding; all fixed with regression tests (`ReviewFindingsTests.swift`, commit `c7ea5f5`).

**Fixtures and their provenance:** `Tests/SwiftSealedStoreTests/Fixtures/README.md`. Legacy fixtures are regenerated with `scripts/legacy-fixtures` (build it with `--scratch-path` outside the repo, or the gate scans the consumers' checkouts and times out).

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

## State (verified 2026-12-22, evening)

- Remote `github.com/jpurnell/SwiftSealedStore` (private), `main` tracks `origin/main`. Tags are bare numbers (`0.1.0`), as in SwiftSecureFileStore.
- `Package.swift` (tools 6.2): SwiftSecureFileStore `from: "1.2.0"` over **HTTPS** (`e1828e9`; Starscream has no GitHub SSH key), swift-crypto `from: "5.2.0"`, swift-docc-plugin. The test target copies `Fixtures`.
- **There is deliberately no public type named `SwiftSealedStore`.** An enum with the module's name shadows the module.
- **Public API change made before 0.1.0:** `AnchorState.current` is optional (review finding 2).
- Corpus registration: `.quality-gate.yml` carries the consistency block.

## Order of work (proposal revision 4, "Order of work, once approved")

1. ~~Get approval of revision 4~~ Done 2026-12-22.
2. ~~**SwiftSecureFileStore 1.2.0** (streamed read and replace), a release of its own, on all platforms.~~ Done 2026-12-22 (tag `1.2.0`).
3. ~~**Red tests from independent fixtures (proposal section 10)**: Wycheproof `hkdf_sha384_test.json`, `hmac_sha384_test.json`, `aes_gcm_test.json` (96-bit IVs only); Tink's streaming vectors (tink-java `AesGcmHkdfStreamingTestUtil.java`) through the internal segment seam; a Python `cryptography` oracle for the whole format. **Record each fixture's source and script; never write expected bytes from memory.**~~ Done 2026-12-22. HMAC-SHA-384 is pinned by RFC 4231 cases 1 and 2, not by Wycheproof's `hmac_sha384_test.json`, which was not vendored.
4. ~~Green: header; key ID and ring (expiry); context; segment layer; `SealedValue`; `SealedHeader`; `SealedFile` with anchors and streams; `LegacyFormat`; `SealedStoreError`.~~ Done 2026-12-22.
5. ~~Legacy fixtures from the **real** existing code (swift-oauth, SwiftMCPClient, SwiftPushInbox) at the commit before migration.~~ Done 2026-12-22.
6. ~~Separate-agent review of the header, info layout, segment layer and anchors; fix what it finds.~~ Done 2026-12-22.
7. ~~The five Apple simulators; gate 0/0; DocC `SealingGuide.md`; README, CHANGELOG, master plan reconciled.~~ Done 2026-12-22. Linux on Starscream: 95/95.
8. ~~Tag `0.1.0`.~~ Tagged 2026-12-23. Migrate SwiftPushInbox against it (a separate session there). The further outside look; then 1.0.0 (not waiting for VaultMCP).

## Running the other platforms (verified 2026-12-21)

- **Apple simulators (verified 2026-12-22):** the owner wants simulators created for a run and deleted immediately after it. Create one per platform with `xcrun simctl create` (device types `iPhone-18-Pro`, `Apple-TV-4K-3rd-generation-4K`, `Apple-Watch-Series-11-46mm`, `Apple-Vision-Pro-4K`; runtimes iOS 27.3, tvOS 27.2, watchOS 27.2, xrOS 27.3), run `xcodebuild test -scheme SwiftSealedStore -destination id=<id>`, and delete them by ID in a `trap`. Earlier note: create them: `xcrun simctl create "X tvOS" com.apple.CoreSimulator.SimDeviceType.Apple-TV-4K-3rd-generation-4K com.apple.CoreSimulator.SimRuntime.tvOS-27-2` and `... "X watchOS" com.apple.CoreSimulator.SimDeviceType.Apple-Watch-Series-12-46mm com.apple.CoreSimulator.SimRuntime.watchOS-27-2`; the Vision Pro simulator exists. `xcodebuild test -scheme SwiftSealedStore -destination 'platform=tvOS Simulator,name=<name>'`. Delete the devices afterwards. Do not leave created simulators behind.
- **Linux:** Starscream (Linux x86_64, reached over the owner's tailnet; its address is in the owner's own notes, not here). `~/starscream-env.sh` is **on Starscream**, not on this Mac (an earlier note that it was missing was the wrong host). Procedure: release train item 20 (`development-guidelines-project/plans/proposals/ShippedBarAndReleaseTrain.md`): rsync a scratch copy with no `.git` and no `.build`, `. ~/starscream-env.sh`, `swift package --disable-dependency-cache resolve`, then build and test detached (`nohup ... > log 2>&1 < /dev/null &`) and poll. Add `PATH=$HOME/.local/bin:$HOME/.local/share/swiftly/bin:$PATH`. The dependency is HTTPS now, so no URL rewrite is needed.

## Owner-only

Approving the proposal; the outside cryptographic review; which package migrates first and when; the stack-map overlay approval.

## Do not forget

- **Strict gate:** one warning blocks a commit. `quality-gate --check all --no-cache`; never `QG_SKIP`, suppression comments or config exclusions. No force unwraps, no `try!`. `export PATH=$HOME/.swiftly/bin:$PATH`. Manifest stays tools 6.2.
- **Never log a plaintext, a key, a derived key or a salt.** Errors name what failed, never contents. A planted-secret test is in the proposal.
- **A new failure is a new case on `SealedStoreError`, never a case on `FileStoreError`** (a new case on a public enum breaks callers' exhaustive switches).
- **A mismatched context, wrong key and tampered header all report one `authenticationFailed`:** do not make them distinguishable.
- **Every size is checked before memory is reserved** on read (the 16 MiB default cap), as in SwiftSecureFileStore.
- Commit with a pathspec if another session has staged files. Never wait silently on a process over 2 minutes.

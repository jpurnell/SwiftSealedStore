# Legacy-format fixtures

Makes `Tests/SwiftSealedStoreTests/Fixtures/legacy/legacy_fixtures.json` with each deployed
consumer's own sealing code, as the design asks (section 10: "legacy fixtures from the real legacy
code at the commit before each migration"):

- SwiftPushInbox `AESGCMSealer` (a value)
- swift-oauth `EncryptedFileClientStorage` (a whole file; once with a 256-bit key, once with a
  128-bit key, since its initializer accepts any AES key)
- SwiftMCPClient `EncryptedFileRegistrationStore` (a whole file)

The keys are fixed; the nonces are the consumers' own random ones. `add_plaintexts.py` then
recovers each plaintext with Python's `cryptography`, so the expected plaintexts come from neither
swift-crypto nor this package.

Not part of SwiftSealedStore's build. It depends on the sibling checkouts by path (and on
swift-oauth through SwiftMCPClient's URL, so one copy resolves for both). Run, from this directory:

    swift run -q --scratch-path "$TMPDIR/legacy-fixtures-build" LegacyFixtures \
        | python3 -I add_plaintexts.py "<provenance line>"

Build it outside the repository (`--scratch-path`, as above): its build folder holds full checkouts
of the three consumers and their dependencies, and the quality gate would scan them all.

The provenance line written into the JSON records the commits used. The first run, 2026-12-22,
used swift-oauth 1.1.2, SwiftMCPClient `dc99db8` and SwiftPushInbox `b13dfc4`. Rerun before each
consumer's migration, from the commit just before it, and keep the old fixtures if the format
differs.

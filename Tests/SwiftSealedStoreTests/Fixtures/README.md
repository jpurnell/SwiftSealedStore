# Test fixtures and where each comes from

Every expected byte the tests compare against comes from somewhere other than this package
(`development-guidelines/rules/correct_answers.md`, rule 3). This file records where.

## `oracle/`: the Python oracle

- `sealed_oracle.py` implements format version 1 from the design text
  (`project/plans/upcoming/SealedStore.md`, sections 4.1 to 4.3, revision 4) using Python's `hmac`
  and `hashlib` and the `cryptography` package, which is backed by OpenSSL. It shares no code with
  this package, which uses swift-crypto (CryptoKit on Apple platforms, BoringSSL on Linux).
- `oracle_vectors.json` is its output. It records the Python and `cryptography` versions that made
  it (first made 2026-12-22 with Python 3.15.3 and `cryptography` 50.0.2).
- To remake it, from `oracle/`: `python3 -I sealed_oracle.py`. Every input is fixed, so the output
  must not change. A change means the oracle or the specification changed, and the tests should
  then fail until the package agrees.

**What the oracle cannot prove.** It and the package were written by the same author from the same
text, so a misreading of the design shared by both would pass. Two things guard against that: the
published vectors below, which pin each primitive independently of the design, and the
separate-agent review of the header, info layout and segment layer (design, order of work, step 3).

**One correction to the design text.** Section 10's validation trace gives a 12-byte nonce
`A0 … AB`, left over from revision 3. Revision 4 has a 7-byte nonce prefix, so the trace uses
`A0 … A6`.

## Published vectors in the tests

- **HMAC-SHA-384:** RFC 4231, test cases 1 (section 4.2) and 2 (section 4.3), written into
  `FoundationTests.swift`. Python's stdlib gave the same values on 2026-12-22.
- **Wycheproof** (`wycheproof/`): `hkdf_sha384_test.json` (83 tests, all used: 80 valid, 3 oversize
  requests that must be refused) and `aes_gcm_test.json` (the cases with a 96-bit IV and no AAD,
  which is what the segment layer uses: 64 valid and 81 invalid across 128-, 192- and 256-bit keys).
  Copied unchanged from C2SP/wycheproof `testvectors_v1/` at commit
  `cb2308fa39a7451e03405ef4796d62dc9924d82d` (2026-12-14), fetched 2026-12-22.
- **Tink** (`tink/`): the eight AES-GCM-HKDF streaming vectors from tink-java
  `src/main/java/com/google/crypto/tink/streamingaead/internal/testing/AesGcmHkdfStreamingTestUtil.java`
  at commit `d226faed953637f803569e0e3e4e859d69a83eca`. `extract_tink_vectors.py` parses them out of
  the Java source (run it with that file's path) and decrypts each with Python `cryptography` before
  writing `tink_streaming_vectors.json`, so a parsing slip cannot reach the tests. One thing the
  extraction showed: Tink's salt is as long as the *derived* key, not the input key (vector 4 has a
  32-byte key, a 16-byte salt and a 24-byte header).

## `legacy/`: blobs sealed by the deployed consumers' own code

`legacy_fixtures.json` holds four blobs in the pre-package format (AES-GCM `combined`, no
header), made by `scripts/legacy-fixtures` with swift-oauth 1.1.2, SwiftMCPClient `dc99db8` and
SwiftPushInbox `b13dfc4` (2026-12-22). Their plaintexts were recovered by Python's `cryptography`.
See `scripts/legacy-fixtures/README.md`.

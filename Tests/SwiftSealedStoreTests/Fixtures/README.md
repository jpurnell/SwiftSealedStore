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
- Wycheproof (HKDF-SHA384, AES-GCM) and Tink's streaming vectors arrive with the segment layer.

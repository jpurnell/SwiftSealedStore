SwiftSealedStore: request for an outside cryptographic review of revision 4
==========================================================================

Prepared 2026-12-23 for the owner to send to a reviewer of their choosing (design question 15.11).
Code reviewed: tag 0.1.0, commit c63d6fb (github.com/jpurnell/SwiftSealedStore, private).
Source of the files named below: OutsideReview-Revision4-CodeAppendix.txt, sent with this document.
The design itself: project/plans/upcoming/SealedStore.md (revision 4, approved 2026-12-22).


1. Why you are receiving this
-----------------------------

You (or a colleague) reviewed revision 3 of this design ("swift-sealed-store-crypto-audit-v2",
2026-12-22). Revision 3 was a single AES-GCM call per blob under an HKDF-SHA256 key, with a 66-byte
header and AAD = header || context. Revision 4 changed the construction substantially, partly on that
review's advice, and it has since been built and released as 0.1.0. No outside reviewer has seen
revision 4. We are asking for a review before 1.0, after which the format and API are frozen.

The package is a shared at-rest encryption layer for a portfolio of small Swift packages and apps
(a push-notification inbox, an OAuth client's credential store, an MCP client's registration store,
a family knowledge-base server's restricted documents). Symmetric only. Keys are supplied by the
application (Keychain, file, secrets manager); the package never stores or fetches one. All
primitives come from swift-crypto 5.2 (CryptoKit on Apple platforms, BoringSSL on Linux); the
package implements no primitive itself.


2. What changed since revision 3, and why
-----------------------------------------

The design's section 12 has the full triage table of your earlier findings. In short:

- SHA-384 instead of SHA-256 for HKDF and the key ID (your 4.1; portfolio rule for new formats).
- Header and context bound in HKDF only; no AAD on the AEAD (your 3.3, extended).
- One segmented format for values and streams: Tink's AES-GCM-HKDF streaming segment layer under
  our header (your 4.4 asked for streaming; we investigated Tink and age, see
  project/docs/technical/StandardConstructionsInvestigation.md, and adopted Tink's segment layer
  but not its header or key derivation).
- Key commitment, 32 bytes, in the header (your 3.4 said it was unnecessary for single-user rings;
  the owner chose to include it because one consumer, the knowledge-base server, is multi-user).
- unknownKeyID as a distinct error (your 3.5).
- Rollback detection by "freshness anchors" kept by the consumer, not by a counter or timestamp in
  the context (your 4.2: we rejected the mechanism, because the reader must already know the
  counter from a trusted store, and once that store exists the counter adds nothing; without it a
  reader silently accepts a rolled-back file).
- Retired keys carry an optional expiry (your 4.7).
- SealedManifest: one anchored, sealed file that serves as the freshness anchor for many files.
- An opt-in reader for the three deployed pre-package formats.


3. The construction as shipped in 0.1.0
---------------------------------------

3.1 Header (97 bytes; SealedFormat.swift)

  offset   length  field
  0        4       magic "SEAL" (53 45 41 4C)
  4        1       format version, 0x01
  5        1       algorithm, 0x01 = AES-256-GCM segments keyed by HKDF-SHA384
  6        16      key ID
  22       4       segment size, big-endian; must be 65,536 in version 1
  26       7       nonce prefix (random per seal)
  33       32      salt (random per seal); also the seal's public identity, "SealID"
  65       32      key commitment

  Minimum blob: 97 + 16 = 113 bytes (header and one empty final segment's tag).
  Salt and nonce prefix are drawn independently from swift-crypto's CSPRNG (the bytes of a fresh
  SymmetricKey(size: .bits256), truncated to 32 and 7).

3.2 Key ID (SealingKeyID.swift)

  keyID = first 16 bytes of HMAC-SHA-384(key = master, message = "SwiftSealedStore key id v1").
  Master keys must be 256-bit. A ring holds one active key and any number of retired keys, each
  retired key with an optional notAfter; duplicate key IDs are refused.

3.3 Context encoding (SealingContext.swift)

  0x01 || len(namespace) || namespace || len(purpose) || purpose || subjectPart
  subjectPart = 0x00 when there is no subject, else 0x01 || len(subject) || subject
  Lengths are one byte. namespace and purpose: 1 to 64 characters from [a-z 0-9 . -].
  subject: any string, normalized to Unicode NFC (precomposedStringWithCanonicalMapping), at most
  128 UTF-8 bytes after normalization. NFC was added after the internal review (finding 6 below);
  a subject is often a file path, and NFC and NFD spellings of one path otherwise derive different
  keys.

3.4 Key derivation (SealedDerivation.swift)

  okm   = HKDF-SHA384(IKM = master key,
                      salt = header[33..<65],
                      info = "SwiftSealedStore v1" || header[0..<33] || encodedContext,
                      L = 64)
  segment key = okm[0..<32]       (AES-256)
  commitment  = okm[32..<64]      (stored at header[65..<97])

  "SwiftSealedStore v1" is 19 ASCII bytes. header[0..<33] covers magic, version, algorithm, key ID,
  segment size and nonce prefix. Since the internal review (finding 4) these 33 bytes are bound
  exactly as read from the blob, not rebuilt from this version's constants. The salt is bound as
  the HKDF salt; the commitment is an output, not an input.

3.5 Segment layer (SealedSegments.swift): Tink's, with our header

  - Segment size 65,536 ciphertext bytes. Segment 0 shares that size with the 97-byte header, so it
    holds at most 65,536 - 97 - 16 = 65,423 plaintext bytes; later segments hold 65,520.
  - Segment i is AES-256-GCM under the segment key with the 12-byte nonce
      nonce prefix (7) || be32(i) (4) || last flag (1: 0x01 on the final segment, else 0x00)
    and no associated data.
  - Every segment but the last is full; only segment 0 may be empty (a bare 16-byte tag);
    at most 2^32 segments (counted in 64 bits, since watchOS on arm64_32 has a 32-bit Int).
  - This is Tink's AesGcmHkdfStreaming segment layer, verified against Tink's own published
    ciphertexts. What differs from Tink: Tink's header (header-length byte, salt, nonce prefix) and
    its key derivation (HKDF over the associated data) are replaced by sections 3.1 and 3.4 above.

3.6 Opening, in order (SealedValue.openSealed; SealedFile.readStream does steps 1 to 4 the same way)

  1. Length >= 113; magic and format (else unsupportedFormat); algorithm allowed by the caller's
     policy (else algorithmNotAllowed); segment size 65,536 (else unsupportedFormat).
  2. Look up the key ID in the ring: unknownKeyID(id), or retiredKeyExpired(id) if the retired
     key's notAfter is before the caller's "now" (notAfter is inclusive).
  3. Derive; compare the commitment in constant time (XOR/OR accumulate over all 32 bytes, no early
     exit). Mismatch: authenticationFailed.
  4. Open the segments in order; plaintext from a segment is released only after its tag verifies.
     Wrong context, a wrong key under a colliding ID, and any edit, truncation, reordering,
     duplication or splice all report the one error authenticationFailed.

3.7 Streaming (SealedStreams.swift)

  The writer buffers until a segment is known not to be the last, writes segments to a temporary
  file, and replaces the target atomically only at finish(). The reader checks header, key,
  commitment and anchor before reading any segment, then returns one segment's plaintext per call,
  only after that segment's tag verifies; nil only after the segment flagged final verifies. A file
  cut at a segment boundary therefore yields its first segments and then fails. This is inherent to
  STREAM-style constructions and is documented: callers must treat streamed plaintext as tentative
  until the end.

3.8 Freshness anchors (FreshnessAnchor.swift, SealedFile.swift)

  An anchor is a small store the consumer keeps where an attacker who can write the sealed files
  cannot (Keychain, a database, a server). Per context it records AnchorState(current: SealID?,
  pending: SealID?).

  Write:  settlePending (below); willReplace(next) records pending = next, keeps current (nil on a
          first write); atomic replace; didReplace(next) records current = next, pending = nil.
  Read:   state(for:). If there is no file: missingFile when a current is recorded, else "nothing
          written". Otherwise open fully (whole-file read) or up to the commitment (stream), then
          require SealID == current or == pending, else staleFile. A file the anchor never
          recorded is staleFile (fails closed).
  Promotion (added after the internal review, finding 1): if the file's SealID equals pending and
          not current, the read calls didReplace(SealID): the earlier write landed and crashed
          before recording it, and from then on the older seal is refused.
  settlePending, before every anchored write: if a pending SealID is recorded and the file on disk
          has a 97-byte header starting "SEAL" whose bytes 33..<65 equal it, call didReplace on it.
          This read is NOT authenticated. Our argument: a forged header carrying the pending ID can
          only promote that ID, which makes the older seal unacceptable; the forged file itself
          still fails to open. So a forger gains denial of service (which a file-writing attacker
          has anyway), never acceptance of an old file. Please check this (question 1).
  Remove: unlink the file, then didRemove(context).
  Errors: a SealedStoreError thrown by an anchor passes through unchanged; anything else becomes
          anchorFailed. A didReplace failure after a successful replace is reported as
          anchorFailed although the write took effect; the next read or write promotes it.
  Not defended: an attacker who can write both files and anchor store; restoring a whole device
  from a backup that carries both.

3.9 SealedManifest (SealedManifest.swift)

  A FreshnessAnchor implementation for many files. It is one sealed file (its own context and ring)
  containing JSON version 1: a list of entries keyed by the hex of each document's whole encoded
  context, each with optional current and pending SealIDs. The manifest is read and written through
  SealedFile with a single root anchor, so rolling back the manifest is caught by the root, and
  rolling back a document is caught by the manifest. Each document write costs two manifest writes
  (three when a landed pending seal is first promoted). The manifest reads and rewrites itself
  without a lock; the caller must serialize writers.

3.10 Legacy formats (LegacyFormat.swift)

  Three deployed stores wrote AES.GCM.seal(plaintext, using: key).combined (12-byte random nonce ||
  ciphertext || 16-byte tag), no header, no AAD. LegacyFormat.combinedAESGCM(key:authenticating:)
  carries the legacy key itself (one consumer accepted any AES key size, so it may be 128-bit).
  Only when the caller passes it:
  - a blob not starting "SEAL" is opened as legacy;
  - a blob starting "SEAL" is opened as sealed first, and only if that fails, as legacy (one random
    legacy nonce in 2^32 starts "SEAL"); if both fail, the sealed path's error is thrown.
  An opened legacy value has needsResealing = true, keyID = HMAC fingerprint of the legacy key, and
  SealID = SHA-256 of the whole blob. The legacy key is used only to decrypt.
  Known risk: a legacy blob is bound to no context. While a window is open, a legacy blob copied
  between stores sharing a key, or an old copy put back, opens, and reseal would then bind it to the
  current context. With an anchor, a legacy file reads staleFile (its SealID was never recorded).


4. The internal review before 0.1.0
-----------------------------------

A separate agent with no part in writing the code reviewed it adversarially (design, "The
separate-agent review"). It found the HKDF info unambiguous, the commitment checked first in
constant time on every path, segment boundaries and 32-bit arithmetic correct, and nonces unique.
Its findings, all addressed before the tag:

  1. Fixed: a pending seal that landed was never promoted, so the older seal stayed acceptable
     indefinitely, and a later failed write made the genuine file stale. (Promotion, 3.8.)
  2. Fixed: a first write recorded current = next before the file existed; current is now optional.
  3. Documented: legacy blobs are context-free during a window (3.10).
  4. Fixed: header bytes 0..<6 were bound as constants rather than as read (3.4).
  5. Documented: streamed plaintext is tentative until the end (3.7).
  6. Fixed: subjects normalized to NFC (3.3).
  7. Noted: errors may carry file paths (from the file layer), never plaintext, keys or salts.
  8. Documented: anchorFailed from didReplace after the replace (3.8).
  9. Documented: an anchored read racing a writer can see a false staleFile (fails closed).

The reviewer was another instance of the same model that wrote the code. It is a check on mistakes,
not an independent opinion. That is why we are asking you.


5. What the tests pin, and against what
---------------------------------------

95 tests (Swift Testing), passing on macOS, on the iOS, tvOS, watchOS and visionOS simulators, and
on Linux (Swift 6.4.3). Expected values never come from the package's own output:

  - HMAC-SHA-384: RFC 4231 test cases 1 and 2.
  - HKDF-SHA384: Wycheproof hkdf_sha384_test.json, all 83 cases (C2SP commit cb2308fa).
  - AES-GCM: Wycheproof aes_gcm_test.json, the 96-bit-IV, no-AAD cases (64 valid, 81 invalid).
  - Segment layer: the eight AES-GCM-HKDF streaming vectors from tink-java
    AesGcmHkdfStreamingTestUtil.java (commit d226faed), driven through the internal segment seam.
  - Whole format: a Python oracle (Python cryptography / OpenSSL) written from the design text,
    sharing no code. Caveat: it was written by the same author as the package, so a shared
    misreading of the design would pass both. The published vectors pin each primitive; nothing
    external pins our header and derivation composition. That composition is what we most want
    you to look at.
  - Legacy: blobs produced by each deployed consumer's own code, plaintexts recovered by Python.
  - Negative tests: truncation, reordering, duplication, cross-stream splices, misplaced last flag,
    empty later segment, every header field edited, wrong context pairs ("ab","c") vs ("a","bc"),
    rollback with and without anchors, the review findings' scenarios.

Fixture provenance: Tests/SwiftSealedStoreTests/Fixtures/README.md (available on request).


6. What we most want checked (ranked)
-------------------------------------

  1. settlePending promotes a pending SealID on the strength of an unauthenticated header read
     (3.8). Is our argument (a forger can only cause denial of service, never acceptance of an old
     file) sound? Is there an interleaving of crash, failed write, attacker write and read in which
     an older genuine file is accepted after promotion, or a genuine newer file is refused without
     attacker involvement?
  2. Tink's segment layer with no AAD, under our header and our HKDF binding (3.4, 3.5). Tink binds
     its header through HKDF over the associated data too, but its security analysis assumes its
     own header and derivation. With many contexts and several users sharing one master key, is
     binding header[0..<33] and the context only through the derived key sufficient? Anything about
     the 7-byte random nonce prefix plus 32-byte random salt we should reconsider?
  3. Key commitment: 32 bytes taken from the same HKDF output as the key (okm[32..<64]), stored in
     the clear, compared before any segment. Is that the commitment property we think it is
     (a blob opens under at most one (key, context, header) without a 2^128-ish effort)? Size and
     placement adequate?
  4. Freshness anchors and the manifest (3.8, 3.9): is "SealID equals current or pending" with
     promotion a sound rollback check for the threat stated? Does the manifest-under-root
     argument hold, including when the manifest's own pending seal is promoted?
  5. Legacy windows (3.10): is the SEAL-prefix fallback order safe? Is the context-free exposure
     during a window acceptable as documented, or should reseal of a legacy blob be refused unless
     an anchor is present?
  6. NFC normalization of the subject (3.3): right choice versus refusing non-NFC input?
     Any concern that normalization makes two distinct inputs one context in a way an attacker
     could use?
  7. Key ID as a truncated HMAC fingerprint in the clear: you accepted 16 bytes for revision 3; does
     SHA-384 or the commitment change anything?
  8. Anything in the code appendix that does not match this description.


7. Out of scope
---------------

  - Key custody, key generation quality and key storage: the application's.
  - The security of the consumer's anchor store.
  - swift-crypto, CryptoKit and BoringSSL themselves.
  - Side channels beyond the commitment comparison (AES-GCM timing is the primitive's).
  - Plaintext length: a blob's size reveals it exactly; not hidden by design.
  - The consumers' migrations, each a separate release.
  - Post-quantum: symmetric only; AES-256 and SHA-384 are the portfolio's choice for that.

UNVERIFIED in this document: nothing about the construction (every statement in section 3 was
checked against commit c63d6fb). The characterization of Tink's own header and derivation in 3.5
and question 2 is from the design's investigation document, not re-read from Tink's source for
this packet.

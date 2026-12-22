# Standard constructions: should SwiftSealedStore adopt one?

**Date:** 2026-12-22. **Asked by:** the owner, after the outside review (its finding 3.8) asserted an evaluation it did not show. "Let's do a more thorough investigation on this, I'm not leaning either way."
**Method:** two research passes over primary sources (specifications, source code, the STREAM paper), each claim cited; anything not confirmed from a primary source is marked UNVERIFIED. Lines marked ANALYSIS are reasoning, not quotation.
**Measured against:** portfolio rules R1 (version, algorithm ID, key ID, allow-list), R2 (several live keys), R4 (no silent downgrade), R5 (every primitive from swift-crypto's `Crypto` module); the hash rule (SHA-384/512 for new formats, SHA-256 where an adopted protocol fixes it); and this package's needs: context binding, single values and streamed files, truncation and reordering resistance, key commitment.

## Summary

**Outcome: adopt no format wholesale; adopt Tink's AES-GCM-HKDF streaming *segment layer* exactly, under this package's own header, and use that one construction for values and streams alike.**

1. **No standard format fits.** Tink streaming, age, libsodium secretstream and the AWS Encryption SDK all fail R1 (no key ID, or no algorithm ID, in the ciphertext), and none has a Swift implementation inside R5: Tink for iOS is minimally maintained, has no streaming header and brings its own C++ crypto stack [T9, T10]; age's Swift port is on CryptoKit and incomplete [S3]; secretstream needs primitives `Crypto` does not expose [S8, S9]. Wire compatibility with any of them would buy nothing, because no consumer reads their formats.
2. **STREAM is the right construction** (a proof, not a format) [S4]: segment *i* under nonce ⟨prefix, i, last⟩; truncation and reordering fail. Tink, age and AWS all use a form of it.
3. **Tink's segment layer, byte for byte:** one HKDF key per stream from a random salt; nonce = 7-byte prefix ‖ 4-byte big-endian segment index ‖ last-segment byte; empty AAD on every segment; the first segment's plaintext budget reduced by the header; every segment but the last full; only the first may be empty [T1, T2]. Matching it exactly lets **Tink's published known-answer vectors** [T8] test our segment code through an internal seam, which is the only way to get independent vectors for the newest part of the design.
4. **Our own header and derivation around it:** magic, format, algorithm, 16-byte key fingerprint, segment size and nonce prefix all go into the HKDF *info* with the encoded context (Tink puts only the caller's associated data there); the salt is the HKDF salt. Every header byte therefore changes the key, the nonce, or both. HKDF uses SHA-384 (Tink offers SHA-1, SHA-256 and SHA-512 only [T1]).
5. **One format for values and streams.** A value is a short stream in memory. Nothing is deployed, so unifying costs nothing and removes a second layout, a second set of vectors and the risk of opening one kind as the other.
6. **Key commitment is available cheaply if wanted** (the AWS v2 pattern: a 32-byte value from the same HKDF under a separate label, stored in the header and checked in constant time before decryption [T14-T16]). It cannot be added later without a new format version, so it is put to the owner now.
7. **Test vectors exist** for every primitive: Wycheproof `hkdf_sha384_test.json` (83 tests), `hmac_sha384_test.json`, `aes_gcm_test.json` (filter to 96-bit IVs; swift-crypto refuses shorter nonces) [T21]. Our composed format still needs its own fixtures from the Python oracle.

## age v1 (C2SP)

**What it is.** A text header (`age-encryption.org/v1`, one or more recipient stanzas, `---` and an HMAC-SHA-256 over the header keyed from the file key), then a binary payload: a 16-byte random nonce, then 64 KiB chunks of ChaCha20-Poly1305 under `HKDF-SHA-256(file key, salt = nonce, info = "payload")`. Each chunk's nonce is an 11-byte big-endian counter followed by a last-chunk byte (`0x01` on the final chunk). The final chunk must not be empty unless the whole payload is. Decryption "MUST signal an error if the end of file is reached without successfully decrypting a final chunk." [S1]

| Criterion | Finding |
|---|---|
| R1 | **Fails.** Version line, yes; the payload algorithm is fixed by the version; **no key ID** in the native stanzas (implementations "MAY" add one) [S1] |
| R2 | Only by trial-unwrapping each stanza [S1] |
| R4 | No algorithm negotiation; the header MAC covers all stanzas (ANALYSIS) |
| R5 | Payload: **implementable** (`ChaChaPoly.seal(_:using:nonce:)` takes a caller-built 12-byte nonce [S9]; `HKDF<SHA256>`, `HMAC<SHA256>`). Passphrase recipients need scrypt, which is only in `CryptoExtras`, not `Crypto` [S10]. **There is no raw-symmetric-key recipient**: the only symmetric mode is a passphrase [S1] |
| Context binding | **None.** The payload uses no associated data [S1] |
| Streaming | Yes: STREAM variant; truncation and reordering detected [S1] |
| Key commitment | Not formally; the header HMAC gives file-level commitment in practice (ANALYSIS) |
| Hash | SHA-256, fixed by the protocol |
| Test vectors | C2SP/CCTV `age/testdata`, one file per vector with an expected outcome; `success` vectors carry the file key, so the payload layer can be tested alone [S2] |
| Swift | jamesog/AgeKit: on CryptoKit, not swift-crypto; scrypt "has format issues"; no releases [S3] |

**Verdict: reference only.** It cannot hold a raw symmetric key, has no key ID and no context binding. Its payload layer is the clearest public specification of STREAM, and the layout this package should follow.

## STREAM and CHAIN (Hoang, Reyhanitabar, Rogaway, Vizár, 2015)

**STREAM** turns any nonce-based AEAD into an online one (nOAE): segment *i* is sealed with nonce ⟨N, i, d⟩, d = 1 only on the last segment; associated data goes with the first segment only. Its advantage is bounded by the AEAD's plus q/2^τ (Theorem 2). Truncation and reordering fail because the index and the last flag are inside the nonce. [S4]

**CHAIN** builds online AE from a misuse-resistant AEAD (SIV-type). `Crypto` offers none, so CHAIN is out under R5 (UNVERIFIED that no AES-GCM-SIV exists; not exhaustively listed). [S4]

**Verdict: adopt STREAM as the construction,** under this package's own header. It is a construction with a proof, not a format, and it is buildable from `AES.GCM` with caller-built 12-byte nonces.

## libsodium `crypto_secretstream_xchacha20poly1305`

HChaCha20 subkey, a 12-byte nonce of a 32-bit counter and an 8-byte inner nonce that is updated from each MAC, an encrypted tag byte per message (MESSAGE, PUSH, REKEY, FINAL), non-standard Poly1305 padding, so output is not RFC 8439 AEAD output. [S6, S7]

**Verdict: reference only.** Needs raw ChaCha20 block control, raw Poly1305 and HChaCha20; `Crypto` exposes only the `ChaChaPoly` AEAD [S9] (`Insecure.ChaCha20CTR` is in `CryptoExtras` [S8]). Fails R5 and R1. Its in-stream rekeying is unnecessary with a per-stream derived key.

## Platform and standards notes

- CryptoKit has no streaming interface (Apple DTS, 2023 [S11]; unconfirmed for 2026).
- NIST's SP 800-38D Rev. 1 pre-draft (2025) discusses the 2^32 random-nonce limit and wider-nonce approaches; no NIST guidance on segmented GCM was found [S12].

## Google Tink, the AWS Encryption SDK and Wycheproof

### Google Tink: AES-GCM-HKDF Streaming AEAD

**What it is** [T1, T2]: header = length byte (24 or 40) ‖ salt (16 or 32 bytes) ‖ 7-byte nonce prefix. Key = HKDF(hash, key, salt, info = associated data). Segment *i*: AES-GCM with nonce = prefix ‖ be32(i) ‖ last-flag, **empty AAD**. Segment 0 holds at most segSize − headerLen − 16 plaintext bytes and may be empty; later segments 1 to segSize − 16; all but the last full; at most 2^32 segments. Streaming keys are always RAW: no key ID; rotation by trying each enabled key [T3]. Tink's regular AEAD prefix (`0x01 ‖ 4-byte key ID`) "is not authenticated and cannot be relied on for security purposes" [T5]. Tink lists AES-GCM as "not robust nor key-committing" [T6]. Known-answer vectors in tink-java `AesGcmHkdfStreamingTestUtil.java` (HKDF-SHA1/256/512, 16- and 32-byte keys, segment sizes 64 to 128, empty and multi-segment) [T8]. AES-GCM-SIV in swift-crypto is in `CryptoExtras`, not `Crypto` [T7].

| Criterion | Finding |
|---|---|
| R1 | **Fails**: no algorithm ID, no key ID |
| R2 | Trial decryption across the keyset |
| R4 | Nothing to downgrade |
| R5 | Construction: **implementable** (`HKDF`, `AES.GCM.Nonce(data:)`, `AES.GCM.seal/open`) [T11, T12]. Library: fails (no Swift Tink; tink-objc minimally maintained, no streaming, Bazel/C++) [T9, T10] |
| Context binding | Yes, through HKDF info |
| Streaming | STREAM: reorder and truncation detected; random access per segment |
| Hash | SHA-1, SHA-256 or SHA-512; **not SHA-384** |

**Verdict: adopt the segment layer exactly; not the header or the library.**

### AWS Encryption SDK, message format v2 (committing suites)

**What it is** [T13-T18]: header with version `0x02`, a 2-byte algorithm ID, a 32-byte random message ID, the encryption context as length-prefixed AAD, encrypted data keys, frame length, a **32-byte key commitment**, and a header authentication tag. Suite `0x0478`: AES-256-GCM, HKDF-SHA512, commitment. Data key = HKDF-SHA512(salt = message ID, info = algorithm ID ‖ "DERIVEKEY"); commitment = HKDF-SHA512(salt = message ID, info = "COMMITKEY"), compared before any decryption. Frames carry a sequence number in the IV and in the AAD, and the final frame is marked. The default commitment policy refuses non-committing messages [T19].

| Criterion | Finding |
|---|---|
| R1 | Yes (algorithm ID); key identity through an envelope model that does not fit direct master keys |
| R2, R4 | Yes (multiple data-key envelopes; commitment policy refuses downgrade) |
| R5 | Data path implementable (`HKDF<SHA512>`, `AES.GCM`); KMS keyrings out of scope |
| Context binding | Yes, as authenticated (not secret) header data |
| Key commitment | **Yes**: the reference design for it |
| Test vectors | `awslabs/aws-encryption-sdk-test-vectors`, last pushed 2021; whether they include `0x0478` is UNVERIFIED [T20] |

**Verdict: reference only;** the model for key commitment if the owner wants it.

### Project Wycheproof

Present on `main` under `testvectors_v1/` [T21]: `hkdf_sha384_test.json` (83 tests: 80 valid, 3 invalid; fields `ikm`, `salt`, `info`, `size`, `okm`), `hkdf_sha256_test.json`, `hkdf_sha512_test.json`, `hmac_sha384_test.json`, `aes_gcm_test.json` (316 tests; 66 at a 96-bit IV with a 256-bit key), `chacha20_poly1305_test.json`, `aes_gcm_siv_test.json`. This settles the outside review's open point: SHA-384 has an independent vector source.

## Sources

- [S1] C2SP age specification: https://c2sp.org/age
- [S2] CCTV age vectors: https://github.com/C2SP/CCTV/tree/main/age
- [S3] AgeKit: https://github.com/jamesog/AgeKit
- [S4] Hoang, Reyhanitabar, Rogaway, Vizár, *Online Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance*: https://web.cs.ucdavis.edu/~rogaway/papers/oae.pdf (§6, Fig. 7, Thm 1; §7, Fig. 8, Thm 2)
- [S6] libsodium secretstream: https://doc.libsodium.org/secret-key_cryptography/secretstream
- [S7] libsodium source: https://github.com/jedisct1/libsodium/blob/master/src/libsodium/crypto_secretstream/xchacha20poly1305/secretstream_xchacha20poly1305.c
- [S8] swift-crypto `ChaCha20CTR` (CryptoExtras): https://github.com/apple/swift-crypto/blob/main/Sources/CryptoExtras/ChaCha20CTR/ChaCha20CTR.swift
- [S9] swift-crypto `ChaChaPoly`: https://github.com/apple/swift-crypto/blob/main/Sources/Crypto/AEADs/ChachaPoly/ChaChaPoly.swift
- [S10] swift-crypto Scrypt (CryptoExtras): https://github.com/apple/swift-crypto/tree/main/Sources/CryptoExtras/Key%20Derivation/Scrypt
- [S11] Apple Developer Forums: https://developer.apple.com/forums/thread/728817
- [S12] NIST SP 800-38D Rev. 1 pre-draft: https://csrc.nist.gov/pubs/sp/800/38/d/r1/iprd
- [T1] Tink, AES-GCM-HKDF streaming: https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming
- [T2] tink-java `AesGcmHkdfStreaming.java`: https://github.com/tink-crypto/tink-java/blob/main/src/main/java/com/google/crypto/tink/subtle/AesGcmHkdfStreaming.java
- [T3] tink-java `StreamingAeadWrapper.java`: https://github.com/tink-crypto/tink-java/blob/main/src/main/java/com/google/crypto/tink/streamingaead/StreamingAeadWrapper.java
- [T4] tink-java `OutputPrefixUtil.java`: https://github.com/tink-crypto/tink-java/blob/main/src/main/java/com/google/crypto/tink/internal/OutputPrefixUtil.java
- [T5] Tink wire format: https://developers.google.com/tink/wire-format
- [T6] Tink AEAD: https://developers.google.com/tink/aead
- [T7] swift-crypto CryptoExtras AES: https://github.com/apple/swift-crypto/tree/main/Sources/CryptoExtras/AES
- [T8] tink-java streaming test vectors: https://github.com/tink-crypto/tink-java/blob/main/src/main/java/com/google/crypto/tink/streamingaead/internal/testing/AesGcmHkdfStreamingTestUtil.java
- [T9] tink-objc: https://github.com/tink-crypto/tink-objc
- [T10] tink-objc `MODULE.bazel`: https://github.com/tink-crypto/tink-objc/blob/main/MODULE.bazel
- [T11] swift-crypto `Nonces.swift`: https://github.com/apple/swift-crypto/blob/main/Sources/Crypto/AEADs/Nonces.swift
- [T12] swift-crypto `HKDF.swift`: https://github.com/apple/swift-crypto/blob/main/Sources/Crypto/Key%20Derivation/HKDF.swift
- [T13] AWS ESDK message format: https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/message-format.html
- [T14] AWS ESDK algorithms: https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/algorithms-reference.html
- [T15] AWS ESDK spec, transitive requirements: https://github.com/awslabs/aws-encryption-sdk-specification/blob/master/framework/transitive-requirements.md
- [T16] AWS ESDK spec, decrypt: https://github.com/awslabs/aws-encryption-sdk-specification/blob/master/client-apis/decrypt.md
- [T17] AWS ESDK body AAD and IV: https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/body-aad-reference.html
- [T18] AWS ESDK spec, message body AAD: https://github.com/awslabs/aws-encryption-sdk-specification/blob/master/data-format/message-body-aad.md
- [T19] AWS ESDK commitment policy: https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/concepts.html#commitment-policy
- [T20] AWS ESDK test vectors: https://github.com/awslabs/aws-encryption-sdk-test-vectors
- [T21] Wycheproof: https://github.com/C2SP/wycheproof/tree/main/testvectors_v1
- Background on key commitment: https://eprint.iacr.org/2020/1153 ; https://www.usenix.org/conference/usenixsecurity22/presentation/albertini

#!/usr/bin/env python3
"""An independent implementation of the SwiftSealedStore format, version 1, from the design text.

Source of truth: project/plans/upcoming/SealedStore.md, sections 4.1 to 4.3 (revision 4, approved
2026-12-22). This file shares no code with the Swift package: it uses Python's `hmac` and `hashlib`
and the `cryptography` package (OpenSSL), where the package uses swift-crypto (CryptoKit or
BoringSSL). It writes `oracle_vectors.json` beside itself; the Swift tests compare the package's
output with it byte for byte.

Run:  python3 -I sealed_oracle.py   (from this directory; -I keeps the directory off sys.path)

Every value is computed here from fixed inputs; nothing in the JSON was copied from the package.
"""

import hashlib
import hmac
import json
import os
import struct
import sys

import cryptography
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"SEAL"
FORMAT = 0x01
ALGORITHM = 0x01
HEADER_LENGTH = 97
TAG_LENGTH = 16
KEY_ID_MESSAGE = b"SwiftSealedStore key id v1"
INFO_LABEL = b"SwiftSealedStore v1"


def key_id(master: bytes) -> bytes:
    """Section 4.2: HMAC-SHA-384(master, "SwiftSealedStore key id v1"), first 16 bytes."""
    return hmac.new(master, KEY_ID_MESSAGE, hashlib.sha384).digest()[:16]


def encode_context(namespace: str, purpose: str, subject) -> bytes:
    """Section 4.1: 0x01, len, namespace, len, purpose, then 0x00 or 0x01, len, subject."""
    ns, pu = namespace.encode(), purpose.encode()
    out = bytes([0x01, len(ns)]) + ns + bytes([len(pu)]) + pu
    if subject is None:
        return out + b"\x00"
    su = subject.encode()
    return out + bytes([0x01, len(su)]) + su


def header_prefix(master: bytes, segment_size: int, nonce_prefix: bytes) -> bytes:
    """Header bytes 0..<33: magic, format, algorithm, key ID, segment size, nonce prefix."""
    assert len(nonce_prefix) == 7
    return MAGIC + bytes([FORMAT, ALGORITHM]) + key_id(master) + struct.pack(">I", segment_size) + nonce_prefix


def derive(master: bytes, salt: bytes, prefix33: bytes, context: bytes) -> bytes:
    """Section 4.1: HKDF-SHA384, salt = the seal's salt, info = label || header[0..<33] || context, 64 bytes."""
    return HKDF(algorithm=hashes.SHA384(), length=64, salt=salt, info=INFO_LABEL + prefix33 + context).derive(master)


def split(plaintext: bytes, segment_size: int, header_length: int):
    """Section 4.3: segment 0 holds up to segmentSize - header - 16; later ones up to segmentSize - 16.
    Every segment but the last is full; an empty plaintext is one empty final segment."""
    first = segment_size - header_length - TAG_LENGTH
    later = segment_size - TAG_LENGTH
    chunks = [plaintext[:first]]
    rest = plaintext[first:]
    while rest:
        chunks.append(rest[:later])
        rest = rest[later:]
    return chunks


def seal_segments(plaintext: bytes, key: bytes, nonce_prefix: bytes, segment_size: int, header_length: int):
    """Tink's segment layer: nonce = prefix || be32(i) || last, no associated data."""
    chunks = split(plaintext, segment_size, header_length)
    aead = AESGCM(key)
    out = []
    for i, chunk in enumerate(chunks):
        last = 1 if i == len(chunks) - 1 else 0
        nonce = nonce_prefix + struct.pack(">I", i) + bytes([last])
        out.append(aead.encrypt(nonce, chunk, None))
    return out


def seal(master, namespace, purpose, subject, plaintext, salt, nonce_prefix, segment_size=65536):
    context = encode_context(namespace, purpose, subject)
    prefix33 = header_prefix(master, segment_size, nonce_prefix)
    okm = derive(master, salt, prefix33, context)
    header = prefix33 + salt + okm[32:64]
    assert len(header) == HEADER_LENGTH
    segments = seal_segments(plaintext, okm[:32], nonce_prefix, segment_size, HEADER_LENGTH)
    return okm, header + b"".join(segments)


def pattern(length: int) -> bytes:
    """Plaintext byte i is i mod 251 (a prime, so the pattern does not line up with segment sizes)."""
    return bytes(i % 251 for i in range(length))


def counting(start: int, length: int) -> bytes:
    return bytes((start + i) % 256 for i in range(length))


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    masters = [counting(0x00, 32), counting(0x40, 32), bytes(32), bytes([0xFF]) * 32]

    key_ids = [{"master": m.hex(), "keyID": key_id(m).hex()} for m in masters]

    contexts = []
    for ns, pu, su in [
        ("test", "ctx", None),
        ("test", "ctx", ""),
        ("swiftidentity", "totp-key", "alice@example.com"),
        ("a", "b", None),
        ("vaultmcp", "restricted-document", "notes/2026/plan.md"),
        ("x" * 64, "y" * 64, "z" * 128),
    ]:
        contexts.append({"namespace": ns, "purpose": pu, "subject": su, "encoded": encode_context(ns, pu, su).hex()})

    # The validation trace of section 10, with the revision 4 nonce prefix (7 bytes, A0..A6).
    salt = counting(0xC0, 32)
    nonce_prefix = counting(0xA0, 7)
    first_capacity = 65536 - HEADER_LENGTH - TAG_LENGTH  # 65423
    seals = []
    cases = [
        ("validation trace: hello", masters[0], "test", "ctx", None, b"hello"),
        ("empty plaintext", masters[0], "test", "ctx", None, b""),
        ("one byte, with subject", masters[1], "swiftidentity", "totp-key", "alice@example.com", b"\x2a"),
        ("segment 0 exactly full", masters[0], "test", "ctx", None, pattern(first_capacity)),
        ("segment 0 full plus one byte", masters[0], "test", "ctx", None, pattern(first_capacity + 1)),
        ("three segments, last partial", masters[1], "vaultmcp", "restricted-document", "a.md",
         pattern(first_capacity + 65520 + 1000)),
    ]
    for name, master, ns, pu, su, plaintext in cases:
        okm, blob = seal(master, ns, pu, su, plaintext, salt, nonce_prefix)
        entry = {
            "name": name, "master": master.hex(), "namespace": ns, "purpose": pu, "subject": su,
            "plaintextLength": len(plaintext),
            "plaintext": plaintext.hex() if len(plaintext) <= 64 else None,
            "plaintextPattern": None if len(plaintext) <= 64 else "i mod 251",
            "salt": salt.hex(), "noncePrefix": nonce_prefix.hex(), "segmentSize": 65536,
            "okm": okm.hex(), "blobLength": len(blob), "blobSHA384": hashlib.sha384(blob).hexdigest(),
            "blob": blob.hex() if len(blob) <= 512 else None,
        }
        seals.append(entry)

    document = {
        "generator": "Tests/SwiftSealedStoreTests/Fixtures/oracle/sealed_oracle.py",
        "python": sys.version.split()[0],
        "cryptography": cryptography.__version__,
        "spec": "project/plans/upcoming/SealedStore.md sections 4.1-4.3, revision 4",
        "keyIDs": key_ids,
        "contexts": contexts,
        "seals": seals,
    }
    with open(os.path.join(here, "oracle_vectors.json"), "w") as f:
        json.dump(document, f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Extracts Tink's AES-GCM-HKDF streaming vectors from tink-java's test utility source and checks
each one with an independent decryption (Python `cryptography`: HKDF, then AES-GCM per segment).

Source: tink-java, src/main/java/com/google/crypto/tink/streamingaead/internal/testing/
AesGcmHkdfStreamingTestUtil.java, at commit d226faed953637f803569e0e3e4e859d69a83eca
(last changed 2025-01-15), fetched 2026-12-22.

Run:  python3 -I extract_tink_vectors.py AesGcmHkdfStreamingTestUtil.java
Writes tink_streaming_vectors.json beside this script.
"""
import json, os, re, struct, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HASHES = {"SHA1": hashes.SHA1, "SHA256": hashes.SHA256, "SHA512": hashes.SHA512}

def hexes(body, name):
    m = re.search(name + r"\s*=\s*Hex\.decode\(\s*((?:\"[0-9a-f]*\"\s*\+?\s*)+)\)", body)
    return "".join(re.findall(r"\"([0-9a-f]*)\"", m.group(1))) if m else None

def parse(source):
    out = []
    for n, body in re.findall(r"createTestVector(\d+)\(\) throws GeneralSecurityException \{(.*?)\n  \}", source, re.S):
        v = {"tinkVector": int(n)}
        v["keySizeBytes"] = int(re.search(r"setKeySizeBytes\((\d+)\)", body).group(1))
        v["hkdfHash"] = re.search(r"HashType\.(\w+)", body).group(1)
        v["segmentSize"] = int(re.search(r"setCiphertextSegmentSizeBytes\((\d+)\)", body).group(1))
        v["derivedKeySizeBytes"] = int(re.search(r"setDerivedAesGcmKeySizeBytes\((\d+)\)", body).group(1))
        v["ikm"] = "".join(re.findall(r"\"([0-9a-f]+)\"", re.search(r"SecretBytes\.copyFrom\((.*?)InsecureSecretKeyAccess", body, re.S).group(1)))
        pm = re.search(r"plaintext\s*=\s*((?:\"[^\"]*\"\s*)+)\.getBytes", body)
        v["plaintext"] = "".join(re.findall(r"\"([^\"]*)\"", pm.group(1))).encode().hex() if pm else ""
        am = re.search(r"aad = \"(\w*)\"\.getBytes", body)
        if am: v["aad"] = am.group(1).encode().hex()
        elif "new byte[] {0, 1, 2, 3}" in body: v["aad"] = "00010203"
        else: v["aad"] = ""
        ct = hexes(body, "ciphertext")
        if ct is None:  # vector 0 is assembled from parts
            ct = "".join(hexes(body, p) for p in ["headerLength", "salt", "noncePrefix", "c0", "c1", "c2"])
        v["ciphertext"] = ct
        out.append(v)
    return out

def check(v):
    ct = bytes.fromhex(v["ciphertext"]); header_len = ct[0]
    salt = ct[1:1 + v["derivedKeySizeBytes"]]; prefix = ct[1 + v["derivedKeySizeBytes"]:header_len]
    assert len(prefix) == 7 and header_len == 1 + v["derivedKeySizeBytes"] + 7  # Tink: salt is as long as the derived key
    key = HKDF(algorithm=HASHES[v["hkdfHash"]](), length=v["derivedKeySizeBytes"], salt=salt,
               info=bytes.fromhex(v["aad"])).derive(bytes.fromhex(v["ikm"]))
    body = ct[header_len:]; seg = v["segmentSize"]; pt = b""; i = 0
    while body:
        cap = seg - header_len if i == 0 else seg
        piece, body = body[:cap], body[cap:]
        nonce = prefix + struct.pack(">I", i) + bytes([1 if not body else 0])
        pt += AESGCM(key).decrypt(nonce, piece, None); i += 1
    assert pt == bytes.fromhex(v["plaintext"]), v["tinkVector"]
    v.update(derivedKey=key.hex(), headerLength=header_len, noncePrefix=prefix.hex(), segments=i)

vectors = parse(open(sys.argv[1]).read())
assert len(vectors) == 8, len(vectors)
for v in vectors: check(v)
doc = {"source": "tink-java AesGcmHkdfStreamingTestUtil.java @ d226faed953637f803569e0e3e4e859d69a83eca",
       "checkedWith": "Python cryptography: HKDF then per-segment AES-GCM, nonce = prefix || be32(i) || last, no AAD",
       "vectors": vectors}
json.dump(doc, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "tink_streaming_vectors.json"), "w"), indent=1)
for v in vectors: print(v["tinkVector"], v["hkdfHash"], v["segmentSize"], "segments", v["segments"], "pt", len(v["plaintext"]) // 2)

#!/usr/bin/env python3
"""Adds each legacy blob's plaintext, recovered independently with Python's `cryptography`.

Reads the generator's JSON on stdin (nonce 12 || ciphertext || tag 16, no AAD, under the case's
key) and writes Tests/SwiftSealedStoreTests/Fixtures/legacy/legacy_fixtures.json.

Run from this directory:
    swift run LegacyFixtures | python3 -I add_plaintexts.py "<provenance line>"
"""
import json
import os
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

doc = json.load(sys.stdin)
for case in doc["cases"]:
    blob = bytes.fromhex(case["blob"])
    case["plaintext"] = AESGCM(bytes.fromhex(case["key"])).decrypt(blob[:12], blob[12:], None).hex()
doc["generatedWith"] = sys.argv[1]
here = os.path.dirname(os.path.abspath(__file__))
out = os.path.join(here, "..", "..", "Tests", "SwiftSealedStoreTests", "Fixtures", "legacy", "legacy_fixtures.json")
os.makedirs(os.path.dirname(out), exist_ok=True)
with open(out, "w") as f:
    json.dump(doc, f, indent=1, sort_keys=True)
    f.write("\n")
for case in doc["cases"]:
    print(case["consumer"], len(case["blob"]) // 2, "bytes:", bytes.fromhex(case["plaintext"])[:60])

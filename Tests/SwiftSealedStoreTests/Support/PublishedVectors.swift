import Foundation

/// Loads a fixture file from the test bundle's `Fixtures` directory.
enum FixtureFile {
    struct Missing: Error {}

    static func decode<T: Decodable>(_ type: T.Type, at relativePath: String) throws -> T {
        guard let base = Bundle.module.resourceURL else { throw Missing() }
        return try JSONDecoder().decode(type, from: Data(contentsOf: base.appendingPathComponent("Fixtures/" + relativePath)))
    }
}

/// Wycheproof's file shape, the fields these tests use (C2SP/wycheproof, testvectors_v1, commit
/// cb2308fa39a7451e03405ef4796d62dc9924d82d, fetched 2026-12-22).
struct WycheproofAESGCM: Decodable {
    struct Group: Decodable {
        let keySize: Int
        let ivSize: Int
        let tests: [Case]
    }

    struct Case: Decodable {
        let tcId: Int
        let key: String
        let iv: String
        let aad: String
        let msg: String
        let ct: String
        let tag: String
        let result: String
    }

    let testGroups: [Group]
}

struct WycheproofHKDF: Decodable {
    struct Group: Decodable {
        let tests: [Case]
    }

    struct Case: Decodable {
        let tcId: Int
        let ikm: String
        let salt: String
        let info: String
        let size: Int
        let okm: String
        let result: String
    }

    let numberOfTests: Int
    let testGroups: [Group]
}

/// Tink's AES-GCM-HKDF streaming vectors, extracted and independently decrypted by
/// `Fixtures/tink/extract_tink_vectors.py`.
struct TinkStreamingVectors: Decodable {
    struct Vector: Decodable {
        let tinkVector: Int
        let segmentSize: Int
        let plaintext: String
        let ciphertext: String
        let derivedKey: String
        let headerLength: Int
        let noncePrefix: String
        let segments: Int
    }

    let source: String
    let vectors: [Vector]
}

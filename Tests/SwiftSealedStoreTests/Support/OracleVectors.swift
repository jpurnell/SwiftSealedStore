import Foundation
import Testing

/// Hex for test fixtures: written by hand or by the oracle, never by the package under test.
enum Hex {
    struct Malformed: Error, CustomStringConvertible {
        let text: String
        var description: String { "malformed hex: \(text.prefix(32))" }
    }

    static func data(_ text: String) throws -> Data {
        let clean = text.filter { !$0.isWhitespace }
        guard clean.count.isMultiple(of: 2) else { throw Malformed(text: text) }
        var out = Data(capacity: clean.count / 2)
        var index = clean.startIndex
        while index < clean.endIndex {
            let next = clean.index(index, offsetBy: 2)
            guard let byte = UInt8(clean[index..<next], radix: 16) else { throw Malformed(text: text) }
            out.append(byte)
            index = next
        }
        return out
    }

    static func string(_ data: Data) -> String {
        data.map { byte in
            let digits = String(byte, radix: 16)
            return digits.count == 1 ? "0" + digits : digits
        }.joined()
    }
}

/// The vectors `Fixtures/oracle/sealed_oracle.py` computes from the design text with Python's
/// `hmac`/`hashlib` and the `cryptography` package (OpenSSL): an implementation that shares no code
/// with this package. See `Fixtures/README.md` for how they were made and how to remake them.
struct OracleVectors: Decodable {
    struct KeyIDCase: Decodable {
        let master: String
        let keyID: String
    }

    struct ContextCase: Decodable {
        let namespace: String
        let purpose: String
        let subject: String?
        let encoded: String
    }

    struct SealCase: Decodable {
        let name: String
        let master: String
        let namespace: String
        let purpose: String
        let subject: String?
        let plaintextLength: Int
        let plaintext: String?
        let plaintextPattern: String?
        let salt: String
        let noncePrefix: String
        let segmentSize: Int
        let okm: String
        let blobLength: Int
        let blobSHA384: String
        let blob: String?

        /// The plaintext, from its hex or from the documented pattern (byte i is i mod 251).
        func plaintextData() throws -> Data {
            if let plaintext { return try Hex.data(plaintext) }
            return Data((0..<plaintextLength).map { UInt8($0 % 251) })
        }
    }

    let generator: String
    let python: String
    let cryptography: String
    let keyIDs: [KeyIDCase]
    let contexts: [ContextCase]
    let seals: [SealCase]

    struct Missing: Error {}

    static func load() throws -> OracleVectors {
        guard let base = Bundle.module.resourceURL else { throw Missing() }
        let url = base.appendingPathComponent("Fixtures/oracle/oracle_vectors.json")
        return try JSONDecoder().decode(OracleVectors.self, from: Data(contentsOf: url))
    }
}

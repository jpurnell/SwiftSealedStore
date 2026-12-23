import Crypto
import Foundation
import InboxKit
import MCPClient
import SwiftOAuthClient

// Seals fixed plaintexts with each consumer's real code and prints the blobs and keys as JSON.
// The expected plaintexts are added afterwards by add_plaintexts.py, which decrypts each blob with
// Python's `cryptography`, so they do not come from swift-crypto or from SwiftSealedStore.

func hex(_ data: Data) -> String {
    data.map { byte in
        let digits = String(byte, radix: 16)
        return digits.count == 1 ? "0" + digits : digits
    }.joined()
}

let key256 = SymmetricKey(data: Data((0..<32).map { UInt8(0x10 + $0) }))
let key128 = SymmetricKey(data: Data((0..<16).map { UInt8(0x60 + $0) }))
let keyBytes256 = Data((0..<32).map { UInt8(0x10 + $0) })
let keyBytes128 = Data((0..<16).map { UInt8(0x60 + $0) })
let directory = FileManager.default.temporaryDirectory.appendingPathComponent("legacy-fixtures-\(UUID().uuidString)")
try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: directory) }

var cases: [[String: String]] = []

// 1. SwiftPushInbox AESGCMSealer (its HistorySealer conformance): a value.
let sealer = AESGCMSealer(key: { key256 })
cases.append(["consumer": "SwiftPushInbox AESGCMSealer", "key": hex(keyBytes256),
              "blob": hex(try sealer.seal(Data(#"{"title":"Build finished","unread":true}"#.utf8)))])

// 2. swift-oauth EncryptedFileClientStorage: a whole file, with a 256-bit and with a 128-bit key.
let credentialJSON = Data(#"{"accessToken":"at-123","refreshToken":"rt-456","accessExpiry":800000000,"rotatedAt":790000000,"tokenType":"Bearer"}"#.utf8)
let credential = try JSONDecoder().decode(StoredCredential.self, from: credentialJSON)
for (name, key, bytes) in [("256", key256, keyBytes256), ("128", key128, keyBytes128)] {
    let url = directory.appendingPathComponent("oauth-\(name).sealed")
    let storage = try EncryptedFileClientStorage(url: url, key: key)
    try await storage.store(credential, for: ConnectionID(tenant: "t1", provider: "example"))
    cases.append(["consumer": "swift-oauth EncryptedFileClientStorage (\(name)-bit key)", "key": hex(bytes),
                  "blob": hex(try Data(contentsOf: url))])
}

// 3. SwiftMCPClient EncryptedFileRegistrationStore: a whole file.
let registrationJSON = Data(#"{"client_id":"client-789","client_name":"Fixture"}"#.utf8)
let registration = try JSONDecoder().decode(ClientRegistrationResponse.self, from: registrationJSON)
let registrationURL = directory.appendingPathComponent("registrations.sealed")
let registrations = try EncryptedFileRegistrationStore(url: registrationURL, key: key256)
try await registrations.store(registration, for: ConnectionID(tenant: "t1", provider: "example"))
cases.append(["consumer": "SwiftMCPClient EncryptedFileRegistrationStore", "key": hex(keyBytes256),
              "blob": hex(try Data(contentsOf: registrationURL))])

let output = try JSONSerialization.data(withJSONObject: ["cases": cases], options: [.prettyPrinted, .sortedKeys])
FileHandle.standardOutput.write(output)

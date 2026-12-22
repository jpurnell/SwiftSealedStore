import Crypto
import Foundation
import SwiftSecureFileStore
import Testing
@testable import SwiftSealedStore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// Slice 5 of revision 4: sealed files, whole and streamed, through SwiftSecureFileStore 1.2.0.
// One format: a streamed file is byte-for-byte the sealed value of its plaintext (design 4.3).

struct FileFixture {
    let master = SymmetricKey(data: Data((0..<32).map { UInt8($0) }))
    let salt = Data((0..<32).map { UInt8(0xC0 + $0) })
    let prefix = Data([0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6])

    func ring() throws -> SealingKeyRing { try SealingKeyRing(active: master) }
    func context() throws -> SealingContext { try SealingContext(namespace: "vaultmcp", purpose: "restricted-document", subject: "notes/a.md") }
    func plaintext(_ count: Int) -> Data { Data((0..<count).map { UInt8($0 % 251) }) }
}

@Suite("SealedFile: whole files")
struct SealedFileWholeTests {
    let fixture = FileFixture()

    @Test("Write then read round-trips, the file is 0600, and a missing file with no anchor reads as nil")
    func roundTrip() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc.sealed"
        #expect(try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring()) == nil)
        try SealedFile.write(Data("first".utf8), to: path, context: try fixture.context(), keys: try fixture.ring())
        try SealedFile.write(Data("second".utf8), to: path, context: try fixture.context(), keys: try fixture.ring())
        let opened = try #require(try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring()))
        #expect(opened.plaintext == Data("second".utf8))
        #expect(TestDirectory.mode(of: path) == 0o600)
        // What is on disk is a sealed blob, not the plaintext.
        let disk = try TestDirectory.bytes(path)
        #expect(disk.count == 97 + 6 + 16)
        #expect(try SealedHeader.peek(disk).keyID == (try fixture.ring()).activeID)
    }

    @Test("The file layer's refusals come through: a 0644 file is refused, and past maxSize is tooLarge")
    func fileLayerRefusals() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc.sealed"
        try SealedFile.write(fixture.plaintext(1000), to: path, context: try fixture.context(), keys: try fixture.ring())
        #expect(throws: SealedStoreError.tooLarge) {
            _ = try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring(), maxSize: 500)
        }
        #expect(chmod(path, 0o644) == 0)
        #expect(throws: SealedStoreError.fileStore(.permissive(path))) {
            _ = try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring())
        }
    }

    @Test("A file sealed for one context does not open as another")
    func contextBinding() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc.sealed"
        try SealedFile.write(Data("x".utf8), to: path, context: try fixture.context(), keys: try fixture.ring())
        let other = try SealingContext(namespace: "vaultmcp", purpose: "restricted-document", subject: "notes/b.md")
        #expect(throws: SealedStoreError.authenticationFailed) { _ = try SealedFile.read(path, context: other, keys: try fixture.ring()) }
    }

    @Test("Remove deletes the file, then a read is nil; removing again is harmless")
    func remove() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc.sealed"
        try SealedFile.write(Data("x".utf8), to: path, context: try fixture.context(), keys: try fixture.ring())
        try SealedFile.remove(path, context: try fixture.context())
        #expect(!FileManager.default.fileExists(atPath: path))
        #expect(try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring()) == nil)
        try SealedFile.remove(path, context: try fixture.context())
    }

    @Test("Two writers taking turns under one FileStoreLock leave a file that opens to one of their values")
    func writersUnderLock() async throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc.sealed"
        let lockPath = dir + "/doc.lock"
        let ring = try fixture.ring()
        let context = try fixture.context()
        try await withThrowingTaskGroup(of: Void.self) { group in
            for writer in 0..<2 {
                group.addTask {
                    for round in 0..<10 {
                        let lock = try FileStoreLock(path: lockPath, timeout: .seconds(10))
                        defer { lock.release() }
                        try SealedFile.write(Data("writer \(writer) round \(round)".utf8), to: path, context: context, keys: ring)
                    }
                }
            }
            try await group.waitForAll()
        }
        let opened = try #require(try SealedFile.read(path, context: context, keys: ring))
        #expect(["writer 0 round 9", "writer 1 round 9"].contains(String(decoding: opened.plaintext, as: UTF8.self)))
    }
}

@Suite("SealedFile: streams")
struct SealedFileStreamTests {
    let fixture = FileFixture()

    func streamed(_ plaintext: Data, chunk: Int, to path: String) throws {
        let writer = try SealedFile.writeStream(
            to: path, context: try fixture.context(), keys: try fixture.ring(), anchor: nil, salt: fixture.salt, noncePrefix: fixture.prefix
        )
        var offset = 0
        while offset < plaintext.count {
            let end = min(offset + chunk, plaintext.count)
            try writer.write(plaintext.subdata(in: offset..<end))
            offset = end
        }
        try writer.finish()
    }

    func readAll(_ path: String) throws -> Data? {
        guard let reader = try SealedFile.readStream(path, context: try fixture.context(), keys: try fixture.ring()) else { return nil }
        var out = Data()
        while let segment = try reader.next() { out.append(segment) }
        return out
    }

    @Test(
        "A streamed file is byte for byte the sealed value of its plaintext, whatever the chunk sizes",
        arguments: [0, 1, 65_423, 65_424, 65_423 + 65_520 * 2 + 7]
    )
    func streamEqualsValue(length: Int) throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let plaintext = fixture.plaintext(length)
        let expected = try SealedValue.seal(plaintext, context: try fixture.context(), keys: try fixture.ring(), salt: fixture.salt, noncePrefix: fixture.prefix)
        for chunk in [1, 7, 65_423, 65_536, 200_000] where length <= 70_000 || chunk >= 7 {
            let path = dir + "/s-\(chunk)"
            try streamed(plaintext, chunk: chunk, to: path)
            #expect(try TestDirectory.bytes(path) == expected, "length \(length), chunk \(chunk)")
            #expect(try readAll(path) == plaintext, "length \(length), chunk \(chunk)")
        }
    }

    @Test("readStream opens a whole-file write and read opens a streamed write: one format")
    func oneFormat() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let plaintext = fixture.plaintext(150_000)
        try SealedFile.write(plaintext, to: dir + "/whole", context: try fixture.context(), keys: try fixture.ring())
        #expect(try readAll(dir + "/whole") == plaintext)
        try streamed(plaintext, chunk: 4096, to: dir + "/stream")
        #expect(try SealedFile.read(dir + "/stream", context: try fixture.context(), keys: try fixture.ring())?.plaintext == plaintext)
    }

    @Test("Segments are released one at a time, each only after it authenticates: a bad third segment yields the first two, then fails")
    func releasesOnlyAuthenticated() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc"
        let plaintext = fixture.plaintext(65_423 + 65_520 * 2 + 100)  // four segments
        try streamed(plaintext, chunk: 10_000, to: path)
        var disk = try TestDirectory.bytes(path)
        disk[65_536 * 2 + 50] ^= 0x01  // inside segment 2
        try TestDirectory.plant(disk, at: path)
        let reader = try #require(try SealedFile.readStream(path, context: try fixture.context(), keys: try fixture.ring()))
        #expect(try reader.next() == plaintext.prefix(65_423))
        #expect(try reader.next() == plaintext.subdata(in: 65_423..<(65_423 + 65_520)))
        #expect(throws: SealedStoreError.authenticationFailed) { _ = try reader.next() }
        #expect(throws: SealedStoreError.authenticationFailed, "a failed reader stays failed") { _ = try reader.next() }
    }

    @Test("A streamed file cut at a segment boundary or mid-segment fails before it reports the end")
    func truncated() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc"
        let plaintext = fixture.plaintext(65_423 + 65_520 + 100)  // three segments
        try streamed(plaintext, chunk: 65_536, to: path)
        let whole = try TestDirectory.bytes(path)
        for cut in [65_536, 65_536 * 2, 65_536 * 2 + 50, whole.count - 1] {
            try TestDirectory.plant(whole.prefix(cut), at: path)
            let reader = try #require(try SealedFile.readStream(path, context: try fixture.context(), keys: try fixture.ring()))
            #expect(throws: SealedStoreError.authenticationFailed, "cut at \(cut)") {
                while try reader.next() != nil {}
            }
        }
        for cut in [0, 50, 112] {
            try TestDirectory.plant(whole.prefix(cut), at: path)
            #expect(throws: SealedStoreError.unsupportedFormat, "cut at \(cut)") {
                _ = try SealedFile.readStream(path, context: try fixture.context(), keys: try fixture.ring())
            }
        }
    }

    @Test("A wrong key, context or commitment is refused at readStream, before any segment")
    func refusedAtOpen() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc"
        try streamed(fixture.plaintext(1000), chunk: 100, to: path)
        let other = try SealingContext(namespace: "vaultmcp", purpose: "restricted-document", subject: "other.md")
        #expect(throws: SealedStoreError.authenticationFailed) { _ = try SealedFile.readStream(path, context: other, keys: try fixture.ring()) }
        var disk = try TestDirectory.bytes(path)
        disk[70] ^= 0x01
        try TestDirectory.plant(disk, at: path)
        #expect(throws: SealedStoreError.authenticationFailed) { _ = try SealedFile.readStream(path, context: try fixture.context(), keys: try fixture.ring()) }
    }

    @Test("The target is unchanged until finish; a writer dropped without finish leaves the target and no temporary file")
    func atomicStream() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc"
        try SealedFile.write(Data("old".utf8), to: path, context: try fixture.context(), keys: try fixture.ring())
        do {
            let writer = try SealedFile.writeStream(to: path, context: try fixture.context(), keys: try fixture.ring())
            try writer.write(fixture.plaintext(200_000))
            #expect(try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring())?.plaintext == Data("old".utf8))
        }
        #expect(try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring())?.plaintext == Data("old".utf8))
        #expect(try FileManager.default.contentsOfDirectory(atPath: dir) == ["doc"])
    }

    @Test("write and finish after finish are refused")
    func useAfterFinish() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc"
        let writer = try SealedFile.writeStream(to: path, context: try fixture.context(), keys: try fixture.ring())
        try writer.write(Data("x".utf8))
        try writer.finish()
        #expect(throws: SealedStoreError.fileStore(.writeFailed(path))) { try writer.write(Data("y".utf8)) }
        #expect(throws: SealedStoreError.fileStore(.writeFailed(path))) { try writer.finish() }
    }

    @Test("A 20 MiB stream, past the whole-file read's 16 MiB default, streams through; the whole-file read refuses it")
    func pastTheCap() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/large"
        let total = 20 * 1024 * 1024
        let writer = try SealedFile.writeStream(to: path, context: try fixture.context(), keys: try fixture.ring())
        let chunk = Data(repeating: 0x5A, count: 1 << 20)
        for _ in 0..<20 { try writer.write(chunk) }
        try writer.finish()
        #expect(throws: SealedStoreError.tooLarge) { _ = try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring()) }
        let reader = try #require(try SealedFile.readStream(path, context: try fixture.context(), keys: try fixture.ring()))
        var count = 0
        var largest = 0
        while let segment = try reader.next() {
            #expect(segment.allSatisfy { $0 == 0x5A })
            count += segment.count
            largest = max(largest, segment.count)
        }
        #expect(count == total)
        #expect(largest <= 65_520, "the reader hands out one segment at a time")
    }

    @Test("A missing file with no anchor gives no reader")
    func missingStream() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        #expect(try SealedFile.readStream(dir + "/absent", context: try fixture.context(), keys: try fixture.ring()) == nil)
    }
}

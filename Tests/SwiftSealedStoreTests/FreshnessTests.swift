import Crypto
import Foundation
import Testing
@testable import SwiftSealedStore

// Slice 6 of revision 4: freshness anchors and SealedManifest (design 4.4). Each test names the
// rollback it plays out and compares the anchored read with the same read without an anchor, which
// accepts the rolled-back file: that difference is the feature.

@Suite("Freshness anchors")
struct FreshnessAnchorTests {
    let fixture = FileFixture()

    @Test("A write records pending then current; a read of the current file passes")
    func writeProtocol() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc"
        let anchor = InMemoryAnchor()
        try SealedFile.write(Data("v1".utf8), to: path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        #expect(anchor.writes == ["willReplace", "didReplace"])
        let opened = try #require(try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor))
        #expect(opened.plaintext == Data("v1".utf8))
        #expect(anchor.stored(try fixture.context()) == AnchorState(current: opened.sealID, pending: nil))
    }

    @Test("An older genuine file put back is staleFile with the anchor, and opens without it")
    func rollback() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc"
        let anchor = InMemoryAnchor()
        try SealedFile.write(Data("balance 100".utf8), to: path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        let old = try TestDirectory.bytes(path)
        try SealedFile.write(Data("balance 0".utf8), to: path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        try TestDirectory.plant(old, at: path)
        #expect(throws: SealedStoreError.staleFile) {
            _ = try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        }
        #expect(throws: SealedStoreError.staleFile) {
            _ = try SealedFile.readStream(path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        }
        // The same rollback without an anchor is accepted: the file is genuine.
        let unanchored = try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring())
        #expect(unanchored?.plaintext == Data("balance 100".utf8))
    }

    @Test("A crash after the file is replaced but before didReplace still reads: the pending seal ID matches")
    func crashBetweenReplaceAndDidReplace() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc"
        let anchor = InMemoryAnchor()
        try SealedFile.write(Data("v1".utf8), to: path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        // Play out the write by hand, stopping before didReplace.
        let blob = try SealedValue.seal(Data("v2".utf8), context: try fixture.context(), keys: try fixture.ring())
        let next = try SealedHeaderFields.parse(blob, policy: .aes256GCM).sealID
        try anchor.willReplace(try fixture.context(), with: next)
        try TestDirectory.plant(blob, at: path)
        let opened = try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        #expect(opened?.plaintext == Data("v2".utf8))
    }

    @Test("A crash before the file is replaced still reads the old file: current matches")
    func crashBeforeReplace() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc"
        let anchor = InMemoryAnchor()
        try SealedFile.write(Data("v1".utf8), to: path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        try anchor.willReplace(try fixture.context(), with: try SealID(rawValue: Data(repeating: 0x77, count: 32)))
        let opened = try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        #expect(opened?.plaintext == Data("v1".utf8))
    }

    @Test("An anchored file that has been deleted is missingFile, for read and for readStream")
    func deletion() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc"
        let anchor = InMemoryAnchor()
        try SealedFile.write(Data("v1".utf8), to: path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        try FileManager.default.removeItem(atPath: path)
        #expect(throws: SealedStoreError.missingFile) {
            _ = try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        }
        #expect(throws: SealedStoreError.missingFile) {
            _ = try SealedFile.readStream(path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        }
        // Without the anchor, a deleted file reads as never written.
        #expect(try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring()) == nil)
    }

    @Test("SealedFile.remove clears the anchor, so a later read is nil rather than missingFile")
    func removeClearsAnchor() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc"
        let anchor = InMemoryAnchor()
        try SealedFile.write(Data("v1".utf8), to: path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        try SealedFile.remove(path, context: try fixture.context(), anchor: anchor)
        #expect(anchor.stored(try fixture.context()) == nil)
        #expect(try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor) == nil)
    }

    @Test("A file the anchor has never recorded is staleFile: it was not written through the anchor")
    func unrecordedFile() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc"
        try SealedFile.write(Data("v1".utf8), to: path, context: try fixture.context(), keys: try fixture.ring())
        #expect(throws: SealedStoreError.staleFile) {
            _ = try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring(), anchor: InMemoryAnchor())
        }
    }

    @Test("An anchor whose store fails gives anchorFailed and no plaintext; a failed willReplace leaves the file untouched")
    func failingAnchor() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc"
        try SealedFile.write(Data("v1".utf8), to: path, context: try fixture.context(), keys: try fixture.ring())
        let before = try TestDirectory.bytes(path)
        #expect(throws: SealedStoreError.anchorFailed) {
            _ = try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring(), anchor: FailingAnchor())
        }
        #expect(throws: SealedStoreError.anchorFailed) {
            try SealedFile.write(Data("v2".utf8), to: path, context: try fixture.context(), keys: try fixture.ring(), anchor: FailingAnchor())
        }
        #expect(try TestDirectory.bytes(path) == before)
    }

    @Test("A streamed write records the anchor too, and its seal ID is the one read back")
    func streamedWriteAnchored() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let path = dir + "/doc"
        let anchor = InMemoryAnchor()
        let writer = try SealedFile.writeStream(to: path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor)
        try writer.write(fixture.plaintext(100_000))
        try writer.finish()
        #expect(anchor.writes == ["willReplace", "didReplace"])
        let opened = try #require(try SealedFile.read(path, context: try fixture.context(), keys: try fixture.ring(), anchor: anchor))
        #expect(anchor.stored(try fixture.context())?.current == opened.sealID)
    }
}

@Suite("SealedManifest: many files under one root anchor")
struct SealedManifestTests {
    let fixture = FileFixture()

    func manifestContext() throws -> SealingContext { try SealingContext(namespace: "vaultmcp", purpose: "manifest") }
    func document(_ name: String) throws -> SealingContext {
        try SealingContext(namespace: "vaultmcp", purpose: "restricted-document", subject: name)
    }

    @Test("Documents anchored through a manifest read back; each document write is two manifest writes")
    func basic() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let root = InMemoryAnchor()
        let manifest = try SealedManifest(path: dir + "/manifest", context: try manifestContext(), keys: try fixture.ring(), root: root)
        for name in ["a.md", "b.md", "c.md"] {
            try SealedFile.write(Data(name.utf8), to: dir + "/" + name, context: try document(name), keys: try fixture.ring(), anchor: manifest)
        }
        #expect(root.writes.count == 3 * 2 * 2, "two manifest writes per document, each a willReplace and a didReplace on the root")
        for name in ["a.md", "b.md", "c.md"] {
            let opened = try SealedFile.read(dir + "/" + name, context: try document(name), keys: try fixture.ring(), anchor: manifest)
            #expect(opened?.plaintext == Data(name.utf8))
        }
        #expect(TestDirectory.mode(of: dir + "/manifest") == 0o600)
    }

    @Test("A rolled-back document is staleFile through the manifest")
    func documentRollback() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let manifest = try SealedManifest(path: dir + "/manifest", context: try manifestContext(), keys: try fixture.ring(), root: InMemoryAnchor())
        let path = dir + "/a.md"
        try SealedFile.write(Data("v1".utf8), to: path, context: try document("a.md"), keys: try fixture.ring(), anchor: manifest)
        let old = try TestDirectory.bytes(path)
        try SealedFile.write(Data("v2".utf8), to: path, context: try document("a.md"), keys: try fixture.ring(), anchor: manifest)
        try TestDirectory.plant(old, at: path)
        #expect(throws: SealedStoreError.staleFile) {
            _ = try SealedFile.read(path, context: try document("a.md"), keys: try fixture.ring(), anchor: manifest)
        }
    }

    @Test("Rolling back the manifest and a document together is caught by the root anchor")
    func manifestRollback() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let manifest = try SealedManifest(path: dir + "/manifest", context: try manifestContext(), keys: try fixture.ring(), root: InMemoryAnchor())
        let path = dir + "/a.md"
        try SealedFile.write(Data("v1".utf8), to: path, context: try document("a.md"), keys: try fixture.ring(), anchor: manifest)
        let oldDocument = try TestDirectory.bytes(path)
        let oldManifest = try TestDirectory.bytes(dir + "/manifest")
        try SealedFile.write(Data("v2".utf8), to: path, context: try document("a.md"), keys: try fixture.ring(), anchor: manifest)
        try TestDirectory.plant(oldDocument, at: path)
        try TestDirectory.plant(oldManifest, at: dir + "/manifest")
        #expect(throws: SealedStoreError.staleFile) {
            _ = try SealedFile.read(path, context: try document("a.md"), keys: try fixture.ring(), anchor: manifest)
        }
    }

    @Test("A crash between the document replace and the manifest's didReplace still reads")
    func crashMidWrite() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let manifest = try SealedManifest(path: dir + "/manifest", context: try manifestContext(), keys: try fixture.ring(), root: InMemoryAnchor())
        let path = dir + "/a.md"
        try SealedFile.write(Data("v1".utf8), to: path, context: try document("a.md"), keys: try fixture.ring(), anchor: manifest)
        let blob = try SealedValue.seal(Data("v2".utf8), context: try document("a.md"), keys: try fixture.ring())
        try manifest.willReplace(try document("a.md"), with: try SealedHeaderFields.parse(blob, policy: .aes256GCM).sealID)
        try TestDirectory.plant(blob, at: path)
        let opened = try SealedFile.read(path, context: try document("a.md"), keys: try fixture.ring(), anchor: manifest)
        #expect(opened?.plaintext == Data("v2".utf8))
    }

    @Test("Removing a document removes its manifest entry; the manifest on disk holds no document name in clear")
    func removeAndPrivacy() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let manifest = try SealedManifest(path: dir + "/manifest", context: try manifestContext(), keys: try fixture.ring(), root: InMemoryAnchor())
        try SealedFile.write(Data("x".utf8), to: dir + "/secret-plan.md", context: try document("secret-plan.md"), keys: try fixture.ring(), anchor: manifest)
        let disk = try TestDirectory.bytes(dir + "/manifest")
        #expect(disk.range(of: Data("secret-plan".utf8)) == nil)
        try SealedFile.remove(dir + "/secret-plan.md", context: try document("secret-plan.md"), anchor: manifest)
        #expect(try manifest.state(for: try document("secret-plan.md")) == nil)
    }

    @Test("Two documents with the same subject under different purposes have separate entries")
    func entriesKeyedByWholeContext() throws {
        let dir = try TestDirectory.make()
        defer { TestDirectory.remove(dir) }
        let manifest = try SealedManifest(path: dir + "/manifest", context: try manifestContext(), keys: try fixture.ring(), root: InMemoryAnchor())
        let draft = try SealingContext(namespace: "vaultmcp", purpose: "draft", subject: "a.md")
        try SealedFile.write(Data("doc".utf8), to: dir + "/doc", context: try document("a.md"), keys: try fixture.ring(), anchor: manifest)
        try SealedFile.write(Data("draft".utf8), to: dir + "/draft", context: draft, keys: try fixture.ring(), anchor: manifest)
        #expect(try SealedFile.read(dir + "/doc", context: try document("a.md"), keys: try fixture.ring(), anchor: manifest)?.plaintext == Data("doc".utf8))
        #expect(try SealedFile.read(dir + "/draft", context: draft, keys: try fixture.ring(), anchor: manifest)?.plaintext == Data("draft".utf8))
    }
}

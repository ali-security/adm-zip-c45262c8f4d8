"use strict";

const { expect } = require("chai");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");
const Utils = require("../util/utils");

// Regression test for CVE-2026-76845 (GHSA-vwc7-r8mq-g2x9):
// sanitize() only proves that the textual entry path stays under the extraction
// root. When a path component already exists on disk as a symlink pointing
// outside the root, extractAllTo / extractAllToAsync / extractEntryTo followed
// it and wrote (and chmod-ed) the entry outside the root, without any ".."
// traversal in the archive.

const isWin = process.platform === "win32";
// Directory junctions need no extra privileges on Windows and are reported as
// symbolic links by lstat, so they exercise the same code path as POSIX dir links.
const DIR_LINK = isWin ? "junction" : "dir";

function trySymlink(target, path, type) {
    try {
        fs.symlinkSync(target, path, type);
        return true;
    } catch (e) {
        // e.g. Windows without the privilege to create file symlinks
        return false;
    }
}

function makeZip(entries) {
    const zip = new Zip();
    entries.forEach((e) => zip.addFile(e.name, e.content === undefined ? null : Buffer.from(e.content)));
    return new Zip(zip.toBuffer());
}

describe("symlink attack - CVE-2026-76845", function () {
    this.timeout(20000);

    let base;
    let root;
    let outside;

    beforeEach(() => {
        base = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-symlink-"));
        root = pth.join(base, "extract");
        outside = pth.join(base, "outside");
        fs.mkdirSync(root);
        fs.mkdirSync(outside);
    });
    afterEach((done) => rimraf(base, done));

    const PWNED = "attacker controlled";
    const outsideEntries = () => fs.readdirSync(outside).sort();

    describe("extractAllTo()", () => {
        it("refuses to write a file through a symlinked directory inside the target", function () {
            if (!trySymlink(outside, pth.join(root, "evil"), DIR_LINK)) return this.skip();
            const zip = makeZip([{ name: "evil/pwned.txt", content: PWNED }]);

            expect(() => zip.extractAllTo(root, true)).to.throw(/file in the way/);
            expect(outsideEntries()).to.deep.equal([]);
        });

        it("refuses to create a directory through a symlinked directory inside the target", function () {
            if (!trySymlink(outside, pth.join(root, "evil"), DIR_LINK)) return this.skip();
            const zip = makeZip([{ name: "evil/sub/" }]);

            expect(() => zip.extractAllTo(root, true)).to.throw(/file in the way/);
            expect(outsideEntries()).to.deep.equal([]);
        });

        it("refuses to overwrite the target of a symlinked file inside the target", function () {
            const victim = pth.join(outside, "victim.txt");
            fs.writeFileSync(victim, "original");
            if (!trySymlink(victim, pth.join(root, "a.txt"), "file")) return this.skip();
            const zip = makeZip([{ name: "a.txt", content: PWNED }]);

            expect(() => zip.extractAllTo(root, true)).to.throw(/file in the way/);
            expect(fs.readFileSync(victim, "utf8")).to.equal("original");
        });

        it("refuses to create a file through a dangling symlink even without overwrite", function () {
            const victim = pth.join(outside, "created.txt");
            if (!trySymlink(victim, pth.join(root, "b.txt"), "file")) return this.skip();
            const zip = makeZip([{ name: "b.txt", content: PWNED }]);

            expect(() => zip.extractAllTo(root, false)).to.throw(/file in the way/);
            expect(fs.existsSync(victim)).to.equal(false);
        });

        it("still extracts into a target that is itself reached through a symlink", function () {
            const linkedRoot = pth.join(base, "linked");
            if (!trySymlink(root, linkedRoot, DIR_LINK)) return this.skip();
            fs.writeFileSync(pth.join(root, "keep.txt"), "old");
            const zip = makeZip([{ name: "dir/" }, { name: "dir/file.txt", content: "hello" }, { name: "keep.txt", content: "new" }]);

            zip.extractAllTo(linkedRoot, true);
            expect(fs.readFileSync(pth.join(root, "dir", "file.txt"), "utf8")).to.equal("hello");
            expect(fs.readFileSync(pth.join(root, "keep.txt"), "utf8")).to.equal("new");
        });
    });

    describe("extractEntryTo()", () => {
        it("refuses to write a single file through a symlinked directory inside the target", function () {
            if (!trySymlink(outside, pth.join(root, "evil"), DIR_LINK)) return this.skip();
            const zip = makeZip([{ name: "evil/pwned.txt", content: PWNED }]);

            expect(() => zip.extractEntryTo("evil/pwned.txt", root, true, true)).to.throw(/file in the way/);
            expect(outsideEntries()).to.deep.equal([]);
        });

        it("refuses to write directory children through a symlinked directory inside the target", function () {
            if (!trySymlink(outside, pth.join(root, "evil"), DIR_LINK)) return this.skip();
            const zip = makeZip([{ name: "evil/" }, { name: "evil/pwned.txt", content: PWNED }]);

            expect(() => zip.extractEntryTo("evil/", root, true, true)).to.throw(/file in the way/);
            expect(outsideEntries()).to.deep.equal([]);
        });

        it("refuses to write to a symlinked outFileName inside the target", function () {
            const victim = pth.join(outside, "victim.txt");
            fs.writeFileSync(victim, "original");
            if (!trySymlink(victim, pth.join(root, "out.txt"), "file")) return this.skip();
            const zip = makeZip([{ name: "a.txt", content: PWNED }]);

            expect(() => zip.extractEntryTo("a.txt", root, false, true, false, "out.txt")).to.throw(/file in the way/);
            expect(fs.readFileSync(victim, "utf8")).to.equal("original");
        });

        it("still extracts a regular entry", () => {
            const zip = makeZip([{ name: "dir/file.txt", content: "hello" }]);

            expect(zip.extractEntryTo("dir/file.txt", root, true, true)).to.equal(true);
            expect(fs.readFileSync(pth.join(root, "dir", "file.txt"), "utf8")).to.equal("hello");
        });
    });

    describe("extractAllToAsync()", () => {
        it("refuses to write a file through a symlinked directory inside the target", function () {
            if (!trySymlink(outside, pth.join(root, "evil"), DIR_LINK)) return this.skip();
            const zip = makeZip([{ name: "evil/pwned.txt", content: PWNED }]);

            return zip.extractAllToAsync(root, true, false).then(
                () => {
                    throw new Error("extractAllToAsync must refuse to write through a symlink");
                },
                (err) => {
                    expect(err.message).to.match(/file in the way/);
                    expect(outsideEntries()).to.deep.equal([]);
                }
            );
        });

        it("refuses to create a directory through a symlinked directory inside the target", function () {
            if (!trySymlink(outside, pth.join(root, "evil"), DIR_LINK)) return this.skip();
            const zip = makeZip([{ name: "evil/sub/" }]);

            return zip.extractAllToAsync(root, true, false).then(
                () => {
                    throw new Error("extractAllToAsync must refuse to create a folder through a symlink");
                },
                (err) => {
                    expect(err.message).to.match(/Unable to create folder/);
                    expect(outsideEntries()).to.deep.equal([]);
                }
            );
        });

        it("refuses to overwrite the target of a symlinked file inside the target", function () {
            const victim = pth.join(outside, "victim.txt");
            fs.writeFileSync(victim, "original");
            if (!trySymlink(victim, pth.join(root, "a.txt"), "file")) return this.skip();
            const zip = makeZip([{ name: "a.txt", content: PWNED }]);

            return zip.extractAllToAsync(root, true, false).then(
                () => {
                    throw new Error("extractAllToAsync must refuse to write through a symlink");
                },
                (err) => {
                    expect(err.message).to.match(/file in the way/);
                    expect(fs.readFileSync(victim, "utf8")).to.equal("original");
                }
            );
        });

        it("still extracts into a target that is itself reached through a symlink", function () {
            const linkedRoot = pth.join(base, "linked");
            if (!trySymlink(root, linkedRoot, DIR_LINK)) return this.skip();
            const zip = makeZip([{ name: "dir/" }, { name: "dir/file.txt", content: "hello" }]);

            return zip.extractAllToAsync(linkedRoot, true, false).then(() => {
                expect(fs.readFileSync(pth.join(root, "dir", "file.txt"), "utf8")).to.equal("hello");
            });
        });
    });

    describe("Utils.assertPathSafe()", () => {
        it("rejects a symlinked component below the root and accepts everything else", function () {
            if (!trySymlink(outside, pth.join(root, "evil"), DIR_LINK)) return this.skip();
            const utils = new Utils();

            expect(() => utils.assertPathSafe(root, pth.join(root, "evil", "x.txt"))).to.throw(/file in the way/);
            expect(() => utils.assertPathSafe(root, pth.join(root, "evil"))).to.throw(/file in the way/);
            // paths that do not exist yet, the root itself, and paths outside the root are left alone
            expect(() => utils.assertPathSafe(root, pth.join(root, "missing", "x.txt"))).to.not.throw();
            expect(() => utils.assertPathSafe(root, root)).to.not.throw();
            expect(() => utils.assertPathSafe(root, pth.join(outside, "x.txt"))).to.not.throw();
        });
    });
});

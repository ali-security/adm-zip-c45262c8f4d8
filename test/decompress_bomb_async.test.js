"use strict";

const { expect } = require("chai");
const zlib = require("zlib");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");
const { crc32 } = require("../util/utils");

// Regression test for GHSA-c6fg-446q-cg94:
// getData() caps inflation at the entry's declared uncompressed size
// (maxOutputLength), but getDataAsync() handed the same option to the zlib
// streaming API, which ignores it, and returned whatever the stream produced.
// A crafted entry that under-declares its uncompressed size could therefore be
// inflated without limit through every async read path (getDataAsync,
// readFileAsync, readAsTextAsync, extractAllToAsync).

const u16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(n >>> 0);
    return b;
};
const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n >>> 0);
    return b;
};

// Build a single-entry DEFLATED zip whose headers declare `declaredSize`
// uncompressed bytes while the deflate stream really expands to `payload`.
// The CRC is that of the real payload, so only a size check can reject it.
function craftDeflated(name, declaredSize, payload) {
    const fileName = Buffer.from(name);
    const compressed = zlib.deflateRawSync(payload);
    const crc = crc32(payload);
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(0),
        u16(8 /* DEFLATED */),
        u16(0),
        u16(0),
        u32(crc),
        u32(compressed.length),
        u32(declaredSize),
        u16(fileName.length),
        u16(0),
        fileName,
        compressed
    ]);
    const cd = Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(0),
        u16(8 /* DEFLATED */),
        u16(0),
        u16(0),
        u32(crc),
        u32(compressed.length),
        u32(declaredSize),
        u16(fileName.length),
        u16(0),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(0),
        fileName
    ]);
    const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(1), u16(1), u32(cd.length), u32(lfh.length), u16(0)]);
    return Buffer.concat([lfh, cd, eocd]);
}

describe("decompression bomb (async size guard) - GHSA-c6fg-446q-cg94", function () {
    this.timeout(20000);

    const DECLARED = 1024; // what the attacker claims the entry inflates to
    const REAL = 4 * 1024 * 1024; // what the deflate stream really expands to
    const NAME = "bomb.txt";
    let bomb;

    before(() => {
        bomb = craftDeflated(NAME, DECLARED, Buffer.alloc(REAL, 0x41));
    });

    it("getDataAsync() rejects output beyond the declared size", (done) => {
        const entry = new Zip(bomb).getEntry(NAME);
        expect(entry.header.size).to.equal(DECLARED);
        let calls = 0;
        entry.getDataAsync((data, err) => {
            calls++;
            if (calls > 1) return;
            try {
                expect(err, "async read must fail instead of returning the inflated bomb").to.be.an("error");
                expect(err.message).to.match(/exceeds the declared uncompressed size/);
                expect(data.length).to.equal(0);
            } catch (e) {
                return done(e);
            }
            // the callback must fire exactly once, even though zlib had more output pending
            setTimeout(() => {
                try {
                    expect(calls).to.equal(1);
                    done();
                } catch (e) {
                    done(e);
                }
            }, 100);
        });
    });

    it("readFileAsync() rejects output beyond the declared size", (done) => {
        new Zip(bomb).readFileAsync(NAME, (data, err) => {
            try {
                expect(err).to.be.an("error");
                expect(err.message).to.match(/exceeds the declared uncompressed size/);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("readAsTextAsync() rejects output beyond the declared size", (done) => {
        new Zip(bomb).readAsTextAsync(NAME, (text, err) => {
            try {
                expect(err).to.be.an("error");
                expect(err.message).to.match(/exceeds the declared uncompressed size/);
                expect(text.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    describe("extractAllToAsync()", () => {
        let destination;

        beforeEach(() => {
            destination = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-ghsa-c6fg-"));
        });
        afterEach((done) => rimraf(destination, done));

        it("rejects output beyond the declared size and writes nothing", () => {
            return new Zip(bomb).extractAllToAsync(destination, true, false).then(
                () => {
                    throw new Error("extractAllToAsync must reject an entry that inflates past its declared size");
                },
                (err) => {
                    expect(err.message).to.match(/exceeds the declared uncompressed size/);
                    expect(fs.existsSync(pth.join(destination, NAME))).to.equal(false);
                }
            );
        });
    });

    it("getDataAsync() still reads an entry that inflates to exactly its declared size", (done) => {
        const payload = Buffer.alloc(REAL, 0x41);
        const entry = new Zip(craftDeflated(NAME, payload.length, payload)).getEntry(NAME);
        entry.getDataAsync((data, err) => {
            try {
                expect(err).to.equal(undefined);
                expect(data.equals(payload)).to.equal(true);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("readFileAsync() still reads a legitimate DEFLATED entry", (done) => {
        const zip = new Zip();
        const payload = Buffer.from("hello world ".repeat(5000));
        zip.addFile("d.txt", payload);
        new Zip(zip.toBuffer()).readFileAsync("d.txt", (data, err) => {
            try {
                expect(err).to.equal(undefined);
                expect(data.equals(payload)).to.equal(true);
                done();
            } catch (e) {
                done(e);
            }
        });
    });
});

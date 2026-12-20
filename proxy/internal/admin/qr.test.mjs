// Run with: node --test internal/admin/qr.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { qrMatrix, qrPath } from "./assets/qr.js";

const pair = "scro://pair?vault=https://vault.example.com";
const hash = (m) => createHash("sha256").update(m.map((r) => r.map((c) => (c ? "1" : "0")).join("")).join("\n")).digest("hex");

// Each matrix matches python-qrcode 8.x (byte mode, level M, the same mask)
// row for row: versions 1, 4, 9 and 10, the last with version bits.
test("qrMatrix reproduces a reference encoder", () => {
  for (const [text, mask, size, sha] of [
    ["a", 0, 21, "ad65f877bf9411d14b0b2efbc0ca7dfffd44b86e4c5f662689ac17016c5d1b0e"],
    [pair, 5, 33, "33fc46bafca1f6794831bda27d3f4e627994f5ed5f4c5ef0ff03765de4518a05"],
    [pair + "z".repeat(130), 3, 53, "0c532ff2fbb6f75f4003d6f105314365e646bada448320e8792691d2d20215fb"],
    ["w".repeat(213), 7, 57, "12f82bef48dba186a92a293692ef43b5719ce9f56b93815143673037d94da560"],
  ]) {
    const m = qrMatrix(text, mask);
    assert.equal(m.length, size, `${text.length} bytes`);
    assert.equal(hash(m), sha, `${text.length} bytes, mask ${mask}`);
  }
});

test("qrMatrix picks one of the eight masks and refuses more than version 10 holds", () => {
  const picked = hash(qrMatrix(pair));
  assert.ok([0, 1, 2, 3, 4, 5, 6, 7].some((m) => hash(qrMatrix(pair, m)) === picked));
  assert.throws(() => qrMatrix("w".repeat(214)), RangeError);
});

test("qrPath draws one unit per dark module inside the quiet zone", () => {
  const m = qrMatrix("a", 0);
  const dark = m.flat().filter(Boolean).length;
  assert.equal(qrPath(m).match(/M/g).length, dark);
  assert.ok(qrPath(m).startsWith("M4 4h1v1h-1z"));
});

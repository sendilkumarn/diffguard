"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const test = require("node:test");

const { resolveTarget, verifyChecksum } = require("./install.js");

test("verifyChecksum accepts a matching SHA-256 entry", () => {
  const data = Buffer.from("diffguard-binary-payload");
  const digest = crypto.createHash("sha256").update(data).digest("hex");
  const sums = `${digest}  diffguard-x86_64-unknown-linux-musl.tar.gz\n`;
  verifyChecksum(data, "diffguard-x86_64-unknown-linux-musl.tar.gz", sums);
});

test("verifyChecksum rejects missing archive entries", () => {
  const data = Buffer.from("diffguard-binary-payload");
  const digest = crypto.createHash("sha256").update(data).digest("hex");
  const sums = `${digest}  diffguard-aarch64-unknown-linux-musl.tar.gz\n`;
  assert.throws(
    () => verifyChecksum(data, "diffguard-x86_64-unknown-linux-musl.tar.gz", sums),
    /no entry/
  );
});

test("verifyChecksum rejects empty or malformed SHA256SUMS", () => {
  const data = Buffer.from("diffguard-binary-payload");
  assert.throws(
    () => verifyChecksum(data, "diffguard-x86_64-unknown-linux-musl.tar.gz", ""),
    /empty/
  );
  assert.throws(
    () =>
      verifyChecksum(
        data,
        "diffguard-x86_64-unknown-linux-musl.tar.gz",
        "not-a-hex-digest  diffguard-x86_64-unknown-linux-musl.tar.gz\n"
      ),
    /malformed/
  );
});

test("verifyChecksum rejects mismatched digests", () => {
  const data = Buffer.from("diffguard-binary-payload");
  const bad = "0".repeat(64);
  const sums = `${bad}  diffguard-x86_64-unknown-linux-musl.tar.gz\n`;
  assert.throws(
    () => verifyChecksum(data, "diffguard-x86_64-unknown-linux-musl.tar.gz", sums),
    /SHA-256 mismatch/
  );
});

test("resolveTarget supports Linux and Windows and explains macOS source install", () => {
  assert.equal(resolveTarget("linux", "x64").target, "x86_64-unknown-linux-musl");
  assert.equal(resolveTarget("win32", "x64").target, "x86_64-pc-windows-msvc");
  assert.throws(() => resolveTarget("darwin", "arm64"), /cargo install diffguard-cli/);
});

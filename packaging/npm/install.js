#!/usr/bin/env node
"use strict";

const crypto = require("node:crypto");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");

const pkg = require("./package.json");
const REPO = process.env.DIFFGUARD_REPO || "sendilkumarn/diffguard";
const VERSION = pkg.version;
const TAG = `v${VERSION}`;

function resolveTarget() {
  const platform = process.platform;
  const arch = process.arch;

  if (platform === "darwin" && arch === "arm64") {
    return { target: "aarch64-apple-darwin", ext: "tar.gz", exe: "diffguard" };
  }
  if (platform === "darwin" && arch === "x64") {
    return { target: "x86_64-apple-darwin", ext: "tar.gz", exe: "diffguard" };
  }
  if (platform === "linux" && arch === "x64") {
    return { target: "x86_64-unknown-linux-musl", ext: "tar.gz", exe: "diffguard" };
  }
  if (platform === "linux" && arch === "arm64") {
    return { target: "aarch64-unknown-linux-musl", ext: "tar.gz", exe: "diffguard" };
  }
  if (platform === "win32" && arch === "x64") {
    return { target: "x86_64-pc-windows-msvc", ext: "zip", exe: "diffguard.exe" };
  }
  if (platform === "win32" && arch === "arm64") {
    return { target: "aarch64-pc-windows-msvc", ext: "zip", exe: "diffguard.exe" };
  }

  throw new Error(`Unsupported platform/arch: ${platform}/${arch}`);
}

function downloadBuffer(url, redirects = 5) {
  return new Promise((resolve, reject) => {
    if (redirects <= 0) {
      reject(new Error(`Too many redirects for ${url}`));
      return;
    }
    https
      .get(
        url,
        { headers: { "User-Agent": "diffguard-npm-installer" } },
        (res) => {
          if (
            res.statusCode >= 300 &&
            res.statusCode < 400 &&
            res.headers.location
          ) {
            res.resume();
            resolve(downloadBuffer(res.headers.location, redirects - 1));
            return;
          }
          if (res.statusCode !== 200) {
            res.resume();
            reject(new Error(`HTTP ${res.statusCode} fetching ${url}`));
            return;
          }
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () => resolve(Buffer.concat(chunks)));
          res.on("error", reject);
        }
      )
      .on("error", reject);
  });
}

async function main() {
  if (process.env.DIFFGUARD_SKIP_DOWNLOAD === "1") {
    return;
  }

  const { target, ext, exe } = resolveTarget();
  const archive = `diffguard-${target}.${ext}`;
  const baseUrl = `https://github.com/${REPO}/releases/download/${TAG}`;

  const data = await downloadBuffer(`${baseUrl}/${archive}`);

  try {
    const sumsBuf = await downloadBuffer(`${baseUrl}/SHA256SUMS`);
    const sumsText = sumsBuf.toString("utf8");
    const line = sumsText
      .split(/\r?\n/)
      .find(
        (l) =>
          l.trim().endsWith(` ${archive}`) ||
          l.trim().endsWith(`/${archive}`) ||
          l.trim().endsWith(`*${archive}`)
      );
    if (line) {
      const expected = line.trim().split(/\s+/)[0].toLowerCase();
      const actual = crypto.createHash("sha256").update(data).digest("hex");
      if (expected !== actual) {
        throw new Error(
          `SHA-256 mismatch for ${archive}: expected ${expected}, got ${actual}`
        );
      }
    }
  } catch (err) {
    if (err.message.startsWith("SHA-256 mismatch")) {
      throw err;
    }
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "diffguard-"));
  try {
    const archivePath = path.join(tmpDir, archive);
    fs.writeFileSync(archivePath, data);

    if (ext === "zip") {
      execFileSync(
        "powershell",
        [
          "-NoProfile",
          "-Command",
          `Expand-Archive -Path '${archivePath}' -DestinationPath '${tmpDir}' -Force`,
        ],
        { stdio: "inherit" }
      );
    } else {
      execFileSync("tar", ["-xzf", archivePath, "-C", tmpDir], {
        stdio: "inherit",
      });
    }

    const extracted = path.join(tmpDir, `diffguard-${target}`, exe);
    const destName = process.platform === "win32" ? "diffguard-bin.exe" : "diffguard-bin";
    const dest = path.join(__dirname, "bin", destName);
    fs.copyFileSync(extracted, dest);
    if (process.platform !== "win32") {
      fs.chmodSync(dest, 0o755);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(`diffguard postinstall failed: ${err.message}`);
  process.exit(1);
});

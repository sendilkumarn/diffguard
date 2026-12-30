#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const binName = process.platform === "win32" ? "diffguard-bin.exe" : "diffguard-bin";
const binPath = path.join(__dirname, binName);

if (!fs.existsSync(binPath)) {
  console.error(
    "diffguard: native binary not found. Try reinstalling with `npm rebuild @sendilkumarn/diffguard`."
  );
  process.exit(2);
}

const result = spawnSync(binPath, process.argv.slice(2), {
  stdio: "inherit",
});

if (result.error) {
  console.error(`diffguard: failed to execute binary: ${result.error.message}`);
  process.exit(2);
}

process.exit(result.status === null ? 2 : result.status);

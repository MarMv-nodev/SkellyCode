#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");

const PLATFORM_PACKAGES = {
  "linux-x64": { pkg: "@skellycode/cli-linux-x64-musl", bin: "bin/skellycode" },
  "linux-arm64": { pkg: "@skellycode/cli-linux-arm64-musl", bin: "bin/skellycode" },
  "darwin-arm64": { pkg: "@skellycode/cli-darwin-arm64", bin: "bin/skellycode" },
  "darwin-x64": { pkg: "@skellycode/cli-darwin-x64", bin: "bin/skellycode" },
  "win32-x64": { pkg: "@skellycode/cli-win32-x64-msvc", bin: "bin/skellycode.exe" },
  "win32-arm64": { pkg: "@skellycode/cli-win32-arm64-msvc", bin: "bin/skellycode.exe" },
};

function resolveBinary() {
  if (process.env.SKELLYCODE_BIN_OVERRIDE) {
    return process.env.SKELLYCODE_BIN_OVERRIDE;
  }
  const key = `${process.platform}-${process.arch}`;
  const entry = PLATFORM_PACKAGES[key];
  if (!entry) {
    console.error(
      `skellycode: unsupported platform/architecture '${key}'. Supported: ${Object.keys(PLATFORM_PACKAGES).join(", ")}.`
    );
    process.exit(1);
  }
  try {
    return require.resolve(`${entry.pkg}/${entry.bin}`);
  } catch {
    console.error(
      `skellycode: native binary package '${entry.pkg}' is not installed.\n` +
        `Reinstall without --omit=optional, or install via cargo-binstall / GitHub Releases.`
    );
    process.exit(1);
  }
}

const binPath = resolveBinary();
const res = spawnSync(binPath, process.argv.slice(2), { stdio: "inherit" });
if (res.error) {
  console.error(`skellycode: failed to launch '${binPath}': ${res.error.message}`);
  process.exit(1);
}
if (res.signal) {
  process.kill(process.pid, res.signal);
}
process.exit(res.status ?? 0);

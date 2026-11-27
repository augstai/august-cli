#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { installBinary } = require("../scripts/install");

async function main() {
  const binPath = path.join(__dirname, "august-bin");
  if (!fs.existsSync(binPath)) {
    try {
      await installBinary({ quiet: false });
    } catch (err) {
      process.stderr.write(
        `august: failed to fetch native binary (${err.message}).\n` +
          `Install directly with: curl -fsSL https://api.august.so/install | sh\n`
      );
      process.exit(1);
    }
  }

  const result = spawnSync(binPath, process.argv.slice(2), {
    stdio: "inherit",
  });

  if (result.error) {
    process.stderr.write(`august: failed executing binary: ${result.error.message}\n`);
    process.exit(1);
  }

  if (result.signal) {
    process.kill(process.pid, result.signal);
    return;
  }

  process.exit(result.status ?? 1);
}

main();

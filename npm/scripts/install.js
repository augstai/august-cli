#!/usr/bin/env node
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const pkg = require("../package.json");
const VERSION = process.env.AUGUST_CLI_VERSION || pkg.version;
const BASE_URL =
  process.env.AUGUST_CLI_RELEASE_BASE ||
  `https://github.com/augstai/august-cli/releases/download/v${VERSION}`;

function resolveTarget() {
  const platform = process.platform;
  const arch = process.arch;
  if (platform === "darwin" && arch === "arm64") return "aarch64-apple-darwin";
  if (platform === "darwin" && arch === "x64") return "x86_64-apple-darwin";
  if (platform === "linux" && arch === "arm64") return "aarch64-unknown-linux-musl";
  if (platform === "linux" && arch === "x64") return "x86_64-unknown-linux-musl";
  throw new Error(
    `Unsupported platform/arch: ${platform}/${arch}. Supported targets: macOS & Linux (arm64, x64).`
  );
}

function downloadBuffer(url, redirects = 5) {
  return new Promise((resolve, reject) => {
    if (redirects <= 0) {
      reject(new Error(`Too many redirects fetching ${url}`));
      return;
    }
    const req = https.get(url, { timeout: 30000 }, (res) => {
      if (
        res.statusCode >= 300 &&
        res.statusCode < 400 &&
        res.headers.location
      ) {
        res.resume();
        const nextUrl = new URL(res.headers.location, url).toString();
        resolve(downloadBuffer(nextUrl, redirects - 1));
        return;
      }
      if (res.statusCode !== 200) {
        res.resume();
        reject(new Error(`HTTP ${res.statusCode} downloading ${url}`));
        return;
      }
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => resolve(Buffer.concat(chunks)));
      res.on("error", reject);
    });
    req.on("timeout", () => {
      req.destroy(new Error(`Timeout downloading ${url}`));
    });
    req.on("error", reject);
  });
}

function parseExpectedSha256(sumsText, filename) {
  for (const rawLine of sumsText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = line.match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/);
    if (match && match[2].trim() === filename) {
      return match[1].toLowerCase();
    }
  }
  return null;
}

async function installBinary({ quiet = false } = {}) {
  if (process.env.AUGUST_CLI_SKIP_DOWNLOAD === "1") {
    return null;
  }

  const binDir = path.join(__dirname, "..", "bin");
  const binPath = path.join(binDir, "august-bin");
  const versionStampPath = path.join(binDir, ".august-version");

  if (
    fs.existsSync(binPath) &&
    fs.existsSync(versionStampPath) &&
    fs.readFileSync(versionStampPath, "utf8").trim() === VERSION
  ) {
    return binPath;
  }

  const target = resolveTarget();
  const tarballName = `august-${target}.tar.gz`;
  const tarballUrl = `${BASE_URL}/${tarballName}`;
  const sumsUrl = `${BASE_URL}/SHA256SUMS.txt`;

  if (!quiet) {
    process.stderr.write(
      `[@augustcyber/cli] Downloading august v${VERSION} (${target})...\n`
    );
  }

  const [sumsBuf, tarballBuf] = await Promise.all([
    downloadBuffer(sumsUrl),
    downloadBuffer(tarballUrl),
  ]);

  const expectedSha = parseExpectedSha256(sumsBuf.toString("utf8"), tarballName);
  if (!expectedSha) {
    throw new Error(`Checksum entry for ${tarballName} not found in ${sumsUrl}`);
  }

  const actualSha = crypto.createHash("sha256").update(tarballBuf).digest("hex");
  if (actualSha !== expectedSha) {
    throw new Error(
      `SHA-256 mismatch for ${tarballName}: expected ${expectedSha}, got ${actualSha}`
    );
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "august-cli-npm-"));
  try {
    const tmpTar = path.join(tmpDir, tarballName);
    fs.writeFileSync(tmpTar, tarballBuf);
    execFileSync("tar", ["-xzf", tmpTar, "-C", tmpDir], { stdio: "pipe" });
    const extracted = path.join(tmpDir, "august");
    if (!fs.existsSync(extracted)) {
      throw new Error(`Archive ${tarballName} did not contain expected 'august' binary`);
    }
    fs.mkdirSync(binDir, { recursive: true });
    fs.copyFileSync(extracted, binPath);
    fs.chmodSync(binPath, 0o755);
    fs.writeFileSync(versionStampPath, `${VERSION}\n`, "utf8");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  if (!quiet) {
    process.stderr.write(
      `[@augustcyber/cli] Verified SHA-256 and installed august v${VERSION}.\n`
    );
  }
  return binPath;
}

module.exports = { installBinary };

if (require.main === module) {
  installBinary().catch((err) => {
    process.stderr.write(
      `[@augustcyber/cli] Warning: postinstall binary download failed (${err.message}).\n` +
        `It will retry automatically on first run, or install directly via:\n` +
        `  curl -fsSL https://api.august.so/install | sh\n`
    );
    // Do not fail npm install in offline/airgapped environments.
    process.exit(0);
  });
}

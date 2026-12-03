# `@augustcyber/cli`

**A hacking box that can only hack you.**

August (`v0.6.3`, Apache-2.0) is an open-source offensive security CLI written in Rust. Point it at a codebase and a running target: it maps your APIs, GraphQL endpoints, and MCP servers, runs real exploit chains (auth bypasses, cross-tenant leaks, SSRF, SQLi, CSRF, race conditions, webhook replay), inventories post-quantum cryptography readiness (`august pqc`), writes the minimal code fix, and locks in an executable curl regression test.

Run it locally for free (`--offline` or bring your own OpenAI, Anthropic, OpenRouter, Gemini, or Ollama key), or launch **August Enclave** at [august.so](https://august.so), our isolated cloud environment locked strictly to domains you prove you own.

## Quickstart

```sh
npx @augustcyber/cli routes
```

Or install globally:

```sh
npm install -g @augustcyber/cli
august --version
```

Alternative installers:
- **Homebrew:** `brew install augstai/tap/august`
- **Shell installer:** `curl -fsSL https://api.august.so/install | sh`
- **Cargo:** `cargo install august-cyber-cli`

## Zero-Key Local Commands (100% Free & Offline)

```sh
# Discover routes across NestJS, GraphQL, Django/DRF, Flask/flask-restx, FastAPI, Fastify, Express, Next.js, Go, Rust & MCP
august routes --project .

# Export SARIF 2.1.0 for GitHub Code Scanning
august routes --project . --sarif august-routes.sarif

# Deterministic cross-account BOLA & loopback SSRF check (no LLM required)
august attack --address 127.0.0.1:4000 \
  --actor-a "Authorization: Bearer $USER_A" \
  --actor-b "Authorization: Bearer $USER_B" \
  --offline

# Pull-request CI gate (exits 2 if exposure reproduced)
august ci --address 127.0.0.1:4000 \
  --actor-a "Authorization: Bearer $USER_A" \
  --actor-b "Authorization: Bearer $USER_B" \
  --offline --sarif results.sarif

# Expose August tools over stdio MCP to Cursor, Claude Code, VS Code, Zed, or Devin
august mcp
```

## Bring Your Own Model (BYOK)

Autonomous agent testing (`august attack --agent`) and auto-patching (`august fix --apply --verify`) work with any supported provider via standard environment variables or `august login --provider <name>`:

- **OpenAI:** `OPENAI_API_KEY=...`
- **Anthropic (native Messages API):** `ANTHROPIC_API_KEY=...`
- **OpenRouter:** `OPENROUTER_API_KEY=...`
- **Gemini:** `GEMINI_API_KEY=...`
- **Local Ollama:** `OLLAMA_HOST=http://127.0.0.1:11434` or `--provider ollama`
- **August CyberCART:** `AUGUST_API_KEY=acrt_...` or `august login`

## Safety Invariants

- Direct sockets are strictly loopback-locked (`127.0.0.1` / `::1`).
- Non-loopback staging targets require explicit domain verification or a domain-locked August Enclave.
- Release tarballs are SHA-256 verified before extraction on install.

## License

Apache-2.0. See [LICENSE](https://github.com/augstai/august-cli/blob/main/LICENSE).

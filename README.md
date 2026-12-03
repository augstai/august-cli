# August Cyber CLI (`august`)

**A hacking box that can only hack you.**

Live on [Product Hunt](https://www.producthunt.com/products/august-cyber) today · [Claim 100 free August Enclave cloud hours (no card)](https://august.so/console/sign-up)

August (`v0.6.3`, Apache-2.0) is an open-source offensive security CLI written in Rust. Point it at a codebase and a running target: it maps your APIs, GraphQL endpoints, and MCP servers, runs real exploit chains (auth bypasses, cross-tenant leaks, SSRF, SQLi, CSRF, race conditions, webhook replay), inventories post-quantum cryptography readiness (`august pqc`), writes the minimal code fix, and locks in an executable curl regression test.

Run it locally for free (`--offline` or bring your own OpenAI, Anthropic, OpenRouter, Gemini, or Ollama key), or launch **August Enclave** at [august.so](https://august.so), our isolated cloud environment locked strictly to domains you prove you own.

## Install

```sh
# Homebrew (macOS & Linux)
brew install augstai/tap/august

# npm / npx (Node >= 18)
npx @augustcyber/cli --version

# Shell installer (SHA-256 verified)
curl -fsSL https://api.august.so/install | sh

# Cargo (crates.io)
cargo install august-cyber-cli
```

Upgrade anytime with `august upgrade` (or `august upgrade --check`).

## Core Capabilities

- **Polyglot attack-surface discovery (`august routes`)**: Maps routes, mount prefixes, and auth guards across NestJS + GraphQL, Django + DRF, Flask & `flask-restx`, FastAPI, Fastify/Express (including nested `register` chains), Next.js App & Pages Router, tRPC, Go (`gin`/`chi`), Rust (`axum`), Ruby on Rails (`routes.rb`), Java/Kotlin Spring Boot, Cloudflare Durable Object `fetch` routers, SQL RLS policies, and static MCP tool schemas.
- **Chained multi-step exploit engine (`august attack --offline`, `august ci --offline`)**: Proves real vulnerabilities against running targets with class-specific verification and strict victim-leak guards: cross-account BOLA/IDOR, chained opaque-cursor BOLA, session fixation, cookie CSRF, concurrent race/double-spend, SQLi error/boolean differential, HMAC webhook replay, path traversal, JWT `alg: none`, mass assignment, and direct + redirect-hop SSRF. Exits `2` on confirmed exposure.
- **Executable regression scripts & three-state retest (`august retest`)**: Generates shell-safe `.august-cyber/regressions/<category>-<hash>.sh` curl regression tests with precursor chain setup and post-fix assertions, wired directly into `august retest` (`blocked` / `still_exposed` / `inconclusive`).
- **Bring Your Own Model (BYOK) & hypothesis coverage gate**: Plug in `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENROUTER_API_KEY`, `GEMINI_API_KEY`, local `OLLAMA_HOST` (`--provider ollama`), or `AUGUST_API_KEY` (August CyberCART) for multi-agent assessments (`august attack --agent`) with persistent `SessionDb` hypothesis tracking (`OPEN -> TESTING -> VERIFIED/REFUTED/PIVOT`), coverage enforcement (exits `4` on zero-evidence early exit), and closed-loop patching (`august fix --apply --verify`).
- **August Enclave (`august.so`)**: Run `august` inside an isolated single-tenant Cloudflare microVM whose outbound traffic is hard-locked at the network layer to domains you prove you own (DNS TXT or `/.well-known/august-verify.txt`), with SHA-256 hash-chained evidence logs. Need independent human sign-off for enterprise procurement or audits? Request an **August Review** at [august.so/services](https://august.so/services).
- **60-second Post-Quantum Cryptography readiness (`august pqc`)**: Inventories RSA, ECDSA, Ed25519, JWT signing algorithms (`RS256`/`ES256`/`EdDSA`), PEM headers (never touches private key bytes), repo crypto dependencies, live TLS (`X25519MLKEM768` + CDN edge detection), live SSH `KEXINIT` (`mlkem768x25519-sha256` / `sntrup761`), and MCP OAuth/JWKS endpoints. Exports terminal scorecards, CycloneDX 1.6 CBOM JSON (`--format cbom`), and standalone HTML reports (`--format html`).
- **Native SARIF 2.1.0 & 20-tool MCP (`august mcp`)**: Upload SARIF directly to GitHub Code Scanning, or connect `august mcp` over stdio JSON-RPC 2.0 to Cursor, Claude Code, VS Code, Zed, and Devin.

## Quickstart

```sh
# 1. Map your API, GraphQL, RLS, and MCP attack surface (100% offline & free)
august routes --project .

# 2. Export SARIF 2.1.0 for GitHub Security tab
august routes --project . --sarif august.sarif

# 3. Deterministic cross-account BOLA & loopback SSRF check
august attack --address 127.0.0.1:4000 \
  --actor-a "Authorization: Bearer $USER_A" \
  --actor-b "Authorization: Bearer $USER_B" \
  --offline

# 4. Run multi-agent assessment with your own model (OpenAI, Anthropic, OpenRouter, Gemini, or local Ollama)
OPENAI_API_KEY=sk-... august attack --agent \
  --address 127.0.0.1:4000 \
  --actor-a "Authorization: Bearer $USER_A" \
  --actor-b "Authorization: Bearer $USER_B"

# 5. Auto-patch a confirmed finding and verify 200 -> 403 (rolls back automatically if retest fails)
august fix --apply --verify
```

## GitHub Actions CI Gate

```yaml
- uses: augstai/august-action@v1
  with:
    address: 127.0.0.1:4000
    actor_a: "Authorization: Bearer ${{ secrets.TEST_USER_A }}"
    actor_b: "Authorization: Bearer ${{ secrets.TEST_USER_B }}"
```

## Safety & Authorized Use

- Direct sockets are strictly confined to loopback (`127.0.0.1` / `::1`).
- Remote staging testing requires explicit domain ownership verification (`_august-verify.<domain>`) or an egress-locked August Enclave.
- Only test applications you own or have explicit written authorization to assess.

## Security & Advisories

Published coordinated disclosures and research: [https://august.so/advisories](https://august.so/advisories).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).

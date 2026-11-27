# August Cyber CLI (`august`)

Single-binary Rust defensive security CLI from [August Cyber](https://august.so) for multi-framework API/GraphQL/MCP attack-surface discovery, deterministic cross-account authorization (BOLA/IDOR) and SSRF testing, BYOK autonomous assessments, auto-patching with byte-exact retest, and SARIF 2.1.0 CI pull-request gates.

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

- **Multi-framework route & GraphQL discovery (`august routes`)**: NestJS + GraphQL (`@Controller`, `@Get/@Post`, `@Query/@Mutation`), Django + DRF (`urls.py`, `include()`, `ViewSet.as_view`), Flask & `flask-restx` (`methods=[...]`, `Resource` classes, `<param>` converters), FastAPI, Fastify/Express (with cross-file mount-prefix composition & route config constants), Next.js App & Pages Router, Go, Rust, SQL RLS policies, and static MCP tool schemas.
- **Sibling-route RBAC outlier detection & high-signal sink leads**: Automatically ranks routes missing auth/admin guards enforced by sibling routes, plus detects real vulnerability classes (`[oauth-callback-csrf]`, `[cors-prefix-bypass]`, `[unencoded-url-path]`, `[negative-readonly-guard]`, `[explain-analyze-parser]`).
- **Deterministic loopback offense & CI gate (`august attack --offline`, `august ci --offline`)**: Probes cross-account BOLA/IDOR, unauthenticated data exposure, and loopback SSRF with an anonymous baseline check (prevents public `/health` false positives) and exits `2` on confirmed exposure.
- **Bring Your Own Model (BYOK)**: Plug in `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` (native Messages API), `OPENROUTER_API_KEY`, `GEMINI_API_KEY`, local `OLLAMA_HOST` (`--provider ollama`), or `AUGUST_API_KEY` (August CyberCART) for multi-agent testing (`august attack --agent`) and closed-loop patching (`august fix --apply --verify`).
- **Native SARIF 2.1.0 (`--sarif` / `--format sarif`)**: Upload directly to GitHub Code Scanning.
- **Editor & Agent MCP (`august mcp`)**: Stdio JSON-RPC 2.0 server for Cursor, Claude Code, VS Code, Zed, and Devin.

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
- Remote staging testing requires explicit domain ownership verification (`_august-verify.<domain>`) or an egress-locked August Sandbox.
- Only test applications you own or have explicit written authorization to assess.

## Security & Advisories

Published coordinated disclosures and research: [https://august.so/advisories](https://august.so/advisories).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).

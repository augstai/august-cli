# August CLI (`august`) v1.0 Specification

## 1. Product Role & Revenue Architecture

`august` is a single static native Rust binary (`curl -fsSL august.so/install | sh`) that performs **authorized offensive testing, automated code remediation, and byte-exact verification** inside a developer's repository or CI pipeline, without requiring a forked IDE or runtime interpreter.

| Layer | Command Surface | Monetization / Strategic Role |
| --- | --- | --- |
| **Free Wedge & Local Proof** | `august routes`, `august scan`, `august findings`, `august retest`, `august review`, `august mcp` | Zero-friction developer adoption; plugs into Cursor, VS Code, Zed, and Claude via stdio MCP. |
| **Metered Prepaid Spend** | `august attack`, `august fix` | Consumes prepaid **CyberCART** non-refusal model tokens (`august-cybercart-pro`, `august-cybercart-flash`) and **August Sandboxes** per-second VM credits via `api.august.so`. |
| **Recurring Team MRR** | `august ci --base <git-ref>` | GitHub Actions / GitLab CI pull-request gate ($500 to $4,000/mo per team) that attacks only routes modified in a PR and blocks merges (exit `2`) when authorization fails. |
| **Frontier RL Dataset** | `.august-cyber/trajectories.jsonl` | Every closed-loop `attack -> fix -> 403 retest` run produces a SHA-256 hash-chained `(vulnerable_code, exploit_wire_trace, minimal_patch, verified_403_retest)` tuple suitable for Security RL licensing. |

---

## 2. Threat Model & Non-Negotiable Safety Invariants

1. **Authorized Scope Only:**
   - Local targets (`127.0.0.1` / `::1`) execute directly over bounded raw sockets with strict `Host` header pinning, `Connection: close`, 5s deadlines, and 1 MiB response caps.
   - Non-loopback staging hosts are **refused by default** unless domain ownership has been verified via DNS `TXT` (`_august-verify.<domain>`) or `https://<domain>/.well-known/august-verify.txt` or executed inside an egress-locked **August Sandbox**.
2. **Untrusted Scanner & Target Data:**
   - Scanner outputs (`.august-cyber/{bbot,nuclei,katana,gitleaks}.jsonl`) are opened on Unix with `openat(..., O_RDONLY | O_CLOEXEC | O_NOFOLLOW)` at every directory hop so symlinks inside a repository can never read files outside `.august-cyber/`.
   - Scanner strings are data, never shell commands. Custom identifiers and URL path/query segments are scrubbed to origin-only strings so reset tokens or leaked keys in scanner logs never echo to terminals or editors.
3. **Path Confinement & Reversible Fixes:**
   - Every `finding.source` path must contain only normal relative path components and canonicalize strictly inside the project root.
   - `august fix` defaults to dry-run preview unless `--apply` is passed, backs up the pre-patch file in `.august-cyber/backups/<sha256>.bak`, and automatically rolls back the file if `--verify` retest fails to reach `Blocked (403 cross-user / 200 owner)` after `--max-attempts`.
4. **Secret Hygiene:**
   - CyberCART keys (`acrt_...`) live in `~/.config/august/credentials.json` (`0700` directory, `0600` file, atomic temp-file rename) and are always redacted (`acrt_xxxx...yyyy`) in terminal and JSON outputs.

---

## 3. Command Surface (v1.0)

### 3.1 Authentication & Workspace
- `august login [--key <acrt_...>] [--api-base <url>] [--offline]`
  Verifies key against `GET /v1/models` on `api.august.so` (unless `--offline`) and writes `~/.config/august/credentials.json`.
- `august logout`
  Deletes stored credentials.
- `august status [--project <dir>] [--json]`
  Shows authentication status, discovered route/RLS/MCP surface counts, active findings, scanner observations, and RL trajectory count.

### 3.2 Autonomous Surface Discovery (`src/discovery.rs`)
- `august routes [--changed-since <git-ref>] [--project <dir>] [--json]`
  Walks the repository (ignoring `.git`, `node_modules`, `target`, `.next`, `dist`, `venv`, and symlinks) to extract:
  1. **Next.js App & Pages Router:** `app/**/route.{ts,js,tsx,jsx}` (`export async function GET/POST/PUT/PATCH/DELETE`) and `pages/api/**`.
  2. **Python (FastAPI / Flask):** `@app.get("/...")`, `@router.post("/...")`, `@bp.route("/...")`.
  3. **Node / TypeScript (Express / Hono / Fastify):** `app.get("/...")`, `router.post("/...")`.
  4. **Rust (Axum / Actix / Hyper / Loopback):** `.route("/...", get(...))`, `#[get("/...")]`, and HTTP path matchers (`"/invoices/"`, `starts_with("/...")`).
  5. **Go (net/http / Chi / Gin / Echo):** `HandleFunc("/...")`, `r.Get("/...")`, `r.POST("/...")`.
  6. **Database RLS & MCP Surfaces:** SQL `CREATE POLICY` / `ENABLE ROW LEVEL SECURITY` tables and MCP `tools/list` / `server.tool(...)` definitions.
  - Flags each route with `has_auth_hint` (whether nearby handler lines check session/user/role/owner) and concrete candidate test paths (substituting `:id` / `{id}` / `[id]` parameters with probe IDs such as `2002`, `1`, or caller-supplied `--sample-id`).

### 3.3 Autonomous Offense (`august attack`)
- `august attack --address <127.0.0.1:port> [--path </route>] --actor-a <Header: val> --actor-b <Header: val> [--sample-id <id>] [--changed-since <git-ref>] [--offline]`
  1. **Single-route mode (`--path` given):** Probes the exact path directly.
  2. **Autonomous repo-discovery mode (`--path` omitted):** Extracts candidate routes via `discovery::discover_surface` (filtered by `--changed-since` when specified), ranks routes lacking explicit ownership checks first, optionally consults **CyberCART** (`august-cybercart-flash`) to prioritize high-risk BOLA/IDOR targets and synthesize concrete paths, and probes each candidate across `Owner (Actor B)` vs `Attacker (Actor A)`.
  3. **Zero-false-positive gate:** Records a confirmed finding **only** when `Owner` returns `200 OK` with non-empty payload AND `Actor A` also receives `200 OK` on the protected resource. Writes `.august-cyber/finding.json` (primary finding), `.august-cyber/findings.json` (all confirmed findings), and appends `exploit_verified` to `.august-cyber/trajectories.jsonl`.

### 3.4 Closed-Loop Remediation (`august fix`)
- `august fix [--apply] [--verify] [--reload-cmd <cmd>] [--max-attempts <1..5>] [--model <id>]`
  1. Loads `.august-cyber/finding.json` and extracts a bounded code window around `finding.source:finding.line`.
  2. Prompts **CyberCART** (`august-cybercart-pro`) with the vulnerable code, captured cross-user wire request/response, and owner control request.
  3. On `--apply --verify`, backs up the original file, writes the patch, optionally runs `--reload-cmd` to rebuild/reload the local server, and executes `replay_finding`:
     - If verdict is **`Blocked` (`403` cross-user + `200` owner)**: records `patch_and_retest_verified` in `.august-cyber/trajectories.jsonl` and exits `0`.
     - If verdict is still `200` or breaks owner `200`: feeds the exact live HTTP status back into CyberCART for up to `--max-attempts` (default `2`), and **restores the pre-patch backup automatically** if all attempts fail.

### 3.5 CI Pull-Request Gate (`august ci`)
- `august ci --address <127.0.0.1:port> --actor-a <Header: val> --actor-b <Header: val> [--base <git-ref>] [--offline]`
  1. Computes changed files via `git diff --name-only <base>...HEAD` (when `--base` is given) and maps them to affected routes.
  2. Replays any existing `.august-cyber/finding.json` AND runs `august attack` against all changed/discovered routes.
  3. Emits native GitHub Actions workflow annotations (`::error file=<source>,line=<line>,title=<title>::<summary>`) when `GITHUB_ACTIONS=true`.
  4. Exits `0` if all routes enforce authorization, or `2` if any cross-account exposure is reproduced.

### 3.6 Scanner Sandbox & Editor MCP (`august scan`, `august review`, `august mcp`)
- `august scan`: Runs local sandboxed scanner suite and loads `.august-cyber/*.jsonl` under `O_NOFOLLOW` confinement.
- `august review <selector> <confirm|dismiss|candidate>`: Persists human review verdicts in `.august-cyber/reviews.json`.
- `august mcp`: JSON-RPC 2.0 stdio server exposing `august_status`, `august_routes`, `august_findings`, `august_retest`, and `august_review`.

---

## 4. `.august-cyber/` On-Disk Artifacts

- `.august-cyber/finding.json`: Active primary finding with `title`, `request`, `response`, `source`, `line`, and `retest { address, owner_request }`.
- `.august-cyber/findings.json`: Array of all confirmed findings from multi-route autonomous runs.
- `.august-cyber/reviews.json`: Persistent human review map keyed by 16-char SHA-256 observation fingerprint.
- `.august-cyber/trajectories.jsonl`: Append-only SHA-256 hash-chained RL trajectory log (`exploit_verified` -> `patch_and_retest_verified`).
- `.august-cyber/backups/<hash>.bak`: Pre-patch file snapshots for deterministic rollback.

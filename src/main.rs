use std::{
    collections::BTreeMap,
    io::{self, Write as _},
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
};

use anyhow::{Context as _, Result};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;

use august_cli::{
    agent::{run_attack, run_fix, run_sandbox_attack},
    auth::{
        DEFAULT_API_BASE, LlmProvider, PendingAgentAuth, account_api_request, agent_auth_register,
        agent_auth_verify, credential_source_label, default_config_dir, load_credentials,
        load_pending_auth, redact_key, remove_credentials, remove_pending_auth,
        resolve_llm_credentials, save_credentials, save_credentials_ex, save_pending_auth,
        verify_provider_models, verify_remote_models,
    },
    autonomous::AutonomousTarget,
    banner::Style,
    discovery::{changed_files_since, discover_surface},
    finding::{FINDING_PATH, RetestVerdict, TRAJECTORY_PATH, load_finding, replay_finding},
    mcp::serve_stdio,
    planner::{MultiAgentConfig, run_autonomous_retest, run_multi_agent_attack},
    pqc::{
        PqcFormat, PqcScanOptions, render_cbom, render_html, render_json, render_terminal,
        run_pqc_scan, write_report_file,
    },
    recon::{run_local_recon, start_recording_proxy_on},
    sandbox::{
        create_challenge, create_sandbox, exec_in_sandbox, fetch_evidence,
        list_sandboxes_and_targets, stop_sandbox, verify_target,
    },
    sarif::{build_sarif_report, write_sarif_file},
    scanner::{Review, load as load_scanner_imports, run_local_scanners, save_review_decision},
    session_db::SessionDb,
    skills::load_skills,
};

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum OutputFormat {
    #[value(alias = "terminal")]
    Text,
    Json,
    Sarif,
    Cbom,
    Html,
}

#[derive(Clone, Copy, ValueEnum)]
enum ProviderChoice {
    #[value(alias = "august")]
    Cybercart,
    Openai,
    #[value(alias = "claude")]
    Anthropic,
    Openrouter,
    #[value(alias = "google")]
    Gemini,
    #[value(alias = "local")]
    Ollama,
}

impl From<ProviderChoice> for LlmProvider {
    fn from(choice: ProviderChoice) -> Self {
        match choice {
            ProviderChoice::Cybercart => LlmProvider::Cybercart,
            ProviderChoice::Openai => LlmProvider::Openai,
            ProviderChoice::Anthropic => LlmProvider::Anthropic,
            ProviderChoice::Openrouter => LlmProvider::Openrouter,
            ProviderChoice::Gemini => LlmProvider::Gemini,
            ProviderChoice::Ollama => LlmProvider::Ollama,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "august",
    version,
    about = "August Cyber · autonomous offensive testing, auto-patching, and byte-exact retest CLI",
    disable_help_subcommand = true
)]
struct Cli {
    #[arg(long, global = true, help = "Target project directory (defaults to current working directory)")]
    project: Option<PathBuf>,

    #[arg(long, global = true, help = "Emit machine-readable JSON output")]
    json: bool,

    #[arg(long, global = true, value_enum, help = "Output format (text/terminal, json, sarif, cbom, or html)")]
    format: Option<OutputFormat>,

    #[arg(long, global = true, help = "Optional file path to write SARIF 2.1.0 results (for GitHub Code Scanning)")]
    sarif: Option<PathBuf>,

    #[arg(long, global = true, help = "Disable ANSI terminal colors")]
    no_color: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Clone, Copy, ValueEnum)]
enum ReviewChoice {
    #[value(alias = "confirmed")]
    Confirm,
    #[value(alias = "dismissed")]
    Dismiss,
    Candidate,
}

impl From<ReviewChoice> for Review {
    fn from(choice: ReviewChoice) -> Self {
        match choice {
            ReviewChoice::Confirm => Review::Confirmed,
            ReviewChoice::Dismiss => Review::Dismissed,
            ReviewChoice::Candidate => Review::Candidate,
        }
    }
}

#[derive(Subcommand)]
enum AuthCommands {
    #[command(about = "Start headless signup or login via 6-digit email OTP (no browser needed)")]
    Register {
        #[arg(long, help = "Email address for verification code")]
        email: String,

        #[arg(long, help = "Workspace name for a new account")]
        name: Option<String>,

        #[arg(long, default_value = "Agent CLI", help = "Label for the issued API key")]
        label: String,

        #[arg(long, value_delimiter = ',', help = "Comma-separated operational scopes (inference,sandboxes,targets:verify,usage:read,account:read)")]
        scopes: Option<Vec<String>>,

        #[arg(long, help = "Accept current CyberCART terms for new account creation")]
        accept_terms: bool,

        #[arg(long, default_value = DEFAULT_API_BASE, help = "August API base URL")]
        api_base: String,
    },

    #[command(about = "Verify the 6-digit emailed OTP code and store the minted API key")]
    Verify {
        #[arg(help = "6-digit verification code from email")]
        code: String,

        #[arg(long, help = "Override claim_token (defaults to pending-auth.json)")]
        claim_token: Option<String>,

        #[arg(long, help = "Accept current CyberCART terms for new account creation")]
        accept_terms: bool,

        #[arg(long, help = "Override API base URL")]
        api_base: Option<String>,
    },

    #[command(about = "Inspect active credentials, key scopes, and workspace balance")]
    Status,
}

#[derive(Subcommand)]
enum AccountCommands {
    #[command(about = "Show workspace details, balance, limits, and active key scopes")]
    Status,

    #[command(about = "Update workspace name or monthly spend limit (requires account:write or admin)")]
    Settings {
        #[arg(long, help = "New workspace name")]
        name: Option<String>,

        #[arg(long, help = "Monthly spend limit in USD microdollars (use 0 to clear)")]
        monthly_limit_micros: Option<u64>,
    },

    #[command(about = "View recent workspace audit events (requires account:read or admin)")]
    Audit {
        #[arg(long, default_value_t = 25, help = "Maximum entries (1..=100)")]
        limit: u32,
    },
}

#[derive(Subcommand)]
enum KeysCommands {
    #[command(about = "List workspace API keys and their scopes")]
    List,

    #[command(about = "Mint a new standard or admin API key (requires keys:manage or admin)")]
    Create {
        #[arg(long, help = "Key label")]
        label: String,

        #[arg(long, help = "Create a full-access admin key (acrt_admin_...; requires admin caller)")]
        admin: bool,

        #[arg(long, value_delimiter = ',', help = "Comma-separated scopes for a standard key")]
        scopes: Option<Vec<String>>,

        #[arg(long, help = "Optional key TTL in seconds (min 60)")]
        expires_in: Option<u64>,
    },

    #[command(about = "Revoke an API key by ID (requires keys:manage or admin)")]
    Revoke {
        #[arg(help = "Key ID (key_...)")]
        id: String,
    },
}

#[derive(Subcommand)]
enum BillingCommands {
    #[command(about = "Show workspace balance, available credit packs, MPP status, and recent orders")]
    Status,

    #[command(about = "Initiate a credit top-up (Stripe checkout or MPP 402 challenge)")]
    Topup {
        #[arg(long, help = "Credit pack amount in USD cents (for example 2500 for $25)")]
        amount_cents: u64,

        #[arg(long, help = "Request Machine Payments Protocol (HTTP 402) challenge when enabled")]
        mpp: bool,
    },

    #[command(about = "Reconcile a pending credit order against Stripe")]
    Reconcile {
        #[arg(help = "Order ID (order_...)")]
        order_id: String,
    },
}

#[derive(Subcommand)]
enum SandboxCommands {
    #[command(about = "Issue a DNS TXT / .well-known ownership challenge for a target domain")]
    Challenge {
        #[arg(help = "Target staging or app domain (for example staging.yourcompany.com)")]
        domain: String,
    },
    #[command(about = "Verify domain ownership so scope-locked sandboxes can target it")]
    Verify {
        #[arg(help = "Target domain to verify")]
        domain: String,
    },
    #[command(about = "List verified domains and workspace sandboxes")]
    List,
    #[command(about = "Launch a new scope-locked cloud Linux VM pinned to a verified domain")]
    Create {
        #[arg(long, help = "Verified target domain")]
        target: String,
        #[arg(long, default_value = "small", help = "Instance size: small, default, or large")]
        size: String,
        #[arg(long, default_value_t = 900, help = "Maximum active lifetime in seconds")]
        ttl: u32,
        #[arg(long, help = "Optional label")]
        label: Option<String>,
    },
    #[command(about = "Execute a command as unprivileged runner inside a scope-locked sandbox")]
    Exec {
        #[arg(help = "Sandbox ID (sbx_...)")]
        id: String,
        #[arg(long, default_value_t = 30, help = "Command timeout in seconds")]
        timeout: u32,
        #[arg(last = true, required = true, help = "Command tokens after '--'")]
        command: Vec<String>,
    },
    #[command(about = "Stop a running sandbox and settle per-second usage")]
    Stop {
        #[arg(help = "Sandbox ID (sbx_...)")]
        id: String,
    },
    #[command(about = "Export SHA-256 hash-chained command and network evidence JSON")]
    Evidence {
        #[arg(help = "Sandbox ID (sbx_...)")]
        id: String,
        #[arg(long, help = "Optional output file path")]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum SessionCommands {
    #[command(about = "Show exploration DAG, discovered assets, hypotheses, permission matrix, findings, and pending approvals")]
    Status {
        #[arg(long, help = "Specific session ID (defaults to latest session)")]
        session: Option<String>,
    },

    #[command(about = "Inspect the persistent hypothesis state machine (OPEN -> TESTING -> VERIFIED/REFUTED/PIVOT)")]
    Hypotheses {
        #[arg(long, help = "Specific session ID (defaults to latest session)")]
        session: Option<String>,

        #[arg(long, help = "Filter by state (OPEN, TESTING, VERIFIED, REFUTED, PIVOT)")]
        state: Option<String>,
    },

    #[command(about = "Search captured HTTP traffic or inspect a specific tx_id wire transcript")]
    Traffic {
        #[arg(long, help = "Specific session ID (defaults to latest session)")]
        session: Option<String>,

        #[arg(long, help = "Inspect full request/response wire transcript for a single tx_id")]
        tx: Option<u64>,

        #[arg(long, help = "Filter by path substring")]
        path: Option<String>,

        #[arg(long, help = "Filter by HTTP status code")]
        status: Option<u16>,

        #[arg(long, help = "Filter by response body substring")]
        body: Option<String>,

        #[arg(long, default_value_t = 30, help = "Maximum rows to return")]
        limit: usize,
    },

    #[command(about = "Inject a live steering hint for active or resumed autonomous workers")]
    Hint {
        #[arg(help = "Hint message to steer active agents")]
        text: String,

        #[arg(long, help = "Specific session ID (defaults to latest session)")]
        session: Option<String>,
    },

    #[command(about = "Approve a pending interactive PolicyGuard request by ID")]
    Approve {
        #[arg(help = "Approval request ID")]
        id: i64,

        #[arg(long, help = "Optional decision note")]
        note: Option<String>,
    },

    #[command(about = "Deny a pending interactive PolicyGuard request by ID")]
    Deny {
        #[arg(help = "Approval request ID")]
        id: i64,

        #[arg(long, help = "Optional decision note")]
        note: Option<String>,
    },
}

#[derive(Subcommand)]
enum Commands {
    #[command(about = "Save API key for CyberCART or BYOK providers (openai, anthropic, openrouter, gemini, ollama)")]
    Login {
        #[arg(long, value_enum, default_value_t = ProviderChoice::Cybercart, help = "LLM provider (cybercart, openai, anthropic, openrouter, gemini, ollama)")]
        provider: ProviderChoice,

        #[arg(long, help = "Provider API key (prompts interactively if omitted; optional for ollama)")]
        key: Option<String>,

        #[arg(long, help = "Optional API base URL override (defaults to provider's official base URL)")]
        api_base: Option<String>,

        #[arg(long, help = "Optional default model ID to save for this provider")]
        model: Option<String>,

        #[arg(long, help = "Save credentials locally without live verification (marked verified=false)")]
        offline: bool,
    },

    #[command(about = "Remove locally stored CyberCART credentials")]
    Logout,

    #[command(visible_alias = "update", about = "Check for or install the latest August CLI release")]
    Upgrade {
        #[arg(long, help = "Only check whether a newer CLI release is available without installing")]
        check: bool,
    },

    #[command(about = "Show workspace, surface discovery, credential, finding, and trajectory status")]
    Status,

    #[command(about = "Autonomously map API routes, auth hints, RLS policies, and MCP tools in the repo")]
    Routes {
        #[arg(long, default_value = "2002", help = "Sample ID substituted into parameterized routes")]
        sample_id: String,

        #[arg(long, help = "Only inspect files modified since a git ref (for example origin/main)")]
        changed_since: Option<String>,
    },

    #[command(about = "Inspect recorded .august-cyber/finding.json and sanitized scanner observations")]
    Findings,

    #[command(about = "Replay captured HTTP/1.1 finding or run isolated autonomous Retester (--agent)")]
    Retest {
        #[arg(long, help = "Run isolated autonomous CyberCART Retester agent with strict 3-state verdict")]
        agent: bool,

        #[arg(long, help = "Finding ID from .august-cyber/session.sqlite (defaults to latest open finding)")]
        finding_id: Option<i64>,

        #[arg(long, help = "Authorized loopback target socket for --agent retest")]
        address: Option<SocketAddr>,

        #[arg(long, help = "Verified remote https:// staging origin for --agent retest via Sandbox")]
        sandbox: Option<String>,

        #[arg(long, value_enum, help = "LLM provider override (cybercart, openai, anthropic, openrouter, gemini, ollama)")]
        provider: Option<ProviderChoice>,

        #[arg(long, default_value = "august-cybercart-pro", help = "Model ID for --agent retest (auto-mapped for BYOK providers)")]
        model: String,
    },

    #[command(about = "Run local scanner suite (or import .august-cyber/*.jsonl) with secret scrubbing")]
    Scan,

    #[command(about = "Persist human review state (confirm, dismiss, candidate) on a scanner observation")]
    Review {
        #[arg(help = "1-based observation number or fingerprint prefix")]
        selector: String,

        #[arg(value_enum, help = "Review verdict to persist in .august-cyber/reviews.json")]
        decision: ReviewChoice,
    },

    #[command(about = "Autonomously discover and probe routes locally (--address) or via cloud Sandbox (--sandbox)")]
    Attack {
        #[arg(long, help = "Authorized loopback target socket (127.0.0.1:port, localhost:port, or [::1]:port)")]
        address: Option<String>,

        #[arg(long, help = "Verified remote https:// staging URL to probe inside a scope-locked August Sandbox")]
        sandbox: Option<String>,

        #[arg(long, help = "Run full multi-agent CyberCART Planner + Parallel Workers + Reporter + SessionDb")]
        agent: bool,

        #[arg(long, default_value_t = 3, help = "Parallel autonomous worker count for --agent mode (1..=6)")]
        workers: usize,

        #[arg(long, value_enum, help = "LLM provider override (cybercart, openai, anthropic, openrouter, gemini, ollama)")]
        provider: Option<ProviderChoice>,

        #[arg(long, default_value = "august-cybercart-pro", help = "Model ID for --agent mode (auto-mapped for BYOK providers)")]
        model: String,

        #[arg(long, default_value_t = 10, help = "Maximum turns per worker intent in --agent mode (2..=25)")]
        max_turns: usize,

        #[arg(long, help = "Optional focus objective for --agent mode")]
        goal: Option<String>,

        #[arg(long, help = "Allow state-mutating DELETE/destructive probes in --agent mode (disposable staging only)")]
        allow_writes: bool,

        #[arg(long, help = "Pause gated write actions for live human approval via 'august session approve' instead of instant deny")]
        interactive_approvals: bool,

        #[arg(long, help = "Resume an existing SessionDb session ID (e.g. sess_...)")]
        resume: Option<String>,

        #[arg(long = "role", help = "Named role header for multi-role permission matrix (repeatable, e.g. --role admin='Authorization: Bearer ...')")]
        roles: Vec<String>,

        #[arg(long, env = "AUGUST_BROWSER_RECON_URL", help = "Optional Cloudflare Browser Run worker URL for remote SPA recon")]
        browser_recon_url: Option<String>,

        #[arg(long, env = "AUGUST_BROWSER_RECON_TOKEN", help = "Optional Bearer token for Cloudflare Browser Run worker")]
        browser_recon_token: Option<String>,

        #[arg(long, help = "Optional specific route path (when omitted, discovers routes from codebase)")]
        path: Option<String>,

        #[arg(long, help = "Cross-account test header (for example 'X-Demo-User: 1001')")]
        actor_a: Option<String>,

        #[arg(long, help = "Legitimate owner control header (for example 'X-Demo-User: 1002')")]
        actor_b: Option<String>,

        #[arg(long, default_value = "2002", help = "Sample resource ID for parameterized routes")]
        sample_id: String,

        #[arg(long, help = "Only attack routes modified since git ref (for example origin/main)")]
        changed_since: Option<String>,

        #[arg(long, default_value_t = 16, help = "Maximum discovered routes to probe")]
        max_routes: usize,

        #[arg(long, help = "Optional relative source location 'path/to/file:line' when --path is given")]
        source: Option<String>,

        #[arg(long, help = "Optional finding title override")]
        title: Option<String>,

        #[arg(long, help = "Skip CyberCART model hypothesis call")]
        offline: bool,
    },

    #[command(about = "Synthesize a minimal source patch with automatic rollback on failed retest")]
    Fix {
        #[arg(long, value_enum, help = "LLM provider override (cybercart, openai, anthropic, openrouter, gemini, ollama)")]
        provider: Option<ProviderChoice>,

        #[arg(long, default_value = "august-cybercart-pro", help = "Model ID (auto-mapped for BYOK providers)")]
        model: String,

        #[arg(long, help = "Write the patch to disk (creates backup in .august-cyber/backups/)")]
        apply: bool,

        #[arg(long, help = "Run byte-exact retest after patching and roll back automatically if still exposed")]
        verify: bool,

        #[arg(long, help = "Optional shell command to rebuild/reload your local server before retesting")]
        reload_cmd: Option<String>,

        #[arg(long, default_value_t = 2, help = "Maximum CyberCART self-correction attempts (1..=5)")]
        max_attempts: usize,
    },

    #[command(about = "Pull-request CI gate: attacks changed routes + replays findings, failing (exit 2) if exposed")]
    Ci {
        #[arg(long, help = "Authorized loopback target socket (127.0.0.1:port, localhost:port, or [::1]:port)")]
        address: String,

        #[arg(long, help = "Cross-account test header (for example 'X-Demo-User: 1001')")]
        actor_a: String,

        #[arg(long, help = "Legitimate owner control header (for example 'X-Demo-User: 1002')")]
        actor_b: String,

        #[arg(long, help = "Git base ref to diff against (for example origin/main)")]
        base: Option<String>,

        #[arg(long, default_value = "2002", help = "Sample resource ID for parameterized routes")]
        sample_id: String,

        #[arg(long, help = "Skip CyberCART model calls")]
        offline: bool,
    },

    #[command(about = "Headless agent signup/login via email OTP (no browser required)")]
    Auth {
        #[command(subcommand)]
        action: AuthCommands,
    },

    #[command(about = "Inspect or configure your August Cyber workspace via API key")]
    Account {
        #[command(subcommand)]
        action: AccountCommands,
    },

    #[command(about = "List, mint, and revoke scoped or admin API keys")]
    Keys {
        #[command(subcommand)]
        action: KeysCommands,
    },

    #[command(about = "Check balance and initiate or reconcile credit top-ups")]
    Billing {
        #[command(subcommand)]
        action: BillingCommands,
    },

    #[command(about = "Manage scope-locked August Sandboxes, domain proofs, and signed evidence")]
    Sandbox {
        #[command(subcommand)]
        action: SandboxCommands,
    },

    #[command(about = "Run two-layer SPA & JS chunk endpoint recon or launch a scope-locked local recording proxy")]
    Recon {
        #[arg(long, help = "Authorized loopback target socket (127.0.0.1:port, localhost:port, or [::1]:port)")]
        address: String,

        #[arg(long, default_value_t = 10, help = "Maximum same-origin JS chunks to harvest (1..=16)")]
        max_chunks: usize,

        #[arg(long, help = "Optional localhost port to run a scope-locked recording HTTP proxy (for example 8788)")]
        proxy_port: Option<u16>,
    },

    #[command(about = "List built-in and custom (.august-cyber/skills/*.md) attack playbooks")]
    Skills,

    #[command(about = "Inspect .august-cyber/session.sqlite DAG, assets, traffic, and live hints/approvals in CLI")]
    Session {
        #[command(subcommand)]
        command: SessionCommands,
    },

    #[command(about = "Start stdio Model Context Protocol (MCP) server for Cursor, VS Code, Zed, or Devin")]
    Mcp,

    #[command(
        about = "60-second Post-Quantum Cryptography (PQC) readiness scanner: repo/config inventory, optional TLS/SSH/MCP probes, CycloneDX 1.6 CBOM & HTML reports",
        after_help = "Examples:\n  august pqc .\n  august pqc --repo ./backend --format cbom --out cbom.json\n  august pqc --target api.example.com --ssh bastion.example.com --mcp https://mcp.example.com/mcp\n  august pqc . --format html --out pqc-report.html"
    )]
    Pqc {
        #[arg(help = "Local repository or directory path to inventory (optional; defaults to workspace when no live probes are specified)")]
        path: Option<PathBuf>,

        #[arg(long, help = "Explicit repository or config directory path to inventory")]
        repo: Option<PathBuf>,

        #[arg(long = "target", value_name = "HOST[:PORT]", help = "Opt-in read-only live TLS probe (checks TLS 1.3, X25519MLKEM768 hybrid KEX, cert alg, CDN edge)")]
        targets: Vec<String>,

        #[arg(long = "ssh", value_name = "HOST[:PORT]", help = "Opt-in read-only live SSH KEXINIT probe (checks mlkem768x25519-sha256 / sntrup761x25519-sha512 & host keys)")]
        ssh_targets: Vec<String>,

        #[arg(long = "mcp", value_name = "URL", help = "Opt-in read-only live MCP endpoint probe (TLS PQ hybrid KEX + OAuth/JWKS signing algorithms)")]
        mcp_targets: Vec<String>,

        #[arg(long, value_name = "PATH", help = "Write rendered output (terminal, json, cbom, or html) to a file")]
        out: Option<PathBuf>,

        #[arg(long, default_value_t = 8, help = "Per-probe network timeout in seconds (1..=30)")]
        timeout: u64,

        #[arg(long, default_value_t = 25_000, help = "Maximum repository files to scan")]
        max_files: usize,
    },
}

fn print_overview(style: Style) {
    println!("{}", style.render_banner(env!("CARGO_PKG_VERSION")));
    println!("   {}", style.bright("Quick commands"));
    println!(
        "     {}   {}",
        style.copper("august auth register    "),
        style.muted("Headless agent signup/login via 6-digit email OTP")
    );
    println!(
        "     {}   {}",
        style.copper("august login            "),
        style.muted("Connect an existing CyberCART API key (acrt_ / acrt_admin_)")
    );
    println!(
        "     {}   {}",
        style.copper("august keys / billing   "),
        style.muted("Manage scoped/admin keys, balance, and credit top-ups")
    );
    println!(
        "     {}   {}",
        style.copper("august routes           "),
        style.muted("Map API routes, auth guards, RLS policies, and MCP tools")
    );
    println!(
        "     {}   {}",
        style.copper("august attack ...       "),
        style.muted("Autonomously probe routes and record .august-cyber/finding.json")
    );
    println!(
        "     {}   {}",
        style.copper("august fix --apply      "),
        style.muted("Auto-patch via CyberCART, verify 200 -> 403, log RL trace")
    );
    println!(
        "     {}   {}",
        style.copper("august retest           "),
        style.muted("Replay captured HTTP/1.1 bytes + owner control check")
    );
    println!(
        "     {}   {}",
        style.copper("august ci ...           "),
        style.muted("GitHub PR gate: attack changed routes and block exposed merges")
    );
    println!(
        "     {}   {}",
        style.copper("august sandbox ...      "),
        style.muted("Verify target domains and run scope-locked cloud VMs")
    );
    println!(
        "     {}   {}",
        style.copper("august pqc              "),
        style.muted("60-second PQC readiness scanner, CycloneDX 1.6 CBOM & HTML report")
    );
    println!(
        "     {}   {}",
        style.copper("august mcp              "),
        style.muted("Expose August tools to Cursor, VS Code, or Zed over stdio\n")
    );
    println!(
        "   {}",
        style.muted("Run 'august --help' or 'august <command> --help' for flags.")
    );
}

fn prompt_for_key() -> Result<String> {
    print!("Enter CyberCART API key (acrt_...): ");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .context("Cannot read API key from stdin")?;
    Ok(input.trim().to_string())
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    let emit_json = cli.json || cli.format == Some(OutputFormat::Json);
    let emit_sarif_stdout = cli.format == Some(OutputFormat::Sarif);
    let sarif_out_path = cli.sarif.clone();
    let style = if emit_json || emit_sarif_stdout {
        Style::plain()
    } else {
        Style::detect(cli.no_color)
    };

    let explicit_project = cli.project.is_some();
    let project_root = match cli.project {
        Some(dir) => dir,
        None => std::env::current_dir().context("Cannot determine current working directory")?,
    };

    let Some(command) = cli.command else {
        if emit_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "name": "august",
                    "version": env!("CARGO_PKG_VERSION"),
                    "commands": ["auth", "account", "keys", "billing", "login", "logout", "upgrade", "status", "routes", "findings", "retest", "scan", "review", "attack", "fix", "ci", "sandbox", "recon", "skills", "session", "mcp", "pqc"]
                }))?
            );
        } else {
            print_overview(style);
        }
        return Ok(ExitCode::SUCCESS);
    };

    match command {
        Commands::Login {
            provider,
            key,
            api_base,
            model,
            offline,
        } => {
            let prov: LlmProvider = provider.into();
            let resolved_base = api_base.unwrap_or_else(|| prov.default_api_base().to_string());
            let resolved_key = if prov == LlmProvider::Ollama {
                key.unwrap_or_else(|| "ollama-local-no-key".to_string())
            } else {
                match key.or_else(|| std::env::var(prov.env_var_name()).ok()) {
                    Some(provided) if !provided.trim().is_empty() => provided,
                    _ => prompt_for_key()?,
                }
            };
            let models = if offline {
                Vec::new()
            } else {
                verify_provider_models(prov, &resolved_base, &resolved_key)?
            };
            let config_dir = default_config_dir()?;
            let saved_path = save_credentials_ex(
                &config_dir,
                prov,
                &resolved_key,
                &resolved_base,
                model.clone(),
                !offline,
            )?;
            let preview = if prov == LlmProvider::Ollama {
                "local".to_string()
            } else {
                redact_key(&resolved_key)
            };

            if emit_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "provider": prov.as_str(),
                        "key_preview": preview,
                        "api_base": resolved_base,
                        "default_model": model.as_deref().unwrap_or_else(|| prov.default_model()),
                        "verified": !offline,
                        "models": models,
                        "credentials_path": saved_path
                    }))?
                );
            } else {
                println!("{}", style.render_banner(env!("CARGO_PKG_VERSION")));
                println!(
                    "   {} Saved {} credentials ({}) -> {}",
                    style.ok("[OK]"),
                    style.bright(prov.label()),
                    style.bright(&preview),
                    style.muted(&saved_path.display().to_string())
                );
                if offline {
                    println!(
                        "   {} Saved with --offline (verified=false; run without --offline to verify against {})",
                        style.warn("[UNVERIFIED]"),
                        resolved_base
                    );
                } else {
                    println!(
                        "   {} Verified {} ({}) · models: {}",
                        style.ok("[OK]"),
                        prov.label(),
                        style.bright(&resolved_base),
                        if models.is_empty() {
                            "none listed".to_string()
                        } else {
                            models.iter().take(6).cloned().collect::<Vec<_>>().join(", ")
                        }
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Logout => {
            let config_dir = default_config_dir()?;
            let removed = remove_credentials(&config_dir)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "ok": true, "removed": removed }))?
                );
            } else if removed {
                println!("{} Removed stored CyberCART credentials.", style.ok("[OK]"));
            } else {
                println!("{} No stored credentials found.", style.muted("[INFO]"));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Upgrade { check } => {
            let current = env!("CARGO_PKG_VERSION");
            let installer_url = "https://api.august.so/install";
            let client = reqwest::blocking::Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .build()?;
            let script = client
                .get(installer_url)
                .send()
                .context("Failed reaching https://api.august.so/install")?
                .error_for_status()
                .context("Installer endpoint returned non-200 status")?
                .text()?;
            let latest = script
                .lines()
                .find_map(|line| {
                    let rest = line.trim().strip_prefix("VERSION=\"${AUGUST_VERSION:-")?;
                    rest.strip_suffix("}\"")
                })
                .unwrap_or("unknown")
                .to_string();
            let parse_ver = |v: &str| -> (u32, u32, u32) {
                let mut parts = v.trim().trim_start_matches('v').split('.').map(|s| s.parse::<u32>().unwrap_or(0));
                (parts.next().unwrap_or(0), parts.next().unwrap_or(0), parts.next().unwrap_or(0))
            };
            let up_to_date = latest == "unknown" || parse_ver(&latest) <= parse_ver(current);

            if check || up_to_date {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "current": current,
                            "latest": latest,
                            "up_to_date": up_to_date,
                        }))?
                    );
                } else if up_to_date {
                    println!(
                        "{} august {} is already the latest version.",
                        style.ok("[OK]"),
                        current
                    );
                } else {
                    println!(
                        "{} New version available: {} -> {} (run 'august upgrade' or 'brew upgrade augstai/tap/august')",
                        style.warn("[UPDATE]"),
                        current,
                        latest
                    );
                }
                return Ok(ExitCode::SUCCESS);
            }

            if !cli.json {
                println!(
                    "{} Upgrading august {} -> {} via {}...",
                    style.muted("[INFO]"),
                    current,
                    latest,
                    installer_url
                );
            }
            let status = std::process::Command::new("sh")
                .arg("-c")
                .arg("curl -fsSL https://api.august.so/install | sh")
                .status()
                .context("Failed running August CLI installer")?;
            if !status.success() {
                anyhow::bail!("Installer exited with status {}", status);
            }
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "upgraded": true,
                        "from": current,
                        "to": latest,
                    }))?
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Status => {
            let config_dir = default_config_dir()?;
            let creds = resolve_llm_credentials(&config_dir, None)?;
            let surface = discover_surface(&project_root, "2002", None).unwrap_or_default();
            let has_finding = project_root.join(FINDING_PATH).is_file();
            let imports = load_scanner_imports(&project_root);
            let trajectory_count = std::fs::read_to_string(project_root.join(TRAJECTORY_PATH))
                .map(|text| text.lines().filter(|line| !line.trim().is_empty()).count())
                .unwrap_or(0);

            if emit_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "project": project_root,
                        "configured": creds.is_some(),
                        "authenticated": creds.as_ref().is_some_and(|c| c.verified),
                        "verified": creds.as_ref().is_some_and(|c| c.verified),
                        "provider": creds.as_ref().map(|c| c.provider.as_str()),
                        "credential_source": creds.as_ref().map(credential_source_label),
                        "api_base": creds.as_ref().map(|c| &c.api_base),
                        "key_preview": creds.as_ref().map(|c| redact_key(&c.api_key)),
                        "routes_discovered": surface.routes.len(),
                        "truncated": surface.truncated,
                        "rls_policies": surface.rls_tables.len(),
                        "mcp_tools": surface.mcp_tools.len(),
                        "sink_leads": surface.sink_leads.len(),
                        "has_finding": has_finding,
                        "scanner_files_loaded": imports.files_loaded,
                        "scanner_observations": imports.observations.len(),
                        "trajectory_events": trajectory_count
                    }))?
                );
            } else {
                println!("{}", style.render_banner(env!("CARGO_PKG_VERSION")));
                println!("   Project       {}", style.bright(&project_root.display().to_string()));
                match creds {
                    Some(c) if c.verified => println!(
                        "   LLM Provider  {} ({} · {} · {} · {})",
                        style.ok("verified"),
                        c.provider.label(),
                        credential_source_label(&c),
                        redact_key(&c.api_key),
                        c.api_base
                    ),
                    Some(c) => println!(
                        "   LLM Provider  {} ({} · {} · {} · saved --offline)",
                        style.warn("unverified"),
                        c.provider.label(),
                        credential_source_label(&c),
                        redact_key(&c.api_key)
                    ),
                    None => println!(
                        "   LLM Provider  {} (set OPENAI_API_KEY / ANTHROPIC_API_KEY / OPENROUTER_API_KEY / OLLAMA_HOST or run 'august login')",
                        style.warn("not configured")
                    ),
                }
                println!(
                    "   Repo surface  {} route(s) · {} RLS policy line(s) · {} MCP tool(s) · {} sink lead(s)",
                    surface.routes.len(),
                    surface.rls_tables.len(),
                    surface.mcp_tools.len(),
                    surface.sink_leads.len()
                );
                println!(
                    "   Finding       {}",
                    if has_finding {
                        style.warn("recorded (.august-cyber/finding.json)")
                    } else {
                        style.muted("none")
                    }
                );
                println!(
                    "   Observations  {} across {} scanner file(s)",
                    imports.observations.len(),
                    imports.files_loaded
                );
                println!("   RL Traces     {} event(s)\n", trajectory_count);
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Routes {
            sample_id,
            changed_since,
        } => {
            let filter = match &changed_since {
                Some(base) => Some(changed_files_since(&project_root, base)?),
                None => None,
            };
            let surface = discover_surface(&project_root, &sample_id, filter.as_ref())?;
            let sarif_doc = if emit_sarif_stdout || sarif_out_path.is_some() {
                Some(build_sarif_report(&[], Some(&surface)))
            } else {
                None
            };
            if let (Some(path), Some(doc)) = (&sarif_out_path, &sarif_doc) {
                write_sarif_file(path, doc)?;
            }
            if emit_sarif_stdout
                && let Some(doc) = sarif_doc
            {
                println!("{}", serde_json::to_string_pretty(&doc)?);
                return Ok(ExitCode::SUCCESS);
            }
            if emit_json {
                println!("{}", serde_json::to_string_pretty(&surface)?);
                return Ok(ExitCode::SUCCESS);
            }
            println!("{}", style.render_banner(env!("CARGO_PKG_VERSION")));
            println!(
                "   Scanned {} source file(s) · discovered {} route(s)\n",
                surface.files_scanned,
                surface.routes.len()
            );
            if surface.truncated {
                println!(
                    "   {} Scan cap reached: skipped {} additional source file(s).\n",
                    style.warn("[TRUNCATED]"),
                    surface.files_skipped_by_cap
                );
            }
            for (idx, route) in surface.routes.iter().enumerate() {
                let guard_badge = if route.sibling_rbac_outlier {
                    style.danger("[sibling-rbac-outlier]")
                } else if route.has_auth_hint {
                    style.ok("[auth-hint]")
                } else {
                    style.warn("[no-guard-seen]")
                };
                let padded_method = format!("{:<6}", route.method);
                let padded_path = format!("{:<32}", route.pattern);
                println!(
                    "   {:>3}. {} {} {:<22} {}:{} ({})",
                    idx + 1,
                    style.copper(&padded_method),
                    style.bright(&padded_path),
                    guard_badge,
                    route.source,
                    route.line,
                    route.framework
                );
            }
            if !surface.sink_leads.is_empty() {
                println!("\n   {} ({})", style.danger("Security sink leads"), surface.sink_leads.len());
                for lead in surface.sink_leads.iter().take(15) {
                    println!("     · {}", style.bright(lead));
                }
            }
            if !surface.rls_tables.is_empty() {
                println!("\n   {} ({})", style.bright("RLS statements"), surface.rls_tables.len());
                for row in surface.rls_tables.iter().take(10) {
                    println!("     · {}", style.muted(row));
                }
            }
            if !surface.mcp_tools.is_empty() {
                println!("\n   {} ({})", style.bright("MCP tools"), surface.mcp_tools.len());
                for tool in surface.mcp_tools.iter().take(10) {
                    println!("     · {}", style.muted(tool));
                }
            }
            println!();
            Ok(ExitCode::SUCCESS)
        }

        Commands::Findings => {
            let finding = load_finding(&project_root).ok();
            let imports = load_scanner_imports(&project_root);
            let finding_slice: Vec<_> = finding.iter().map(|rec| rec.finding.clone()).collect();
            if emit_sarif_stdout || sarif_out_path.is_some() {
                let doc = build_sarif_report(&finding_slice, None);
                if let Some(path) = &sarif_out_path {
                    write_sarif_file(path, &doc)?;
                }
                if emit_sarif_stdout {
                    println!("{}", serde_json::to_string_pretty(&doc)?);
                    return Ok(ExitCode::SUCCESS);
                }
            }

            if emit_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "finding": finding.as_ref().map(|rec| &rec.finding),
                        "observations": imports.observations,
                        "notices": imports.notices
                    }))?
                );
                return Ok(ExitCode::SUCCESS);
            }

            println!("{}", style.render_banner(env!("CARGO_PKG_VERSION")));
            if let Some(rec) = &finding {
                println!("   {} {}", style.danger("[FINDING]"), style.bright(&rec.finding.title));
                println!("   Source        {}:{}", rec.finding.source, rec.finding.line);
                if let Some(target) = &rec.finding.retest {
                    println!("   Retest target {} (GET loopback + owner control)", target.address);
                }
                println!(
                    "   Captured      {}\n",
                    rec.finding.response.lines().next().unwrap_or("HTTP/1.1")
                );
            } else {
                println!("   {}\n", style.muted("No .august-cyber/finding.json recorded yet."));
            }

            println!(
                "   {} · {}",
                style.bright("Scanner observations"),
                imports.observations.len()
            );
            for notice in &imports.notices {
                println!("     {} {}", style.danger("!"), notice);
            }
            for (idx, obs) in imports.observations.iter().enumerate() {
                let badge = match obs.review {
                    Review::Confirmed => style.danger("[CONFIRMED]"),
                    Review::Dismissed => style.muted("[DISMISSED]"),
                    Review::Candidate => style.warn("[CANDIDATE]"),
                };
                let target_part = if obs.target.is_empty() {
                    String::new()
                } else {
                    format!(" · {}", obs.target)
                };
                println!(
                    "   {:>3}. {} {} · {} · {}{} ({})",
                    idx + 1,
                    badge,
                    obs.scanner,
                    obs.severity,
                    obs.title,
                    target_part,
                    obs.fingerprint
                );
            }
            println!();
            Ok(ExitCode::SUCCESS)
        }

        Commands::Retest {
            agent,
            finding_id,
            address,
            sandbox,
            provider,
            model,
        } => {
            if agent {
                let config_dir = default_config_dir()?;
                let creds = resolve_llm_credentials(&config_dir, provider.map(Into::into))?
                    .context("LLM credentials required for 'august retest --agent'. Set OPENAI_API_KEY / ANTHROPIC_API_KEY / OPENROUTER_API_KEY / OLLAMA_HOST or run 'august login'.")?;
                let outcome = run_autonomous_retest(
                    &project_root,
                    &creds,
                    finding_id,
                    address,
                    sandbox.as_deref(),
                    &model,
                )?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&outcome)?);
                } else {
                    let badge = match outcome.verdict {
                        RetestVerdict::Blocked => style.ok("[FIXED]"),
                        RetestVerdict::StillExposed => style.danger("[REPRODUCED]"),
                        RetestVerdict::Inconclusive => style.warn("[INCONCLUSIVE]"),
                    };
                    println!("\n   {} {}", badge, style.bright(&outcome.finding_title));
                    println!("   State         {}", outcome.state);
                    println!("   Reason        {}", outcome.reason);
                    println!(
                        "   Telemetry     {} turn(s) · {} HTTP probe(s)",
                        outcome.turns_used, outcome.probes_executed
                    );
                    println!();
                }
                return Ok(match outcome.verdict {
                    RetestVerdict::Blocked => ExitCode::SUCCESS,
                    RetestVerdict::StillExposed => ExitCode::from(2),
                    RetestVerdict::Inconclusive => ExitCode::from(3),
                });
            }

            let recorded = load_finding(&project_root)?;

            // Execute the generated executable regression artifact FIRST when present so stateful
            // targets (wallets, one-shot webhooks, ephemeral cursors) are not mutated beforehand
            // by a raw single-request replay. Fall back to raw replay only if no script exists.
            let mut regression_script_path: Option<std::path::PathBuf> = None;
            let mut regression_script_output: Option<String> = None;
            let mut verdict_source = "raw_replay";
            let script_id = august_cli::finding::regression_script_id(&recorded.finding);
            let candidate = recorded
                .root
                .join(".august-cyber")
                .join("regressions")
                .join(format!("{script_id}.sh"));
            let result = if candidate.is_file()
                && let Ok((code, output)) = august_cli::finding::execute_regression_script_for_finding(&candidate, &recorded.finding)
            {
                let v = match code {
                    0 => RetestVerdict::Blocked,
                    1 => RetestVerdict::StillExposed,
                    _ => RetestVerdict::Inconclusive,
                };
                regression_script_path = Some(candidate);
                regression_script_output = Some(output.clone());
                verdict_source = "regression_script";
                august_cli::finding::RetestResult {
                    verdict: v,
                    state: v.canonical_state(),
                    reason: match code {
                        0 => "regression_script_passed",
                        1 => "regression_script_reproduced",
                        2 => "regression_script_owner_control_failed",
                        _ => "regression_script_inconclusive",
                    }
                    .to_string(),
                    summary: v.label(),
                    cross_user_status: None,
                    owner_status: None,
                    response: output,
                    owner_response: String::new(),
                }
            } else {
                replay_finding(&recorded.finding)?
            };

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "verdict": result.verdict,
                        "state": result.state,
                        "reason": result.reason,
                        "summary": result.summary,
                        "cross_user_status": result.cross_user_status,
                        "owner_status": result.owner_status,
                        "response": result.response,
                        "owner_response": result.owner_response,
                        "verdict_source": verdict_source,
                        "regression_script": regression_script_path,
                        "regression_script_output": regression_script_output,
                    }))?
                );
            } else {
                let badge = match result.verdict {
                    RetestVerdict::Blocked => style.ok("[PASS · BLOCKED]"),
                    RetestVerdict::StillExposed => style.danger("[FAIL · EXPOSED]"),
                    RetestVerdict::Inconclusive => style.warn("[INCONCLUSIVE]"),
                };
                println!("\n   {} {}", badge, style.bright(&recorded.finding.title));
                println!("   Verdict       {}", result.summary);
                if let Some(path) = &regression_script_path {
                    println!("   Regression    {} ({})", path.display(), verdict_source);
                    if let Some(output) = &regression_script_output
                        && !output.is_empty()
                    {
                        println!("   Script output {}", output.lines().next().unwrap_or_default());
                    }
                }
                println!(
                    "   Cross-user    {}",
                    result.response.lines().next().unwrap_or_default()
                );
                println!(
                    "   Owner check   {}\n",
                    result.owner_response.lines().next().unwrap_or_default()
                );
            }

            match result.verdict {
                RetestVerdict::Blocked => Ok(ExitCode::SUCCESS),
                RetestVerdict::StillExposed => Ok(ExitCode::from(2)),
                RetestVerdict::Inconclusive => Ok(ExitCode::from(3)),
            }
        }

        Commands::Scan => {
            let (action_summary, imports) = run_local_scanners(&project_root)?;
            let coverage = if imports.files_loaded == 0 {
                "none"
            } else {
                "imported_artifacts_only"
            };
            let warning = if imports.files_loaded == 0 {
                Some("No scanner artifacts found under .august-cyber/imports/. 'august scan' imports existing local scanner outputs and does not run active discovery or exploit probes. Run 'august routes --project .' or 'august attack --address 127.0.0.1:<port> --offline' for active checks.")
            } else {
                None
            };
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "mode": "import_only",
                        "coverage": coverage,
                        "warning": warning,
                        "summary": action_summary,
                        "files_loaded": imports.files_loaded,
                        "observations": imports.observations,
                        "notices": imports.notices
                    }))?
                );
            } else {
                println!("\n   {} {}", style.ok("[SCAN · IMPORT ONLY]"), style.bright(&action_summary));
                println!(
                    "   Loaded {} observation(s) from {} scanner file(s).",
                    imports.observations.len(),
                    imports.files_loaded
                );
                if let Some(msg) = warning {
                    println!("   {} {}", style.warn("[NO COVERAGE]"), msg);
                }
                println!();
                for (idx, obs) in imports.observations.iter().enumerate() {
                    println!(
                        "   {:>3}. [{}] {} · {} · {} ({})",
                        idx + 1,
                        obs.scanner,
                        obs.severity,
                        obs.title,
                        if obs.target.is_empty() { "local" } else { &obs.target },
                        obs.fingerprint
                    );
                }
                for notice in &imports.notices {
                    println!("   {} {}", style.danger("[REJECTED]"), notice);
                }
                println!();
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Review { selector, decision } => {
            let updated = save_review_decision(&project_root, &selector, decision.into())?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                println!(
                    "{} Observation {} ({}) -> {}",
                    style.ok("[UPDATED]"),
                    updated.fingerprint,
                    updated.scanner,
                    updated.review.label()
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Attack {
            address,
            sandbox,
            agent,
            workers,
            provider,
            model,
            max_turns,
            goal,
            allow_writes,
            interactive_approvals,
            resume,
            roles,
            browser_recon_url,
            browser_recon_token,
            path,
            actor_a,
            actor_b,
            sample_id,
            changed_since,
            max_routes,
            source,
            title,
            offline,
        } => {
            let validated_address = match &address {
                Some(raw) => Some(parse_loopback_address(raw)?),
                None => None,
            };
            let config_dir = default_config_dir()?;
            let prov_override: Option<LlmProvider> = provider.map(Into::into);
            let creds = if offline && prov_override != Some(LlmProvider::Ollama) {
                None
            } else {
                resolve_llm_credentials(&config_dir, prov_override)?
            };
            if let Some(c) = &creds
                && !cli.json
            {
                eprintln!(
                    "   Provider      {} ({})",
                    c.provider.label(),
                    credential_source_label(c)
                );
            }

            if agent {
                if offline && prov_override != Some(LlmProvider::Ollama) {
                    anyhow::bail!(
                        "--agent requires an LLM provider and cannot run with --offline unless using local Ollama (--provider ollama). For deterministic offline testing, omit --agent."
                    );
                }
                let active_creds = creds
                    .as_ref()
                    .context("LLM credentials required for --agent. Set OPENAI_API_KEY / ANTHROPIC_API_KEY / OPENROUTER_API_KEY / GEMINI_API_KEY / OLLAMA_HOST, pass --provider ollama, or run 'august login'.")?;
                let target = if let Some(remote_url) = sandbox {
                    let parsed = url::Url::parse(remote_url.trim())
                        .context("Invalid --sandbox URL; expected https://<verified-domain>")?;
                    anyhow::ensure!(
                        parsed.scheme() == "https",
                        "--sandbox target must use https://"
                    );
                    let domain = parsed
                        .host_str()
                        .context("--sandbox URL must include a host")?
                        .to_string();
                    AutonomousTarget::Sandbox {
                        origin: parsed.origin().ascii_serialization(),
                        domain,
                    }
                } else {
                    let sock = validated_address.context(
                        "Pass either --address <127.0.0.1:port|localhost:port|[::1]:port> or --sandbox <https://staging.domain>",
                    )?;
                    AutonomousTarget::Loopback(sock)
                };

                let mut role_map = BTreeMap::new();
                if let Some(a) = &actor_a {
                    role_map.insert("actor_a".to_string(), a.clone());
                }
                if let Some(b) = &actor_b {
                    role_map.insert("actor_b".to_string(), b.clone());
                }
                for raw in roles {
                    if let Some((k, v)) = raw.split_once('=') {
                        let name = k.trim();
                        let header = v.trim();
                        if !name.is_empty() {
                            role_map.insert(name.to_string(), header.to_string());
                        }
                    }
                }

                let outcome = run_multi_agent_attack(
                    &project_root,
                    active_creds,
                    &MultiAgentConfig {
                        target,
                        model,
                        workers,
                        max_turns_per_worker: max_turns,
                        allow_writes,
                        interactive_approvals,
                        roles: role_map,
                        goal,
                        resume_session_id: resume,
                        browser_recon_url,
                        browser_recon_token,
                    },
                )?;

                if emit_sarif_stdout || sarif_out_path.is_some() {
                    let doc = build_sarif_report(&outcome.findings, None);
                    if let Some(p) = &sarif_out_path {
                        write_sarif_file(p, &doc)?;
                    }
                    if emit_sarif_stdout {
                        println!("{}", serde_json::to_string_pretty(&doc)?);
                        return Ok(if outcome.exposed {
                            ExitCode::from(2)
                        } else if outcome.insufficient_coverage {
                            ExitCode::from(4)
                        } else {
                            ExitCode::SUCCESS
                        });
                    }
                }

                if emit_json {
                    println!("{}", serde_json::to_string_pretty(&outcome)?);
                } else {
                    let badge = if outcome.exposed {
                        style.danger("[EXPOSED]")
                    } else if outcome.insufficient_coverage {
                        style.warn("[INSUFFICIENT COVERAGE]")
                    } else {
                        style.ok("[CLEAN]")
                    };
                    println!("\n   {} {}", badge, style.bright(&outcome.summary));
                    println!(
                        "   Session       {} · {} worker(s) · {} intent(s) · {} probe(s) · {} asset(s) · {} anomaly(ies) · {} guard denial(s) · {} compaction(s)",
                        outcome.session_id,
                        outcome.workers_used,
                        outcome.intents_completed,
                        outcome.probes_executed,
                        outcome.assets_discovered,
                        outcome.perm_anomalies,
                        outcome.guard_denials,
                        outcome.compactions
                    );
                    println!(
                        "   Hypotheses    {} total · {} open · {} testing · {} verified · {} refuted · {} pivot · coverage {:.0}%",
                        outcome.hypotheses_total,
                        outcome.hypotheses_open,
                        outcome.hypotheses_testing,
                        outcome.hypotheses_verified,
                        outcome.hypotheses_refuted,
                        outcome.hypotheses_pivot,
                        outcome.coverage_pct
                    );
                    for f in &outcome.findings {
                        println!(
                            "     · [{}] {} ({} traffic ref(s))",
                            f.severity.as_deref().unwrap_or("medium").to_uppercase(),
                            f.title,
                            f.evidence_refs.len()
                        );
                    }
                    if !outcome.regression_scripts.is_empty() {
                        println!("   Regressions   {} executable script(s) in .august-cyber/regressions/", outcome.regression_scripts.len());
                    }
                    println!("   Report        {}", outcome.report_path.display());
                    println!("   Session DB    {}", outcome.db_path.display());
                    println!("   Inspect CLI   august session status --session {}", outcome.session_id);
                    println!();
                }
                return Ok(if outcome.exposed {
                    ExitCode::from(2)
                } else if outcome.insufficient_coverage {
                    ExitCode::from(4)
                } else {
                    ExitCode::SUCCESS
                });
            }

            let actor_a = actor_a.context("--actor-a is required when --agent is not set")?;
            let actor_b = actor_b.context("--actor-b is required when --agent is not set")?;
            let outcome = if let Some(remote_url) = sandbox {
                let active_creds = creds
                    .as_ref()
                    .context("Workspace API key required for --sandbox. Run 'august login' first.")?;
                run_sandbox_attack(
                    &project_root,
                    &remote_url,
                    path.as_deref(),
                    &actor_a,
                    &actor_b,
                    &sample_id,
                    changed_since.as_deref(),
                    max_routes,
                    active_creds,
                )?
            } else {
                let sock = validated_address.context("Pass either --address <127.0.0.1:port|localhost:port|[::1]:port> or --sandbox <https://staging.domain>")?;
                run_attack(
                    &project_root,
                    sock,
                    path.as_deref(),
                    &actor_a,
                    &actor_b,
                    source.as_deref(),
                    title.as_deref(),
                    &sample_id,
                    changed_since.as_deref(),
                    max_routes,
                    creds.as_ref(),
                    offline,
                )?
            };

            if emit_sarif_stdout || sarif_out_path.is_some() {
                let doc = build_sarif_report(&outcome.findings, None);
                if let Some(p) = &sarif_out_path {
                    write_sarif_file(p, &doc)?;
                }
                if emit_sarif_stdout {
                    println!("{}", serde_json::to_string_pretty(&doc)?);
                    return Ok(if outcome.exposed {
                        ExitCode::from(2)
                    } else {
                        ExitCode::SUCCESS
                    });
                }
            }

            if emit_json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                let badge = if outcome.exposed {
                    style.danger("[EXPOSED]")
                } else {
                    style.ok("[SECURE]")
                };
                println!("\n   {} {}", badge, style.bright(&outcome.summary));
                if let Some(note) = &outcome.model_note {
                    println!("   Hypothesis    {}", style.muted(note));
                }
                for probe in &outcome.probes {
                    let probe_tag = match probe.verdict {
                        "exposed" => style.danger("EXPOSED"),
                        "blocked" => style.ok("BLOCKED"),
                        _ => style.muted(probe.verdict),
                    };
                    println!(
                        "     · {:<6} {:<26} {} [{}] (Actor A: {:?}, Owner: {:?}) {}:{}",
                        probe.method,
                        probe.path,
                        probe_tag,
                        probe.oracle,
                        probe.cross_user_status,
                        probe.owner_status,
                        probe.source,
                        probe.line
                    );
                }
                if let Some(saved) = &outcome.primary_finding_path {
                    println!("   Saved proof   {}", saved.display());
                }
                println!();
            }
            Ok(if outcome.exposed {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            })
        }

        Commands::Fix {
            provider,
            model,
            apply,
            verify,
            reload_cmd,
            max_attempts,
        } => {
            let config_dir = default_config_dir()?;
            let creds = resolve_llm_credentials(&config_dir, provider.map(Into::into))?
                .context("LLM credentials required for 'august fix'. Set OPENAI_API_KEY / ANTHROPIC_API_KEY / OPENROUTER_API_KEY / OLLAMA_HOST or run 'august login'.")?;
            let outcome = run_fix(
                &project_root,
                &creds,
                &model,
                apply,
                verify,
                reload_cmd.as_deref(),
                max_attempts,
            )?;

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                println!(
                    "\n   {} {} (attempt {} · {})",
                    if outcome.applied {
                        style.ok("[PATCHED]")
                    } else {
                        style.copper("[DRY RUN]")
                    },
                    style.bright(&outcome.source_file),
                    outcome.attempts_used,
                    &outcome.patch_sha256[..12]
                );
                println!("   Why           {}", outcome.explanation);
                if let Some(retest) = &outcome.retest {
                    println!("   Retest        {}", style.ok(retest.summary));
                } else if !outcome.applied {
                    println!(
                        "   {}",
                        style.muted("Pass --apply --verify to write the patch and prove 200 -> 403.")
                    );
                }
                println!();
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Ci {
            address,
            actor_a,
            actor_b,
            base,
            sample_id,
            offline,
        } => {
            let address = parse_loopback_address(&address)?;
            let creds = default_config_dir()
                .ok()
                .and_then(|dir| load_credentials(&dir).ok().flatten());
            let mut regression_exposed = false;
            if let Ok(existing) = load_finding(&project_root)
                && let Ok(retest) = replay_finding(&existing.finding)
                && retest.verdict == RetestVerdict::StillExposed
            {
                regression_exposed = true;
                if std::env::var("GITHUB_ACTIONS").is_ok_and(|v| v == "true") {
                    println!(
                        "::error file={},line={},title={}::Recorded finding is still exposed (HTTP 200)",
                        existing.finding.source, existing.finding.line, existing.finding.title
                    );
                }
            }

            let attack_outcome = run_attack(
                &project_root,
                address,
                None,
                &actor_a,
                &actor_b,
                None,
                None,
                &sample_id,
                base.as_deref(),
                24,
                creds.as_ref(),
                offline,
            )?;

            if std::env::var("GITHUB_ACTIONS").is_ok_and(|v| v == "true") {
                for finding in &attack_outcome.findings {
                    println!(
                        "::error file={},line={},title={}::Unauthorized Actor A received HTTP 200 alongside Owner HTTP 200",
                        finding.source, finding.line, finding.title
                    );
                }
            }

            let any_exposed = regression_exposed || attack_outcome.exposed;
            if emit_sarif_stdout || sarif_out_path.is_some() {
                let mut sarif_findings = attack_outcome.findings.clone();
                if regression_exposed
                    && let Ok(existing) = load_finding(&project_root)
                {
                    sarif_findings.push(existing.finding);
                }
                let doc = build_sarif_report(&sarif_findings, None);
                if let Some(p) = &sarif_out_path {
                    write_sarif_file(p, &doc)?;
                }
                if emit_sarif_stdout {
                    println!("{}", serde_json::to_string_pretty(&doc)?);
                    return Ok(if any_exposed {
                        ExitCode::from(2)
                    } else {
                        ExitCode::SUCCESS
                    });
                }
            }

            if emit_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "passed": !any_exposed,
                        "regression_exposed": regression_exposed,
                        "attack": attack_outcome
                    }))?
                );
            } else {
                let badge = if any_exposed {
                    style.danger("[CI · BLOCKED MERGE]")
                } else {
                    style.ok("[CI · PASSED]")
                };
                println!("\n   {} {}\n", badge, attack_outcome.summary);
            }

            Ok(if any_exposed {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            })
        }

        Commands::Auth { action } => {
            let config_dir = default_config_dir()?;
            match action {
                AuthCommands::Register {
                    email,
                    name,
                    label,
                    scopes,
                    accept_terms,
                    api_base,
                } => {
                    let resp = agent_auth_register(
                        &api_base,
                        &email,
                        name.as_deref(),
                        Some(&label),
                        false,
                        scopes,
                    )?;
                    let claim_token = resp
                        .get("claim_token")
                        .and_then(|v| v.as_str())
                        .context("Gateway response missing claim_token")?
                        .to_string();
                    let terms_version = resp
                        .get("terms_version")
                        .and_then(|v| v.as_str())
                        .unwrap_or("cybercart-terms-2026-11-10")
                        .to_string();
                    let key_type = resp
                        .get("key_type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("standard")
                        .to_string();
                    save_pending_auth(
                        &config_dir,
                        &PendingAgentAuth {
                            claim_token,
                            api_base: api_base.clone(),
                            email: email.trim().to_lowercase(),
                            terms_version,
                            accept_terms,
                            key_type: key_type.clone(),
                            updated_at: chrono::Utc::now().to_rfc3339(),
                        },
                    )?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&resp)?);
                    } else {
                        println!(
                            "\n   {} Verification code sent to {} (key type: {})",
                            style.ok("[OTP SENT]"),
                            style.bright(email.trim()),
                            key_type
                        );
                        println!(
                            "   Next           {}\n",
                            style.copper("august auth verify <6-digit-code>")
                        );
                    }
                    Ok(ExitCode::SUCCESS)
                }
                AuthCommands::Verify {
                    code,
                    claim_token,
                    accept_terms,
                    api_base,
                } => {
                    let pending = load_pending_auth(&config_dir)?;
                    let resolved_claim = claim_token
                        .or_else(|| pending.as_ref().map(|p| p.claim_token.clone()))
                        .context("No pending registration found. Run 'august auth register --email <email>' first.")?;
                    let resolved_base = api_base
                        .or_else(|| pending.as_ref().map(|p| p.api_base.clone()))
                        .unwrap_or_else(|| DEFAULT_API_BASE.to_string());
                    let resolved_accept = accept_terms
                        || pending.as_ref().is_some_and(|p| p.accept_terms);
                    let terms_version = pending.as_ref().map(|p| p.terms_version.as_str());

                    let resp = agent_auth_verify(
                        &resolved_base,
                        &resolved_claim,
                        &code,
                        resolved_accept,
                        terms_version,
                    )?;
                    let api_key = resp
                        .get("api_key")
                        .and_then(|v| v.as_str())
                        .context("Gateway response missing api_key")?;
                    let effective_base = resp
                        .get("api_base")
                        .and_then(|v| v.as_str())
                        .unwrap_or(&resolved_base);
                    let saved_path = save_credentials(&config_dir, api_key, effective_base)?;
                    let _ = remove_pending_auth(&config_dir);

                    if cli.json {
                        let mut out = resp.clone();
                        if let Some(obj) = out.as_object_mut() {
                            obj.insert("credentials_path".to_string(), json!(saved_path));
                            obj.insert("key_preview".to_string(), json!(redact_key(api_key)));
                            obj.remove("api_key");
                        }
                        println!("{}", serde_json::to_string_pretty(&out)?);
                    } else {
                        println!(
                            "\n   {} Verified and saved key {} -> {}",
                            style.ok("[VERIFIED]"),
                            style.bright(&redact_key(api_key)),
                            saved_path.display()
                        );
                        if let Some(ws) = resp.get("workspace_name").and_then(|v| v.as_str()) {
                            println!("   Workspace      {ws}");
                        }
                        if let Some(kt) = resp.get("key_type").and_then(|v| v.as_str()) {
                            println!("   Key type       {kt}");
                        }
                        println!("   Next           {}\n", style.copper("august account status"));
                    }
                    Ok(ExitCode::SUCCESS)
                }
                AuthCommands::Status => {
                    let Some(creds) = load_credentials(&config_dir)? else {
                        if cli.json {
                            println!("{}", serde_json::to_string_pretty(&json!({ "authenticated": false }))?);
                        } else {
                            println!("\n   Not authenticated. Run {} or {}.\n", style.copper("august auth register --email <email>"), style.copper("august login"));
                        }
                        return Ok(ExitCode::SUCCESS);
                    };
                    match account_api_request(&creds, "GET", "", None) {
                        Ok((_, body, _)) => {
                            if cli.json {
                                println!("{}", serde_json::to_string_pretty(&json!({
                                    "authenticated": true,
                                    "key_preview": redact_key(&creds.api_key),
                                    "api_base": creds.api_base,
                                    "account": body
                                }))?);
                            } else {
                                let name = body.pointer("/account/name").and_then(|v| v.as_str()).unwrap_or("workspace");
                                let key_type = body.pointer("/current_key/key_type").and_then(|v| v.as_str()).unwrap_or("standard");
                                let avail = body.pointer("/balance/available_micros").and_then(|v| v.as_i64()).unwrap_or(0);
                                println!("\n   {} {} ({})", style.ok("[AUTH]"), style.bright(name), key_type);
                                println!("   Key            {}", redact_key(&creds.api_key));
                                println!("   Balance        ${:.4}\n", (avail as f64) / 1_000_000.0);
                            }
                        }
                        Err(_) => {
                            let models = verify_remote_models(&creds.api_base, &creds.api_key)?;
                            if cli.json {
                                println!("{}", serde_json::to_string_pretty(&json!({
                                    "authenticated": true,
                                    "key_preview": redact_key(&creds.api_key),
                                    "api_base": creds.api_base,
                                    "models": models
                                }))?);
                            } else {
                                println!("\n   {} Key {} verified ({} models)\n", style.ok("[AUTH]"), redact_key(&creds.api_key), models.len());
                            }
                        }
                    }
                    Ok(ExitCode::SUCCESS)
                }
            }
        }

        Commands::Account { action } => {
            let config_dir = default_config_dir()?;
            let creds = load_credentials(&config_dir)?
                .context("API key required. Run 'august auth register --email <email>' or 'august login'.")?;
            match action {
                AccountCommands::Status => {
                    let (_, body, _) = account_api_request(&creds, "GET", "", None)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&body)?);
                    } else {
                        let name = body.pointer("/account/name").and_then(|v| v.as_str()).unwrap_or("workspace");
                        let tenant = body.pointer("/account/tenant_id").and_then(|v| v.as_str()).unwrap_or("-");
                        let key_type = body.pointer("/current_key/key_type").and_then(|v| v.as_str()).unwrap_or("standard");
                        let avail = body.pointer("/balance/available_micros").and_then(|v| v.as_i64()).unwrap_or(0);
                        println!("\n   {} {} ({})", style.bright("Workspace"), name, tenant);
                        println!("   Key type       {key_type}");
                        println!("   Available      ${:.4}\n", (avail as f64) / 1_000_000.0);
                    }
                    Ok(ExitCode::SUCCESS)
                }
                AccountCommands::Settings {
                    name,
                    monthly_limit_micros,
                } => {
                    let mut payload = serde_json::Map::new();
                    if let Some(n) = name {
                        payload.insert("name".to_string(), json!(n));
                    }
                    if let Some(lim) = monthly_limit_micros {
                        payload.insert(
                            "monthly_limit_micros".to_string(),
                            if lim == 0 { serde_json::Value::Null } else { json!(lim) },
                        );
                    }
                    let (_, body, _) = account_api_request(&creds, "POST", "settings", Some(serde_json::Value::Object(payload)))?;
                    println!("{}", serde_json::to_string_pretty(&body)?);
                    Ok(ExitCode::SUCCESS)
                }
                AccountCommands::Audit { limit } => {
                    let (_, body, _) = account_api_request(&creds, "GET", &format!("audit?limit={limit}"), None)?;
                    println!("{}", serde_json::to_string_pretty(&body)?);
                    Ok(ExitCode::SUCCESS)
                }
            }
        }

        Commands::Keys { action } => {
            let config_dir = default_config_dir()?;
            let creds = load_credentials(&config_dir)?
                .context("API key required. Run 'august auth register --email <email>' or 'august login'.")?;
            match action {
                KeysCommands::List => {
                    let (_, body, _) = account_api_request(&creds, "GET", "keys", None)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&body)?);
                    } else {
                        let list = body.get("data").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                        println!("\n   {} ({})", style.bright("API keys"), list.len());
                        for item in &list {
                            let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("-");
                            let label = item.get("label").and_then(|v| v.as_str()).unwrap_or("Unnamed");
                            let kt = item.get("key_type").and_then(|v| v.as_str()).unwrap_or("standard");
                            let prefix = item.get("prefix").and_then(|v| v.as_str()).unwrap_or("acrt_");
                            let status = if item.get("revoked_at").is_some_and(|v| !v.is_null()) {
                                "revoked"
                            } else {
                                "active"
                            };
                            println!("     · {id}  {label}  [{kt}]  {prefix}...  ({status})");
                        }
                        println!();
                    }
                    Ok(ExitCode::SUCCESS)
                }
                KeysCommands::Create {
                    label,
                    admin,
                    scopes,
                    expires_in,
                } => {
                    let mut payload = serde_json::Map::new();
                    payload.insert("label".to_string(), json!(label));
                    if admin {
                        payload.insert("key_type".to_string(), json!("admin"));
                    } else if let Some(list) = scopes {
                        payload.insert("scopes".to_string(), json!(list));
                    }
                    if let Some(secs) = expires_in {
                        payload.insert("expires_in_seconds".to_string(), json!(secs));
                    }
                    let (_, body, _) = account_api_request(&creds, "POST", "keys", Some(serde_json::Value::Object(payload)))?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&body)?);
                    } else {
                        let secret = body.get("secret").and_then(|v| v.as_str()).unwrap_or_default();
                        let kt = body.get("key_type").and_then(|v| v.as_str()).unwrap_or("standard");
                        println!("\n   {} Issued {kt} key (shown once):", style.ok("[CREATED]"));
                        println!("   {secret}\n");
                    }
                    Ok(ExitCode::SUCCESS)
                }
                KeysCommands::Revoke { id } => {
                    let (_, body, _) = account_api_request(&creds, "DELETE", &format!("keys/{id}"), None)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&body)?);
                    } else {
                        println!("\n   {} Revoked {id}\n", style.ok("[REVOKED]"));
                    }
                    Ok(ExitCode::SUCCESS)
                }
            }
        }

        Commands::Billing { action } => {
            let config_dir = default_config_dir()?;
            let creds = load_credentials(&config_dir)?
                .context("API key required. Run 'august auth register --email <email>' or 'august login'.")?;
            match action {
                BillingCommands::Status => {
                    let (_, body, _) = account_api_request(&creds, "GET", "billing", None)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&body)?);
                    } else {
                        let avail = body.pointer("/balance/available_micros").and_then(|v| v.as_i64()).unwrap_or(0);
                        let mpp_enabled = body.pointer("/mpp/enabled").and_then(|v| v.as_bool()).unwrap_or(false);
                        println!("\n   {} ${:.4}", style.bright("Available credit"), (avail as f64) / 1_000_000.0);
                        println!("   MPP status     {}\n", if mpp_enabled { "enabled" } else { "pending Stripe profile activation" });
                    }
                    Ok(ExitCode::SUCCESS)
                }
                BillingCommands::Topup { amount_cents, mpp } => {
                    let payload = json!({
                        "amount_cents": amount_cents,
                        "payment_method": if mpp { "mpp" } else { "checkout" }
                    });
                    let (status, body, www_auth) = account_api_request(&creds, "POST", "billing/topup", Some(payload))?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&json!({
                            "http_status": status,
                            "www_authenticate": www_auth,
                            "result": body
                        }))?);
                    } else {
                        let order_id = body.get("order_id").and_then(|v| v.as_str()).unwrap_or("-");
                        let url = body.get("checkout_url").and_then(|v| v.as_str()).unwrap_or("-");
                        println!("\n   {} Order {order_id}", style.copper("[TOPUP]"));
                        println!("   Checkout URL   {url}");
                        if let Some(hdr) = www_auth {
                            println!("   MPP Challenge  {hdr}");
                        }
                        println!("   Reconcile      august billing reconcile {order_id}\n");
                    }
                    Ok(ExitCode::SUCCESS)
                }
                BillingCommands::Reconcile { order_id } => {
                    let (_, body, _) = account_api_request(&creds, "POST", "billing/reconcile", Some(json!({ "order_id": order_id })))?;
                    println!("{}", serde_json::to_string_pretty(&body)?);
                    Ok(ExitCode::SUCCESS)
                }
            }
        }

        Commands::Sandbox { action } => {
            let config_dir = default_config_dir()?;
            let creds = load_credentials(&config_dir)?
                .context("Workspace API key required for 'august sandbox'. Run 'august login' first.")?;

            match action {
                SandboxCommands::Challenge { domain } => {
                    let ch = create_challenge(&creds, &domain)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&ch)?);
                    } else {
                        println!("\n   {} Ownership challenge for {}", style.copper("[CHALLENGE]"), style.bright(&ch.domain));
                        println!("   DNS TXT name   {}", ch.dns_txt_name);
                        println!("   DNS TXT value  {}", style.bright(&ch.dns_txt_value));
                        println!("   HTTPS file     {}", ch.well_known_url);
                        println!("   Then run       august sandbox verify {}\n", ch.domain);
                    }
                    Ok(ExitCode::SUCCESS)
                }
                SandboxCommands::Verify { domain } => {
                    let verified = verify_target(&creds, &domain)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&verified)?);
                    } else {
                        println!(
                            "\n   {} Verified ownership of {}\n",
                            style.ok("[VERIFIED]"),
                            style.bright(&domain)
                        );
                    }
                    Ok(ExitCode::SUCCESS)
                }
                SandboxCommands::List => {
                    let (targets, sandboxes) = list_sandboxes_and_targets(&creds)?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "targets": targets.get("data"),
                                "sandboxes": sandboxes.get("data")
                            }))?
                        );
                    } else {
                        let t_arr = targets.get("data").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                        let s_arr = sandboxes.get("data").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                        println!("\n   {} ({})", style.bright("Verified domains"), t_arr.len());
                        for item in &t_arr {
                            println!(
                                "     · {} ({})",
                                item.get("domain").and_then(|v| v.as_str()).unwrap_or_default(),
                                item.get("method").and_then(|v| v.as_str()).unwrap_or_default()
                            );
                        }
                        println!("\n   {} ({})", style.bright("Sandboxes"), s_arr.len());
                        for item in &s_arr {
                            println!(
                                "     · {} · {} · {}",
                                item.get("id").and_then(|v| v.as_str()).unwrap_or_default(),
                                item.get("status").and_then(|v| v.as_str()).unwrap_or_default(),
                                item.get("size").and_then(|v| v.as_str()).unwrap_or_default()
                            );
                        }
                        println!();
                    }
                    Ok(ExitCode::SUCCESS)
                }
                SandboxCommands::Create {
                    target,
                    size,
                    ttl,
                    label,
                } => {
                    let sbx = create_sandbox(&creds, &target, &size, ttl, label.as_deref())?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&sbx)?);
                    } else {
                        println!(
                            "\n   {} Launched {} ({} · {})\n",
                            style.ok("[READY]"),
                            style.bright(&sbx.id),
                            sbx.size,
                            sbx.driver
                        );
                    }
                    Ok(ExitCode::SUCCESS)
                }
                SandboxCommands::Exec {
                    id,
                    timeout,
                    command,
                } => {
                    let joined = command.join(" ");
                    let out = exec_in_sandbox(&creds, &id, &joined, timeout)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&out)?);
                    } else {
                        if !out.stdout.is_empty() {
                            print!("{}", out.stdout);
                        }
                        if !out.stderr.is_empty() {
                            eprint!("{}", out.stderr);
                        }
                    }
                    let code = u8::try_from(out.exit_code.clamp(0, 255)).unwrap_or(1);
                    Ok(ExitCode::from(code))
                }
                SandboxCommands::Stop { id } => {
                    let stopped = stop_sandbox(&creds, &id)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&stopped)?);
                    } else {
                        println!("\n   {} Stopped {}\n", style.ok("[STOPPED]"), style.bright(&id));
                    }
                    Ok(ExitCode::SUCCESS)
                }
                SandboxCommands::Evidence { id, out } => {
                    let bundle = fetch_evidence(&creds, &id)?;
                    let formatted = serde_json::to_string_pretty(&bundle)?;
                    if let Some(dest) = out {
                        std::fs::write(&dest, &formatted)
                            .with_context(|| format!("Cannot write evidence to {}", dest.display()))?;
                        if !cli.json {
                            println!(
                                "\n   {} Saved signed evidence bundle -> {}\n",
                                style.ok("[EVIDENCE]"),
                                dest.display()
                            );
                        }
                    } else {
                        println!("{formatted}");
                    }
                    Ok(ExitCode::SUCCESS)
                }
            }
        }

        Commands::Recon {
            address,
            max_chunks,
            proxy_port,
        } => {
            let address = parse_loopback_address(&address)?;
            if let Some(port) = proxy_port {
                let bind_addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
                let log_dir = project_root.join(".august-cyber");
                std::fs::create_dir_all(&log_dir)?;
                let log_path = log_dir.join("proxy-traffic.jsonl");
                let proxy = start_recording_proxy_on(bind_addr, address, log_path)?;
                println!(
                    "\n   {} Scope-locked recording proxy listening on http://{}",
                    style.ok("[PROXY]"),
                    proxy.listen_addr()
                );
                println!("   Allowed target http://{}", proxy.allowed_target());
                println!("   Traffic log    {}", proxy.log_path().display());
                println!("   Press Ctrl-C to stop.\n");
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
            }
            let report = run_local_recon(address, max_chunks)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "\n   {} {} (HTTP {})",
                    style.ok("[RECON]"),
                    style.bright(&report.target),
                    report.status.map(|s| s.to_string()).unwrap_or_else(|| "ERR".to_string())
                );
                println!(
                    "   Harvested     {} JS chunk(s) · {} API endpoint(s) · {} client route(s) · {} param hint(s) · {} well-known hit(s)",
                    report.js_chunks_scanned,
                    report.static_endpoints.len(),
                    report.client_routes.len(),
                    report.param_hints.len(),
                    report.well_known_hits.len()
                );
                if !report.missing_security_headers.is_empty() {
                    println!(
                        "   Missing hdrs  {}",
                        report.missing_security_headers.join(", ")
                    );
                }
                for ep in report.static_endpoints.iter().take(20) {
                    println!("     · {ep}");
                }
                println!();
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Skills => {
            let skills = load_skills(&project_root);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&skills)?);
            } else {
                println!("\n   {} Loaded {} attack playbook(s):\n", style.ok("[SKILLS]"), skills.len());
                for skill in &skills {
                    let origin = if skill.custom { "custom" } else { "built-in" };
                    println!(
                        "     · {:<24} [{}] {}",
                        style.bright(&skill.id),
                        origin,
                        skill.name
                    );
                }
                println!("\n   Add custom playbooks as Markdown files in .august-cyber/skills/*.md\n");
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Session { command } => {
            let db = SessionDb::open(&project_root)?;
            let resolve_sid = |explicit: Option<String>| -> Result<String> {
                if let Some(id) = explicit {
                    return Ok(id);
                }
                db.latest_session()?
                    .map(|s| s.session_id)
                    .context("No sessions recorded in .august-cyber/session.sqlite yet. Run 'august attack --agent' first.")
            };

            match command {
                SessionCommands::Status { session } => {
                    let sid = resolve_sid(session)?;
                    let nodes = db.list_nodes(&sid)?;
                    let assets = db.list_assets(&sid)?;
                    let hypotheses = db.list_hypotheses(&sid, None)?;
                    let findings = db.list_findings(&sid)?;
                    let traffic_count = db.traffic_count(&sid)?;
                    let approvals = db.list_approvals(&sid)?;
                    let hints = db.list_human_hints(&sid)?;
                    let guard_entries = db.list_guard_audit(&sid, 50)?;
                    let perm_entries = db.list_perm_matrix(&sid)?;

                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "session_id": sid,
                                "nodes": nodes,
                                "assets": assets,
                                "hypotheses": hypotheses,
                                "findings": findings,
                                "traffic_count": traffic_count,
                                "perm_matrix": perm_entries,
                                "approvals": approvals,
                                "hints": hints,
                                "guard_audit": guard_entries,
                            }))?
                        );
                    } else {
                        let pending_approvals = approvals.iter().filter(|a| a.status == "pending").count();
                        let verified_hyps = hypotheses.iter().filter(|h| h.state == "VERIFIED").count();
                        println!("\n   {} Session {}", style.ok("[SESSION]"), style.bright(&sid));
                        println!(
                            "   Totals        {} DAG node(s) · {} asset(s) · {} hypothesis(es) ({} verified) · {} HTTP probe(s) · {} finding(s) · {} pending approval(s)",
                            nodes.len(),
                            assets.len(),
                            hypotheses.len(),
                            verified_hyps,
                            traffic_count,
                            findings.len(),
                            pending_approvals
                        );
                        if !findings.is_empty() {
                            println!("\n   Confirmed Findings:");
                            for f in &findings {
                                println!(
                                    "     · #{} [{}] {} ({})",
                                    f.id,
                                    f.severity.to_uppercase(),
                                    f.title,
                                    f.status
                                );
                            }
                        }
                        if pending_approvals > 0 {
                            println!("\n   Pending Approvals:");
                            for a in approvals.iter().filter(|a| a.status == "pending") {
                                println!(
                                    "     · #{} [{}] {} -> {} (run: august session approve {} | deny {})",
                                    a.id, a.worker_id, a.tool, a.summary, a.id, a.id
                                );
                            }
                        }
                        println!();
                    }
                    Ok(ExitCode::SUCCESS)
                }

                SessionCommands::Hypotheses { session, state } => {
                    let sid = resolve_sid(session)?;
                    let rows = db.list_hypotheses(&sid, state.as_deref())?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "session_id": sid,
                                "count": rows.len(),
                                "hypotheses": rows,
                            }))?
                        );
                    } else {
                        println!(
                            "\n   {} {} hypothesis(es) in {}:\n",
                            style.ok("[HYPOTHESES]"),
                            rows.len(),
                            style.bright(&sid)
                        );
                        for h in &rows {
                            let badge = match h.state.as_str() {
                                "VERIFIED" => style.danger("VERIFIED"),
                                "REFUTED" => style.ok("REFUTED"),
                                "TESTING" => style.copper("TESTING"),
                                "PIVOT" => style.warn("PIVOT"),
                                _ => style.muted("OPEN"),
                            };
                            println!(
                                "     · {:<16} {:<10} conf={:.2} [{}] {} (txs={:?})",
                                h.id, h.category, h.confidence, badge, h.asset_key, h.evidence_tx_ids
                            );
                        }
                        println!();
                    }
                    Ok(ExitCode::SUCCESS)
                }

                SessionCommands::Traffic {
                    session,
                    tx,
                    path,
                    status,
                    body,
                    limit,
                } => {
                    if let Some(tx_id) = tx {
                        let rec = db
                            .get_traffic(tx_id)?
                            .with_context(|| format!("Traffic tx#{tx_id} not found."))?;
                        if cli.json {
                            println!("{}", serde_json::to_string_pretty(&rec)?);
                        } else {
                            println!(
                                "\n   {} tx#{} {} {} -> HTTP {} ({} ms)\n",
                                style.ok("[TRAFFIC]"),
                                rec.tx_id,
                                rec.method,
                                rec.path,
                                rec.status.map(|s| s.to_string()).unwrap_or_else(|| "ERR".to_string()),
                                rec.duration_ms
                            );
                            println!("--- Request ---\n{}", rec.request_wire);
                            println!("--- Response ---\n{}\n", rec.response_body);
                        }
                        return Ok(ExitCode::SUCCESS);
                    }
                    let sid = resolve_sid(session)?;
                    let rows = db.search_traffic(
                        &sid,
                        path.as_deref(),
                        status,
                        body.as_deref(),
                        limit.clamp(1, 200),
                    )?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&rows)?);
                    } else {
                        println!(
                            "\n   {} {} matching transaction(s) in {}:\n",
                            style.ok("[TRAFFIC]"),
                            rows.len(),
                            sid
                        );
                        for r in &rows {
                            println!(
                                "     · tx#{:<4} {:<6} {:<40} HTTP {} ({} ms)",
                                r.tx_id,
                                r.method,
                                r.path,
                                r.status.map(|s| s.to_string()).unwrap_or_else(|| "ERR".to_string()),
                                r.duration_ms
                            );
                        }
                        println!("\n   Inspect wire: august session traffic --tx <id>\n");
                    }
                    Ok(ExitCode::SUCCESS)
                }

                SessionCommands::Hint { text, session } => {
                    let sid = resolve_sid(session)?;
                    let id = db.add_human_hint(&sid, "operator", &text)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&json!({ "ok": true, "hint_id": id, "session_id": sid }))?);
                    } else {
                        println!(
                            "{} Queued steering hint #{} for session {}",
                            style.ok("[HINT]"),
                            id,
                            sid
                        );
                    }
                    Ok(ExitCode::SUCCESS)
                }

                SessionCommands::Approve { id, note } => {
                    db.resolve_approval(id, true, note.as_deref())?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&json!({ "ok": true, "id": id, "status": "approved" }))?);
                    } else {
                        println!("{} Approved request #{}", style.ok("[APPROVED]"), id);
                    }
                    Ok(ExitCode::SUCCESS)
                }

                SessionCommands::Deny { id, note } => {
                    db.resolve_approval(id, false, note.as_deref())?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&json!({ "ok": true, "id": id, "status": "denied" }))?);
                    } else {
                        println!("{} Denied request #{}", style.warn("[DENIED]"), id);
                    }
                    Ok(ExitCode::SUCCESS)
                }
            }
        }

        Commands::Mcp => {
            serve_stdio(&project_root)?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Pqc {
            path,
            repo,
            targets,
            ssh_targets,
            mcp_targets,
            out,
            timeout,
            max_files,
        } => {
            let pqc_format = if cli.json {
                PqcFormat::Json
            } else {
                match cli.format {
                    None | Some(OutputFormat::Text) => PqcFormat::Terminal,
                    Some(OutputFormat::Json) => PqcFormat::Json,
                    Some(OutputFormat::Cbom) => PqcFormat::Cbom,
                    Some(OutputFormat::Html) => PqcFormat::Html,
                    Some(OutputFormat::Sarif) => {
                        anyhow::bail!(
                            "august pqc supports --format terminal, json, cbom, or html (use --format cbom for CycloneDX 1.6 CBOM)."
                        );
                    }
                }
            };

            let has_live_probes =
                !targets.is_empty() || !ssh_targets.is_empty() || !mcp_targets.is_empty();
            let repo_path = repo.or(path).or_else(|| {
                if !has_live_probes || explicit_project {
                    Some(project_root.clone())
                } else {
                    None
                }
            });

            let report = run_pqc_scan(&PqcScanOptions {
                repo_path,
                tls_targets: targets,
                ssh_targets,
                mcp_targets,
                timeout_secs: timeout,
                max_files,
            })?;

            let rendered = match pqc_format {
                PqcFormat::Terminal => {
                    let render_style = if out.is_some() { Style::plain() } else { style };
                    render_terminal(&report, render_style)
                }
                PqcFormat::Json => render_json(&report)?,
                PqcFormat::Cbom => render_cbom(&report)?,
                PqcFormat::Html => render_html(&report),
            };

            if let Some(out_path) = out {
                write_report_file(&out_path, &rendered)?;
                let fmt_label = match pqc_format {
                    PqcFormat::Terminal => "terminal",
                    PqcFormat::Json => "json",
                    PqcFormat::Cbom => "cbom (CycloneDX 1.6)",
                    PqcFormat::Html => "html",
                };
                println!(
                    "{} Wrote PQC {} report -> {} (grade {} · {}/100 · {} findings)",
                    style.ok("[OK]"),
                    fmt_label,
                    out_path.display(),
                    report.summary.grade,
                    report.summary.score,
                    report.summary.total_findings
                );
            } else {
                print!("{rendered}");
                if !rendered.ends_with('\n') {
                    println!();
                }
            }

            Ok(ExitCode::SUCCESS)
        }
    }
}

fn parse_loopback_address(raw: &str) -> Result<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("[scope_rejected] --address cannot be empty; expected 127.0.0.1:<port>, localhost:<port>, or [::1]:<port>.");
    }
    let candidate = if let Some(rest) = trimmed.strip_prefix("http://") {
        rest.trim_end_matches('/')
    } else if trimmed.starts_with("https://") {
        anyhow::bail!(
            "[scope_rejected] Direct --address targets are hard-locked to local loopback HTTP (127.0.0.1, localhost, [::1]); refused '{trimmed}'. For authorized remote HTTPS targets use --sandbox {trimmed}."
        );
    } else {
        trimmed
    };
    if candidate.contains('/') || candidate.contains('?') || candidate.contains('#') {
        anyhow::bail!(
            "[scope_rejected] --address must be host:port without a path or query (for example 127.0.0.1:4000 or localhost:4000); got '{trimmed}'."
        );
    }
    if let Ok(sock) = candidate.parse::<SocketAddr>() {
        if !sock.ip().is_loopback() || sock.port() == 0 {
            anyhow::bail!(
                "[scope_rejected] Direct --address targets are hard-locked to local loopback (127.0.0.0/8, localhost, [::1]) with a non-zero port; refused '{trimmed}'. For authorized remote targets use --sandbox https://<verified-domain>."
            );
        }
        return Ok(sock);
    }
    if let Some((host, port_str)) = candidate.rsplit_once(':')
        && host.eq_ignore_ascii_case("localhost")
    {
        let port: u16 = port_str.parse().with_context(|| {
            format!("[scope_rejected] Invalid port in loopback address '{trimmed}'.")
        })?;
        if port == 0 {
            anyhow::bail!("[scope_rejected] Loopback target port must be non-zero; refused '{trimmed}'.");
        }
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    anyhow::bail!(
        "[scope_rejected] Direct --address targets are hard-locked to local loopback (127.0.0.0/8, localhost, [::1]); refused '{trimmed}'. For authorized remote targets use --sandbox https://<verified-domain>."
    );
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(error) => {
            let msg = format!("{error:#}");
            let wants_json = std::env::args().any(|a| a == "--json" || a == "json");
            if wants_json {
                let code = if msg.contains("[scope_rejected]") {
                    Some("scope_rejected")
                } else {
                    None
                };
                if let Some(code) = code {
                    println!(
                        "{}",
                        serde_json::json!({
                            "ok": false,
                            "code": code,
                            "error": msg
                        })
                    );
                } else {
                    println!(
                        "{}",
                        serde_json::json!({
                            "ok": false,
                            "error": msg
                        })
                    );
                }
            } else {
                eprintln!("august: {msg}");
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_loopback_address;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn loopback_parser_accepts_aliases_and_rejects_external_hosts() {
        let local = parse_loopback_address("localhost:4000").expect("localhost alias");
        assert_eq!(local.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(local.port(), 4000);

        let local_http = parse_loopback_address("http://localhost:47651/").expect("http localhost");
        assert_eq!(local_http.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(local_http.port(), 47651);

        let v6 = parse_loopback_address("[::1]:8080").expect("ipv6 loopback");
        assert_eq!(v6.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(v6.port(), 8080);

        let v4_alt = parse_loopback_address("127.0.0.2:9000").expect("127/8 loopback");
        assert_eq!(v4_alt.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));

        for bad in [
            "8.8.8.8:80",
            "example.com:443",
            "https://example.com",
            "169.254.169.254:80",
            "127.0.0.1:0",
            "localhost:0",
            "127.0.0.1:4000/admin",
        ] {
            let err = parse_loopback_address(bad).expect_err(bad);
            assert!(
                err.to_string().contains("[scope_rejected]"),
                "expected [scope_rejected] for {bad}, got: {err}"
            );
        }
    }
}

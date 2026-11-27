use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{
    autonomous::{GuardAuditEntry, TrafficRecord},
    finding::{EvidenceRole, Finding, RetestVerdict, ensure_safe_august_dir},
};

pub const SESSION_DB_FILENAME: &str = "session.sqlite";
pub const COLD_FOLD_THRESHOLD_ROUNDS: u64 = 4;

static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    goal TEXT,
    model TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'running',
    summary TEXT,
    round INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dag_nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    assigned_worker TEXT,
    cold_since_round INTEGER,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dag_nodes_session_state
    ON dag_nodes(session_id, kind, state);

CREATE TABLE IF NOT EXISTS dag_edges (
    from_id INTEGER NOT NULL REFERENCES dag_nodes(id) ON DELETE CASCADE,
    rel TEXT NOT NULL,
    to_id INTEGER NOT NULL REFERENCES dag_nodes(id) ON DELETE CASCADE,
    PRIMARY KEY (from_id, rel, to_id)
);
CREATE INDEX IF NOT EXISTS idx_dag_edges_from ON dag_edges(from_id);
CREATE INDEX IF NOT EXISTS idx_dag_edges_to ON dag_edges(to_id);

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    method TEXT,
    url TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    discovered_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(session_id, kind, key)
);
CREATE INDEX IF NOT EXISTS idx_assets_session ON assets(session_id);

CREATE TABLE IF NOT EXISTS perm_matrix (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    role TEXT NOT NULL,
    status INTEGER,
    body_len INTEGER NOT NULL,
    body_sha256 TEXT NOT NULL,
    tx_id INTEGER NOT NULL,
    UNIQUE(session_id, method, path, role)
);
CREATE INDEX IF NOT EXISTS idx_perm_matrix_session
    ON perm_matrix(session_id, method, path);

CREATE TABLE IF NOT EXISTS traffic (
    tx_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    method TEXT NOT NULL,
    host TEXT NOT NULL,
    path TEXT NOT NULL,
    request_wire TEXT NOT NULL,
    status INTEGER,
    response_headers_json TEXT NOT NULL,
    response_body TEXT NOT NULL,
    response_sha256 TEXT NOT NULL,
    duration_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traffic_session_status
    ON traffic(session_id, status);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    summary TEXT NOT NULL,
    remediation TEXT NOT NULL,
    source TEXT NOT NULL,
    line INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    verified_by_reporter INTEGER NOT NULL DEFAULT 0,
    finding_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_session ON findings(session_id);

CREATE TABLE IF NOT EXISTS finding_traffic (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    tx_id INTEGER NOT NULL REFERENCES traffic(tx_id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    note TEXT NOT NULL,
    ord INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_finding_traffic_finding
    ON finding_traffic(finding_id, ord);

CREATE TABLE IF NOT EXISTS retest_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    verdict TEXT NOT NULL,
    reason TEXT NOT NULL,
    evidence_md TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_retest_finding ON retest_history(finding_id);

CREATE TABLE IF NOT EXISTS guard_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    timestamp TEXT NOT NULL,
    turn INTEGER NOT NULL,
    tool TEXT NOT NULL,
    action TEXT NOT NULL,
    reason TEXT NOT NULL,
    summary TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_guard_audit_session
    ON guard_audit(session_id, id);

CREATE TABLE IF NOT EXISTS human_hints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    author TEXT NOT NULL,
    text TEXT NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_human_hints_session_pending
    ON human_hints(session_id, consumed);

CREATE TABLE IF NOT EXISTS approval_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    worker_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    summary TEXT NOT NULL,
    args_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    decision_note TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_approvals_session_status
    ON approval_requests(session_id, status);

CREATE TABLE IF NOT EXISTS hypotheses (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    asset_key TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL CHECK(state IN ('OPEN','TESTING','VERIFIED','REFUTED','PIVOT')),
    confidence REAL NOT NULL DEFAULT 0.5,
    evidence_tx_ids TEXT NOT NULL DEFAULT '[]',
    assigned_worker TEXT,
    parent_id TEXT,
    pivot_reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hypotheses_session_state
    ON hypotheses(session_id, state);
"#;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionSummary {
    pub session_id: String,
    pub target: String,
    pub goal: Option<String>,
    pub model: String,
    pub status: String,
    pub summary: Option<String>,
    pub round: u64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DagNode {
    pub id: i64,
    pub session_id: String,
    pub kind: String,
    pub state: String,
    pub title: String,
    pub body: String,
    pub assigned_worker: Option<String>,
    pub cold_since_round: Option<u64>,
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DagEdge {
    pub from_id: i64,
    pub rel: String,
    pub to_id: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetNode {
    pub id: i64,
    pub session_id: String,
    pub kind: String,
    pub key: String,
    pub method: Option<String>,
    pub url: String,
    pub metadata_json: String,
    pub discovered_by: String,
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PermMatrixEntry {
    pub id: i64,
    pub session_id: String,
    pub method: String,
    pub path: String,
    pub role: String,
    pub status: Option<u16>,
    pub body_len: usize,
    pub body_sha256: String,
    pub tx_id: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PermAnomaly {
    pub method: String,
    pub path: String,
    pub baseline_role: String,
    pub baseline_status: u16,
    pub exposed_role: String,
    pub exposed_status: u16,
    pub tx_id: u64,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredTraffic {
    pub tx_id: u64,
    pub session_id: String,
    pub source: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub request_wire: String,
    pub status: Option<u16>,
    pub response_headers_json: String,
    pub response_body: String,
    pub response_sha256: String,
    pub duration_ms: u64,
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredFinding {
    pub id: i64,
    pub session_id: String,
    pub title: String,
    pub severity: String,
    pub category: String,
    pub summary: String,
    pub remediation: String,
    pub source: String,
    pub line: u32,
    pub status: String,
    pub verified_by_reporter: bool,
    pub finding_json: String,
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetestHistoryRow {
    pub id: i64,
    pub finding_id: i64,
    pub verdict: String,
    pub reason: String,
    pub evidence_md: String,
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HumanHint {
    pub id: i64,
    pub session_id: String,
    pub author: String,
    pub text: String,
    pub consumed: bool,
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalRequest {
    pub id: i64,
    pub session_id: String,
    pub worker_id: String,
    pub tool: String,
    pub summary: String,
    pub args_json: String,
    pub status: String,
    pub decision_note: Option<String>,
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct HypothesisRow {
    pub id: String,
    pub session_id: String,
    pub asset_key: String,
    pub category: String,
    pub title: String,
    pub state: String,
    pub confidence: f64,
    pub evidence_tx_ids: Vec<u64>,
    pub assigned_worker: Option<String>,
    pub parent_id: Option<String>,
    pub pivot_reason: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone)]
pub struct SessionDb {
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for SessionDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionDb").finish_non_exhaustive()
    }
}

pub fn evidence_role_str(role: EvidenceRole) -> &'static str {
    match role {
        EvidenceRole::Baseline => "baseline",
        EvidenceRole::Proof => "proof",
        EvidenceRole::Verification => "verification",
        EvidenceRole::Supporting => "supporting",
    }
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn generate_session_id(target: &str) -> String {
    let seq = SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default();
    let pid = std::process::id();
    let mut hasher = Sha256::new();
    hasher.update(nanos.to_le_bytes());
    hasher.update(pid.to_le_bytes());
    hasher.update(seq.to_le_bytes());
    hasher.update(target.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("sess_{}", &digest[..16])
}

fn validate_dag_kind(kind: &str) -> Result<()> {
    ensure!(
        matches!(kind, "goal" | "intent" | "fact" | "finding" | "hint" | "digest"),
        "Invalid DAG node kind '{kind}'"
    );
    Ok(())
}

fn validate_dag_state(state: &str) -> Result<()> {
    ensure!(
        matches!(
            state,
            "open" | "running" | "paused" | "done" | "blocked" | "exhausted"
        ),
        "Invalid DAG node state '{state}'"
    );
    Ok(())
}

fn validate_dag_rel(rel: &str) -> Result<()> {
    ensure!(
        matches!(rel, "spawns" | "yields" | "derived_from" | "covers"),
        "Invalid DAG edge relationship '{rel}'"
    );
    Ok(())
}

fn is_foldable_kind(kind: &str) -> bool {
    matches!(kind, "intent" | "fact")
}

fn is_never_fold_kind(kind: &str) -> bool {
    matches!(kind, "finding" | "goal" | "hint" | "digest")
}

fn is_live_intent(node: &DagNode) -> bool {
    node.kind == "intent" && matches!(node.state.as_str(), "open" | "running" | "paused")
}

/// Pure hot/cold graph partition over an exploration DAG.
///
/// Rules:
/// - Every `open` / `running` / `paused` `intent` is HOT, together with all of
///   its causal ancestors and its direct causal children.
/// - `finding`, `goal`, `hint`, and `digest` nodes NEVER fold and are always
///   included in the hot set.
/// - `covers` edges are bookkeeping links from `digest` nodes and are ignored
///   when walking causal ancestry or children.
pub fn compute_hot_set(nodes: &[DagNode], edges: &[DagEdge]) -> BTreeSet<i64> {
    let valid_ids: BTreeSet<i64> = nodes.iter().map(|n| n.id).collect();
    let mut parents_of: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    let mut children_of: BTreeMap<i64, Vec<i64>> = BTreeMap::new();

    for edge in edges {
        if edge.rel == "covers" {
            continue;
        }
        if !valid_ids.contains(&edge.from_id) || !valid_ids.contains(&edge.to_id) {
            continue;
        }
        // `spawns` and `yields` point from parent -> child.
        // `derived_from` points from child -> parent.
        let (parent, child) = if edge.rel == "derived_from" {
            (edge.to_id, edge.from_id)
        } else {
            (edge.from_id, edge.to_id)
        };
        parents_of.entry(child).or_default().push(parent);
        children_of.entry(parent).or_default().push(child);
    }

    let mut hot = BTreeSet::new();
    let mut ancestor_queue = VecDeque::new();

    for node in nodes {
        if is_live_intent(node) {
            if hot.insert(node.id) {
                ancestor_queue.push_back(node.id);
            }
            if let Some(children) = children_of.get(&node.id) {
                for &child_id in children {
                    hot.insert(child_id);
                }
            }
        }
    }

    while let Some(curr) = ancestor_queue.pop_front() {
        if let Some(parents) = parents_of.get(&curr) {
            for &parent_id in parents {
                if hot.insert(parent_id) {
                    ancestor_queue.push_back(parent_id);
                }
            }
        }
    }

    // Never-fold node kinds are always kept hot (without reviving their dead ancestors).
    for node in nodes {
        if is_never_fold_kind(&node.kind) {
            hot.insert(node.id);
        }
    }

    hot
}

fn configure_connection(conn: &Connection, enable_wal: bool) -> Result<()> {
    conn.busy_timeout(Duration::from_millis(5000))
        .context("Failed to set SQLite busy_timeout")?;
    let pragmas = if enable_wal {
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;"
    } else {
        "PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;"
    };
    conn.execute_batch(pragmas)
        .context("Failed to configure SQLite pragmas")?;
    conn.execute_batch(SCHEMA_SQL)
        .context("Failed to initialize August Cyber session SQLite schema")?;
    Ok(())
}

impl SessionDb {
    pub fn open(project_root: &Path) -> Result<Self> {
        let august_dir = ensure_safe_august_dir(project_root)?;
        let db_path = august_dir.join(SESSION_DB_FILENAME);
        if let Ok(meta) = fs::symlink_metadata(&db_path) {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_file(),
                "Refusing to open symlinked or non-regular session database at {}",
                db_path.display()
            );
        }
        let conn = Connection::open(&db_path)
            .with_context(|| format!("Failed to open session database at {}", db_path.display()))?;
        configure_connection(&conn, true)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn =
            Connection::open_in_memory().context("Failed to open in-memory session database")?;
        configure_connection(&conn, false)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| anyhow!("SessionDb SQLite connection mutex was poisoned"))
    }

    // -------------------------------------------------------------------------
    // 1. Sessions
    // -------------------------------------------------------------------------

    pub fn create_session(
        &self,
        target: &str,
        goal: Option<&str>,
        model: &str,
    ) -> Result<String> {
        ensure!(!target.trim().is_empty(), "Session target must not be empty");
        let session_id = generate_session_id(target);
        let now = now_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO sessions (session_id, target, goal, model, status, summary, round, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'running', NULL, 0, ?5, ?5)",
            params![session_id, target, goal, model, now],
        )
        .context("Failed to insert session")?;
        Ok(session_id)
    }

    pub fn latest_session(&self) -> Result<Option<SessionSummary>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT session_id, target, goal, model, status, summary, round, created_at, updated_at
             FROM sessions
             ORDER BY rowid DESC
             LIMIT 1",
            [],
            row_to_session_summary,
        )
        .optional()
        .context("Failed to query latest session")
    }

    pub fn get_session(&self, session_id: &str) -> Result<Option<SessionSummary>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT session_id, target, goal, model, status, summary, round, created_at, updated_at
             FROM sessions
             WHERE session_id = ?1",
            params![session_id],
            row_to_session_summary,
        )
        .optional()
        .context("Failed to query session")
    }

    pub fn list_sessions(&self) -> Result<Vec<SessionSummary>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT session_id, target, goal, model, status, summary, round, created_at, updated_at
             FROM sessions
             ORDER BY rowid DESC",
        )?;
        let rows = stmt.query_map([], row_to_session_summary)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .context("Failed to list sessions")
    }

    pub fn update_session_status(
        &self,
        session_id: &str,
        status: &str,
        summary: Option<&str>,
    ) -> Result<()> {
        let now = now_rfc3339();
        let conn = self.lock_conn()?;
        let changed = conn
            .execute(
                "UPDATE sessions
                 SET status = ?2,
                     summary = COALESCE(?3, summary),
                     updated_at = ?4
                 WHERE session_id = ?1",
                params![session_id, status, summary, now],
            )
            .context("Failed to update session status")?;
        ensure!(changed > 0, "Session '{session_id}' not found");
        Ok(())
    }

    pub fn bump_round(&self, session_id: &str) -> Result<u64> {
        let now = now_rfc3339();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("Failed to begin round bump transaction")?;
        let changed = tx
            .execute(
                "UPDATE sessions
                 SET round = round + 1, updated_at = ?2
                 WHERE session_id = ?1",
                params![session_id, now],
            )
            .context("Failed to increment session round")?;
        ensure!(changed > 0, "Session '{session_id}' not found");
        let round: i64 = tx
            .query_row(
                "SELECT round FROM sessions WHERE session_id = ?1",
                params![session_id],
                |row| row.get(0),
            )
            .context("Failed to read updated round")?;
        tx.commit().context("Failed to commit round bump")?;
        Ok(u64::try_from(round).unwrap_or(0))
    }

    // -------------------------------------------------------------------------
    // 2. Exploration DAG + Hot/Cold Compaction
    // -------------------------------------------------------------------------

    pub fn add_node(
        &self,
        session_id: &str,
        kind: &str,
        state: &str,
        title: &str,
        body: &str,
        assigned_worker: Option<&str>,
    ) -> Result<i64> {
        validate_dag_kind(kind)?;
        validate_dag_state(state)?;
        let now = now_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO dag_nodes (session_id, kind, state, title, body, assigned_worker, cold_since_round, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)",
            params![session_id, kind, state, title, body, assigned_worker, now],
        )
        .context("Failed to insert DAG node")?;
        Ok(conn.last_insert_rowid())
    }

    pub fn add_edge(&self, from_id: i64, rel: &str, to_id: i64) -> Result<()> {
        validate_dag_rel(rel)?;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT OR IGNORE INTO dag_edges (from_id, rel, to_id) VALUES (?1, ?2, ?3)",
            params![from_id, rel, to_id],
        )
        .context("Failed to insert DAG edge")?;
        Ok(())
    }

    pub fn update_node_state(
        &self,
        node_id: i64,
        state: &str,
        assigned_worker: Option<&str>,
    ) -> Result<()> {
        validate_dag_state(state)?;
        let conn = self.lock_conn()?;
        let changed = conn
            .execute(
                "UPDATE dag_nodes
                 SET state = ?2, assigned_worker = ?3
                 WHERE id = ?1",
                params![node_id, state, assigned_worker],
            )
            .context("Failed to update DAG node state")?;
        ensure!(changed > 0, "DAG node {node_id} not found");
        Ok(())
    }

    pub fn claim_next_open_intent(
        &self,
        session_id: &str,
        worker_id: &str,
    ) -> Result<Option<DagNode>> {
        ensure!(
            !worker_id.trim().is_empty(),
            "worker_id must not be empty when claiming an intent"
        );
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("Failed to start atomic intent claim transaction")?;
        let candidate: Option<DagNode> = tx
            .query_row(
                "SELECT id, session_id, kind, state, title, body, assigned_worker, cold_since_round, created_at
                 FROM dag_nodes
                 WHERE session_id = ?1 AND kind = 'intent' AND state = 'open'
                 ORDER BY id ASC
                 LIMIT 1",
                params![session_id],
                row_to_dag_node,
            )
            .optional()
            .context("Failed to query open intent")?;

        let Some(mut node) = candidate else {
            tx.commit()?;
            return Ok(None);
        };

        tx.execute(
            "UPDATE dag_nodes
             SET state = 'running', assigned_worker = ?2, cold_since_round = NULL
             WHERE id = ?1 AND state = 'open'",
            params![node.id, worker_id],
        )
        .context("Failed to claim open intent")?;
        tx.commit().context("Failed to commit intent claim")?;

        node.state = "running".to_string();
        node.assigned_worker = Some(worker_id.to_string());
        node.cold_since_round = None;
        Ok(Some(node))
    }

    pub fn list_nodes(&self, session_id: &str) -> Result<Vec<DagNode>> {
        let conn = self.lock_conn()?;
        list_nodes_on_conn(&conn, session_id)
    }

    pub fn list_edges(&self, session_id: &str) -> Result<Vec<DagEdge>> {
        let conn = self.lock_conn()?;
        list_edges_on_conn(&conn, session_id)
    }

    /// Stamps `cold_since_round` for cold foldable nodes, clears the stamp if a
    /// node becomes hot again, and returns IDs that have remained cold for at
    /// least `COLD_FOLD_THRESHOLD_ROUNDS` (4) rounds and are not yet covered by
    /// a `digest` node.
    pub fn maintain_cold_stamps(
        &self,
        session_id: &str,
        current_round: u64,
    ) -> Result<Vec<i64>> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("Failed to begin cold-stamp maintenance transaction")?;

        let nodes = list_nodes_on_conn(&tx, session_id)?;
        let edges = list_edges_on_conn(&tx, session_id)?;
        let hot = compute_hot_set(&nodes, &edges);
        let covered: BTreeSet<i64> = edges
            .iter()
            .filter(|e| e.rel == "covers")
            .map(|e| e.to_id)
            .collect();

        let current_round_i64 = i64::try_from(current_round).unwrap_or(i64::MAX);
        let mut ready_to_fold = Vec::new();

        for node in &nodes {
            if hot.contains(&node.id) || !is_foldable_kind(&node.kind) {
                if node.cold_since_round.is_some() {
                    tx.execute(
                        "UPDATE dag_nodes SET cold_since_round = NULL WHERE id = ?1",
                        params![node.id],
                    )
                    .context("Failed to clear cold_since_round for revived node")?;
                }
                continue;
            }

            if covered.contains(&node.id) {
                continue;
            }

            let cold_since = match node.cold_since_round {
                Some(r) => r,
                None => {
                    tx.execute(
                        "UPDATE dag_nodes SET cold_since_round = ?2 WHERE id = ?1",
                        params![node.id, current_round_i64],
                    )
                    .context("Failed to stamp cold_since_round")?;
                    current_round
                }
            };

            if current_round.saturating_sub(cold_since) >= COLD_FOLD_THRESHOLD_ROUNDS {
                ready_to_fold.push(node.id);
            }
        }

        tx.commit().context("Failed to commit cold-stamp updates")?;
        Ok(ready_to_fold)
    }

    /// Recomputes the hot set inside an atomic transaction before committing,
    /// inserts a `digest` node, and links it via `covers` edges to every
    /// verified cold node in `node_ids`.
    pub fn fold_cold_nodes(
        &self,
        session_id: &str,
        node_ids: &[i64],
        digest_title: &str,
        digest_body: &str,
    ) -> Result<i64> {
        ensure!(!node_ids.is_empty(), "Cannot fold an empty set of node IDs");
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("Failed to begin fold_cold_nodes transaction")?;

        let nodes = list_nodes_on_conn(&tx, session_id)?;
        let edges = list_edges_on_conn(&tx, session_id)?;
        let hot = compute_hot_set(&nodes, &edges);
        let covered: BTreeSet<i64> = edges
            .iter()
            .filter(|e| e.rel == "covers")
            .map(|e| e.to_id)
            .collect();
        let node_by_id: BTreeMap<i64, &DagNode> = nodes.iter().map(|n| (n.id, n)).collect();

        let mut verified_cold = BTreeSet::new();
        for &nid in node_ids {
            if let Some(node) = node_by_id.get(&nid)
                && is_foldable_kind(&node.kind)
                && !hot.contains(&nid)
                && !covered.contains(&nid)
            {
                verified_cold.insert(nid);
            }
        }

        if verified_cold.is_empty() {
            bail!(
                "No eligible cold nodes remained to fold after rechecking hot set in session '{session_id}'"
            );
        }

        let now = now_rfc3339();
        tx.execute(
            "INSERT INTO dag_nodes (session_id, kind, state, title, body, assigned_worker, cold_since_round, created_at)
             VALUES (?1, 'digest', 'done', ?2, ?3, NULL, NULL, ?4)",
            params![session_id, digest_title, digest_body, now],
        )
        .context("Failed to insert digest node")?;
        let digest_id = tx.last_insert_rowid();

        for nid in verified_cold {
            tx.execute(
                "INSERT OR IGNORE INTO dag_edges (from_id, rel, to_id) VALUES (?1, 'covers', ?2)",
                params![digest_id, nid],
            )
            .context("Failed to insert covers edge")?;
        }

        tx.commit().context("Failed to commit folded digest")?;
        Ok(digest_id)
    }

    // -------------------------------------------------------------------------
    // 3. Asset Graph + Multi-Role Permission Matrix
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_asset(
        &self,
        session_id: &str,
        kind: &str,
        key: &str,
        method: Option<&str>,
        url: &str,
        metadata_json: &str,
        discovered_by: &str,
    ) -> Result<i64> {
        let now = now_rfc3339();
        let norm_method = method.map(|m| m.trim().to_ascii_uppercase());
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO assets (session_id, kind, key, method, url, metadata_json, discovered_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(session_id, kind, key) DO UPDATE SET
                method = excluded.method,
                url = excluded.url,
                metadata_json = excluded.metadata_json,
                discovered_by = excluded.discovered_by",
            params![
                session_id,
                kind,
                key,
                norm_method,
                url,
                metadata_json,
                discovered_by,
                now
            ],
        )
        .context("Failed to upsert asset")?;
        let id: i64 = conn
            .query_row(
                "SELECT id FROM assets WHERE session_id = ?1 AND kind = ?2 AND key = ?3",
                params![session_id, kind, key],
                |row| row.get(0),
            )
            .context("Failed to resolve upserted asset ID")?;
        Ok(id)
    }

    pub fn list_assets(&self, session_id: &str) -> Result<Vec<AssetNode>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, session_id, kind, key, method, url, metadata_json, discovered_by, created_at
             FROM assets
             WHERE session_id = ?1
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![session_id], |row| {
            Ok(AssetNode {
                id: row.get(0)?,
                session_id: row.get(1)?,
                kind: row.get(2)?,
                key: row.get(3)?,
                method: row.get(4)?,
                url: row.get(5)?,
                metadata_json: row.get(6)?,
                discovered_by: row.get(7)?,
                created_at: row.get(8)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .context("Failed to list assets")
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_perm_entry(
        &self,
        session_id: &str,
        method: &str,
        path: &str,
        role: &str,
        status: Option<u16>,
        body_len: usize,
        body_sha256: &str,
        tx_id: u64,
    ) -> Result<i64> {
        let norm_method = method.trim().to_ascii_uppercase();
        let status_i64 = status.map(i64::from);
        let body_len_i64 = i64::try_from(body_len).unwrap_or(i64::MAX);
        let tx_id_i64 = i64::try_from(tx_id).unwrap_or(i64::MAX);
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO perm_matrix (session_id, method, path, role, status, body_len, body_sha256, tx_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(session_id, method, path, role) DO UPDATE SET
                status = excluded.status,
                body_len = excluded.body_len,
                body_sha256 = excluded.body_sha256,
                tx_id = excluded.tx_id",
            params![
                session_id,
                norm_method,
                path,
                role,
                status_i64,
                body_len_i64,
                body_sha256,
                tx_id_i64
            ],
        )
        .context("Failed to record permission matrix entry")?;
        let id: i64 = conn
            .query_row(
                "SELECT id FROM perm_matrix
                 WHERE session_id = ?1 AND method = ?2 AND path = ?3 AND role = ?4",
                params![session_id, norm_method, path, role],
                |row| row.get(0),
            )
            .context("Failed to read permission matrix entry ID")?;
        Ok(id)
    }

    pub fn list_perm_matrix(&self, session_id: &str) -> Result<Vec<PermMatrixEntry>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, session_id, method, path, role, status, body_len, body_sha256, tx_id
             FROM perm_matrix
             WHERE session_id = ?1
             ORDER BY method ASC, path ASC, role ASC",
        )?;
        let rows = stmt.query_map(params![session_id], |row| {
            let status_raw: Option<i64> = row.get(5)?;
            let body_len_raw: i64 = row.get(6)?;
            let tx_id_raw: i64 = row.get(8)?;
            Ok(PermMatrixEntry {
                id: row.get(0)?,
                session_id: row.get(1)?,
                method: row.get(2)?,
                path: row.get(3)?,
                role: row.get(4)?,
                status: status_raw.and_then(|v| u16::try_from(v).ok()),
                body_len: usize::try_from(body_len_raw).unwrap_or(0),
                body_sha256: row.get(7)?,
                tx_id: u64::try_from(tx_id_raw).unwrap_or(0),
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .context("Failed to list permission matrix")
    }

    /// Compares every role's responses against `privileged_role` on each
    /// `(method, path)` pair and flags endpoints where a non-privileged,
    /// cross-user, or unauthenticated role receives a `2xx` response with a
    /// non-empty body matching or exposing privileged data.
    pub fn diff_permission_matrix(
        &self,
        session_id: &str,
        privileged_role: &str,
    ) -> Result<Vec<PermAnomaly>> {
        let entries = self.list_perm_matrix(session_id)?;
        let mut grouped: BTreeMap<(String, String), Vec<PermMatrixEntry>> = BTreeMap::new();
        for entry in entries {
            grouped
                .entry((entry.method.clone(), entry.path.clone()))
                .or_default()
                .push(entry);
        }

        let mut anomalies = Vec::new();
        for ((method, path), group) in grouped {
            let Some(baseline) = group
                .iter()
                .find(|e| e.role == privileged_role)
                .or_else(|| {
                    group
                        .iter()
                        .find(|e| e.role.eq_ignore_ascii_case(privileged_role))
                })
            else {
                continue;
            };

            let Some(baseline_status) = baseline.status else {
                continue;
            };
            if !(200..=299).contains(&baseline_status) || baseline.body_len == 0 {
                continue;
            }

            for entry in &group {
                if entry.role.eq_ignore_ascii_case(&baseline.role) {
                    continue;
                }
                let Some(exposed_status) = entry.status else {
                    continue;
                };
                if !(200..=299).contains(&exposed_status) || entry.body_len == 0 {
                    continue;
                }

                let exact_hash_match = !baseline.body_sha256.is_empty()
                    && entry.body_sha256 == baseline.body_sha256;
                let substantial_body =
                    entry.body_len >= 16 || entry.body_len >= baseline.body_len / 2;

                if exact_hash_match {
                    anomalies.push(PermAnomaly {
                        method: method.clone(),
                        path: path.clone(),
                        baseline_role: baseline.role.clone(),
                        baseline_status,
                        exposed_role: entry.role.clone(),
                        exposed_status,
                        tx_id: entry.tx_id,
                        reason: format!(
                            "Role '{}' received HTTP {} with identical response body ({} bytes, sha256 match) to privileged role '{}'.",
                            entry.role, exposed_status, entry.body_len, baseline.role
                        ),
                    });
                } else if substantial_body {
                    anomalies.push(PermAnomaly {
                        method: method.clone(),
                        path: path.clone(),
                        baseline_role: baseline.role.clone(),
                        baseline_status,
                        exposed_role: entry.role.clone(),
                        exposed_status,
                        tx_id: entry.tx_id,
                        reason: format!(
                            "Role '{}' received HTTP {} with non-empty body ({} bytes vs {} bytes for '{}') on privileged endpoint.",
                            entry.role,
                            exposed_status,
                            entry.body_len,
                            baseline.body_len,
                            baseline.role
                        ),
                    });
                }
            }
        }

        Ok(anomalies)
    }

    // -------------------------------------------------------------------------
    // 4. Searchable Traffic Index
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn insert_traffic(
        &self,
        session_id: &str,
        source: &str,
        method: &str,
        host: &str,
        path: &str,
        request_wire: &str,
        status: Option<u16>,
        response_headers_json: &str,
        response_body: &str,
        response_sha256: &str,
        duration_ms: u64,
    ) -> Result<u64> {
        let now = now_rfc3339();
        let norm_method = method.trim().to_ascii_uppercase();
        let digest = if response_sha256.is_empty() {
            sha256_hex(response_body.as_bytes())
        } else {
            response_sha256.to_string()
        };
        let status_i64 = status.map(i64::from);
        let duration_i64 = i64::try_from(duration_ms).unwrap_or(i64::MAX);

        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO traffic (
                session_id, source, method, host, path, request_wire,
                status, response_headers_json, response_body, response_sha256,
                duration_ms, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                session_id,
                source,
                norm_method,
                host,
                path,
                request_wire,
                status_i64,
                response_headers_json,
                response_body,
                digest,
                duration_i64,
                now
            ],
        )
        .context("Failed to insert traffic record")?;
        let tx_id = u64::try_from(conn.last_insert_rowid()).unwrap_or(0);
        Ok(tx_id)
    }

    /// Convenience adapter for persisting an autonomous `TrafficRecord`.
    pub fn insert_traffic_record(
        &self,
        session_id: &str,
        source: &str,
        host: &str,
        rec: &TrafficRecord,
    ) -> Result<u64> {
        let headers_json =
            serde_json::to_string(&rec.response_headers).unwrap_or_else(|_| "{}".to_string());
        self.insert_traffic(
            session_id,
            source,
            &rec.method,
            host,
            &rec.path,
            &rec.request_wire,
            rec.status,
            &headers_json,
            &rec.response_body_preview,
            &rec.response_sha256,
            rec.duration_ms,
        )
    }

    pub fn get_traffic(&self, tx_id: u64) -> Result<Option<StoredTraffic>> {
        let conn = self.lock_conn()?;
        let tx_id_i64 = i64::try_from(tx_id).unwrap_or(i64::MAX);
        conn.query_row(
            "SELECT tx_id, session_id, source, method, host, path, request_wire,
                    status, response_headers_json, response_body, response_sha256,
                    duration_ms, created_at
             FROM traffic
             WHERE tx_id = ?1",
            params![tx_id_i64],
            row_to_stored_traffic,
        )
        .optional()
        .context("Failed to load traffic record")
    }

    pub fn search_traffic(
        &self,
        session_id: &str,
        path_substr: Option<&str>,
        status: Option<u16>,
        body_contains: Option<&str>,
        limit: usize,
    ) -> Result<Vec<StoredTraffic>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_conn()?;
        let status_i64 = status.map(i64::from);
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let path_filter = path_substr.map(|s| s.to_ascii_lowercase());
        let body_filter = body_contains.map(|s| s.to_ascii_lowercase());

        let mut stmt = conn.prepare(
            "SELECT tx_id, session_id, source, method, host, path, request_wire,
                    status, response_headers_json, response_body, response_sha256,
                    duration_ms, created_at
             FROM traffic
             WHERE session_id = ?1
               AND (?2 IS NULL OR INSTR(LOWER(path), ?2) > 0)
               AND (?3 IS NULL OR status = ?3)
               AND (?4 IS NULL OR INSTR(LOWER(response_body), ?4) > 0)
             ORDER BY tx_id ASC
             LIMIT ?5",
        )?;
        let rows = stmt.query_map(
            params![session_id, path_filter, status_i64, body_filter, limit_i64],
            row_to_stored_traffic,
        )?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .context("Failed to search traffic records")
    }

    pub fn traffic_count(&self, session_id: &str) -> Result<usize> {
        let conn = self.lock_conn()?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM traffic WHERE session_id = ?1",
                params![session_id],
                |row| row.get(0),
            )
            .context("Failed to count traffic records")?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    // -------------------------------------------------------------------------
    // 5. Findings + Ordered Traffic Bindings + Retest History
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn insert_finding(
        &self,
        session_id: &str,
        title: &str,
        severity: &str,
        category: &str,
        summary: &str,
        remediation: &str,
        source: &str,
        line: u32,
        finding_json: &str,
    ) -> Result<i64> {
        ensure!(!title.trim().is_empty(), "Finding title must not be empty");
        let now = now_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO findings (
                session_id, title, severity, category, summary, remediation,
                source, line, status, verified_by_reporter, finding_json, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'open', 0, ?9, ?10)",
            params![
                session_id,
                title,
                severity,
                category,
                summary,
                remediation,
                source,
                i64::from(line),
                finding_json,
                now
            ],
        )
        .context("Failed to insert finding")?;
        Ok(conn.last_insert_rowid())
    }

    /// Convenience helper that persists a `crate::finding::Finding` and binds
    /// any `evidence_refs` whose `tx_id` exists in the `traffic` table.
    pub fn insert_finding_from_struct(
        &self,
        session_id: &str,
        finding: &Finding,
        summary: &str,
        remediation: &str,
    ) -> Result<i64> {
        let finding_json =
            serde_json::to_string(finding).context("Failed to serialize Finding to JSON")?;
        let severity = finding.severity.as_deref().unwrap_or("medium");
        let category = finding.category.as_deref().unwrap_or("unknown");
        let finding_id = self.insert_finding(
            session_id,
            &finding.title,
            severity,
            category,
            summary,
            remediation,
            &finding.source,
            finding.line,
            &finding_json,
        )?;
        for (idx, ev) in finding.evidence_refs.iter().enumerate() {
            if self.get_traffic(ev.tx_id)?.is_some() {
                self.bind_finding_traffic(
                    finding_id,
                    ev.tx_id,
                    evidence_role_str(ev.role),
                    &ev.note,
                    i64::try_from(idx).unwrap_or(0),
                )?;
            }
        }
        Ok(finding_id)
    }

    pub fn bind_finding_traffic(
        &self,
        finding_id: i64,
        tx_id: u64,
        role: &str,
        note: &str,
        ord: i64,
    ) -> Result<()> {
        let conn = self.lock_conn()?;
        let tx_id_i64 = i64::try_from(tx_id).unwrap_or(i64::MAX);
        conn.execute(
            "INSERT INTO finding_traffic (finding_id, tx_id, role, note, ord)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![finding_id, tx_id_i64, role, note, ord],
        )
        .context("Failed to bind traffic transaction to finding")?;
        Ok(())
    }

    pub fn get_finding_traffic(
        &self,
        finding_id: i64,
    ) -> Result<Vec<(StoredTraffic, String, String)>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT t.tx_id, t.session_id, t.source, t.method, t.host, t.path, t.request_wire,
                    t.status, t.response_headers_json, t.response_body, t.response_sha256,
                    t.duration_ms, t.created_at,
                    ft.role, ft.note
             FROM finding_traffic ft
             INNER JOIN traffic t ON t.tx_id = ft.tx_id
             WHERE ft.finding_id = ?1
             ORDER BY ft.ord ASC, ft.id ASC",
        )?;
        let rows = stmt.query_map(params![finding_id], |row| {
            let traffic = row_to_stored_traffic(row)?;
            let role: String = row.get(13)?;
            let note: String = row.get(14)?;
            Ok((traffic, role, note))
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .context("Failed to load traffic bound to finding")
    }

    pub fn mark_finding_verified(
        &self,
        finding_id: i64,
        verified: bool,
        remediation: &str,
    ) -> Result<()> {
        let conn = self.lock_conn()?;
        let verified_i64 = if verified { 1_i64 } else { 0_i64 };
        let changed = conn
            .execute(
                "UPDATE findings
                 SET verified_by_reporter = ?2,
                     remediation = CASE WHEN ?3 != '' THEN ?3 ELSE remediation END
                 WHERE id = ?1",
                params![finding_id, verified_i64, remediation],
            )
            .context("Failed to mark finding verification status")?;
        ensure!(changed > 0, "Finding {finding_id} not found");
        Ok(())
    }

    pub fn get_finding(&self, finding_id: i64) -> Result<Option<StoredFinding>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT id, session_id, title, severity, category, summary, remediation,
                    source, line, status, verified_by_reporter, finding_json, created_at
             FROM findings
             WHERE id = ?1",
            params![finding_id],
            row_to_stored_finding,
        )
        .optional()
        .context("Failed to query finding")
    }

    pub fn list_findings(&self, session_id: &str) -> Result<Vec<StoredFinding>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, session_id, title, severity, category, summary, remediation,
                    source, line, status, verified_by_reporter, finding_json, created_at
             FROM findings
             WHERE session_id = ?1
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![session_id], row_to_stored_finding)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .context("Failed to list findings")
    }

    /// Records a retest outcome for `finding_id`.
    /// - `"fixed"` updates `findings.status` to `"fixed"`.
    /// - `"reproduced"` updates `findings.status` to `"open"`.
    /// - `"inconclusive"` leaves `findings.status` unchanged.
    pub fn record_retest(
        &self,
        finding_id: i64,
        verdict: &str,
        reason: &str,
        evidence_md: &str,
    ) -> Result<i64> {
        ensure!(
            matches!(verdict, "fixed" | "reproduced" | "inconclusive"),
            "Invalid retest verdict '{verdict}' (expected fixed, reproduced, or inconclusive)"
        );
        let now = now_rfc3339();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("Failed to begin record_retest transaction")?;

        tx.execute(
            "INSERT INTO retest_history (finding_id, verdict, reason, evidence_md, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![finding_id, verdict, reason, evidence_md, now],
        )
        .context("Failed to insert retest history row")?;
        let retest_id = tx.last_insert_rowid();

        match verdict {
            "fixed" => {
                tx.execute(
                    "UPDATE findings SET status = 'fixed' WHERE id = ?1",
                    params![finding_id],
                )
                .context("Failed to mark finding fixed")?;
            }
            "reproduced" => {
                tx.execute(
                    "UPDATE findings SET status = 'open' WHERE id = ?1",
                    params![finding_id],
                )
                .context("Failed to reopen reproduced finding")?;
            }
            "inconclusive" => {}
            _ => unreachable!(),
        }

        tx.commit().context("Failed to commit retest record")?;
        Ok(retest_id)
    }

    /// Convenience wrapper accepting `crate::finding::RetestVerdict`.
    pub fn record_retest_verdict(
        &self,
        finding_id: i64,
        verdict: RetestVerdict,
        reason: &str,
        evidence_md: &str,
    ) -> Result<i64> {
        self.record_retest(finding_id, verdict.canonical_state(), reason, evidence_md)
    }

    pub fn list_retests(&self, finding_id: i64) -> Result<Vec<RetestHistoryRow>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, finding_id, verdict, reason, evidence_md, created_at
             FROM retest_history
             WHERE finding_id = ?1
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![finding_id], |row| {
            Ok(RetestHistoryRow {
                id: row.get(0)?,
                finding_id: row.get(1)?,
                verdict: row.get(2)?,
                reason: row.get(3)?,
                evidence_md: row.get(4)?,
                created_at: row.get(5)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .context("Failed to list retest history")
    }

    // -------------------------------------------------------------------------
    // 6. Guard Audit + Human-in-the-Loop Hints + Approval Queue (`ask`)
    // -------------------------------------------------------------------------

    pub fn insert_guard_audit(
        &self,
        session_id: &str,
        entry: &GuardAuditEntry,
    ) -> Result<i64> {
        let conn = self.lock_conn()?;
        let turn_i64 = i64::try_from(entry.turn).unwrap_or(i64::MAX);
        conn.execute(
            "INSERT INTO guard_audit (session_id, timestamp, turn, tool, action, reason, summary)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                session_id,
                entry.timestamp,
                turn_i64,
                entry.tool,
                entry.action,
                entry.reason,
                entry.summary
            ],
        )
        .context("Failed to insert guard audit entry")?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_guard_audit(
        &self,
        session_id: &str,
        limit: usize,
    ) -> Result<Vec<GuardAuditEntry>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_conn()?;
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = conn.prepare(
            "SELECT timestamp, turn, tool, action, reason, summary
             FROM guard_audit
             WHERE session_id = ?1
             ORDER BY id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![session_id, limit_i64], |row| {
            let turn_raw: i64 = row.get(1)?;
            Ok(GuardAuditEntry {
                timestamp: row.get(0)?,
                turn: usize::try_from(turn_raw).unwrap_or(0),
                tool: row.get(2)?,
                action: row.get(3)?,
                reason: row.get(4)?,
                summary: row.get(5)?,
            })
        })?;
        let mut out = rows
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("Failed to list guard audit entries")?;
        out.reverse();
        Ok(out)
    }

    pub fn add_human_hint(&self, session_id: &str, author: &str, text: &str) -> Result<i64> {
        ensure!(!text.trim().is_empty(), "Human hint text must not be empty");
        let now = now_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO human_hints (session_id, author, text, consumed, created_at)
             VALUES (?1, ?2, ?3, 0, ?4)",
            params![session_id, author, text, now],
        )
        .context("Failed to insert human hint")?;
        Ok(conn.last_insert_rowid())
    }

    pub fn consume_pending_hints(&self, session_id: &str) -> Result<Vec<HumanHint>> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("Failed to start hint consumption transaction")?;

        let mut hints = {
            let mut stmt = tx.prepare(
                "SELECT id, session_id, author, text, consumed, created_at
                 FROM human_hints
                 WHERE session_id = ?1 AND consumed = 0
                 ORDER BY id ASC",
            )?;
            let rows = stmt.query_map(params![session_id], row_to_human_hint)?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .context("Failed to read pending human hints")?
        };

        if !hints.is_empty() {
            for hint in &mut hints {
                tx.execute(
                    "UPDATE human_hints SET consumed = 1 WHERE id = ?1",
                    params![hint.id],
                )
                .context("Failed to mark human hint consumed")?;
                hint.consumed = true;
            }
        }

        tx.commit().context("Failed to commit hint consumption")?;
        Ok(hints)
    }

    pub fn list_human_hints(&self, session_id: &str) -> Result<Vec<HumanHint>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, session_id, author, text, consumed, created_at
             FROM human_hints
             WHERE session_id = ?1
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![session_id], row_to_human_hint)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .context("Failed to list human hints")
    }

    pub fn create_approval_request(
        &self,
        session_id: &str,
        worker_id: &str,
        tool: &str,
        summary: &str,
        args_json: &str,
    ) -> Result<i64> {
        let now = now_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO approval_requests (
                session_id, worker_id, tool, summary, args_json, status, decision_note, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending', NULL, ?6)",
            params![session_id, worker_id, tool, summary, args_json, now],
        )
        .context("Failed to create approval request")?;
        Ok(conn.last_insert_rowid())
    }

    pub fn resolve_approval(&self, id: i64, approved: bool, note: Option<&str>) -> Result<()> {
        let status = if approved { "approved" } else { "denied" };
        let conn = self.lock_conn()?;
        let changed = conn
            .execute(
                "UPDATE approval_requests
                 SET status = ?2, decision_note = ?3
                 WHERE id = ?1",
                params![id, status, note],
            )
            .context("Failed to resolve approval request")?;
        ensure!(changed > 0, "Approval request {id} not found");
        Ok(())
    }

    pub fn get_approval(&self, id: i64) -> Result<Option<ApprovalRequest>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT id, session_id, worker_id, tool, summary, args_json, status, decision_note, created_at
             FROM approval_requests
             WHERE id = ?1",
            params![id],
            row_to_approval_request,
        )
        .optional()
        .context("Failed to query approval request")
    }

    pub fn list_approvals(&self, session_id: &str) -> Result<Vec<ApprovalRequest>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, session_id, worker_id, tool, summary, args_json, status, decision_note, created_at
             FROM approval_requests
             WHERE session_id = ?1
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![session_id], row_to_approval_request)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .context("Failed to list approval requests")
    }

    // -------------------------------------------------------------------------
    // 7. Persistent Hypothesis State Machine (OPEN -> TESTING -> VERIFIED/REFUTED/PIVOT)
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_hypothesis(
        &self,
        session_id: &str,
        asset_key: &str,
        category: &str,
        title: &str,
        confidence: f64,
        parent_id: Option<&str>,
        pivot_reason: Option<&str>,
    ) -> Result<String> {
        ensure!(!asset_key.trim().is_empty(), "Hypothesis asset_key must not be empty");
        ensure!(!category.trim().is_empty(), "Hypothesis category must not be empty");
        let clamped_conf = confidence.clamp(0.0, 1.0);
        let key_material = format!(
            "{session_id}|{}|{}|{}",
            asset_key.trim(),
            category.trim().to_ascii_lowercase(),
            parent_id.unwrap_or("")
        );
        let digest = sha256_hex(key_material.as_bytes());
        let hyp_id = format!("hyp_{}", &digest[..12]);
        let now = now_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO hypotheses (
                id, session_id, asset_key, category, title, state, confidence,
                evidence_tx_ids, assigned_worker, parent_id, pivot_reason, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'OPEN', ?6, '[]', NULL, ?7, ?8, ?9, ?9)
             ON CONFLICT(id) DO UPDATE SET
                title = CASE WHEN excluded.title != '' THEN excluded.title ELSE hypotheses.title END,
                confidence = MAX(hypotheses.confidence, excluded.confidence),
                updated_at = excluded.updated_at",
            params![
                hyp_id,
                session_id,
                asset_key.trim(),
                category.trim().to_ascii_lowercase(),
                title.trim(),
                clamped_conf,
                parent_id,
                pivot_reason,
                now
            ],
        )
        .context("Failed to upsert hypothesis")?;
        Ok(hyp_id)
    }

    pub fn get_hypothesis(&self, id: &str) -> Result<Option<HypothesisRow>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT id, session_id, asset_key, category, title, state, confidence,
                    evidence_tx_ids, assigned_worker, parent_id, pivot_reason, created_at, updated_at
             FROM hypotheses
             WHERE id = ?1",
            params![id],
            row_to_hypothesis,
        )
        .optional()
        .context("Failed to load hypothesis")
    }

    pub fn list_hypotheses(
        &self,
        session_id: &str,
        state_filter: Option<&str>,
    ) -> Result<Vec<HypothesisRow>> {
        let norm_state = state_filter.map(|s| s.trim().to_ascii_uppercase());
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, session_id, asset_key, category, title, state, confidence,
                    evidence_tx_ids, assigned_worker, parent_id, pivot_reason, created_at, updated_at
             FROM hypotheses
             WHERE session_id = ?1
               AND (?2 IS NULL OR state = ?2)
             ORDER BY confidence DESC, created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![session_id, norm_state], row_to_hypothesis)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .context("Failed to list hypotheses")
    }

    pub fn claim_next_open_hypothesis(
        &self,
        session_id: &str,
        worker_id: &str,
    ) -> Result<Option<HypothesisRow>> {
        let now = now_rfc3339();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("Failed to start hypothesis claim transaction")?;
        let next_id: Option<String> = tx
            .query_row(
                "SELECT id FROM hypotheses
                 WHERE session_id = ?1 AND state = 'OPEN'
                 ORDER BY confidence DESC, created_at ASC
                 LIMIT 1",
                params![session_id],
                |row| row.get(0),
            )
            .optional()
            .context("Failed to query next OPEN hypothesis")?;
        let Some(hid) = next_id else {
            tx.commit()?;
            return Ok(None);
        };
        tx.execute(
            "UPDATE hypotheses
             SET state = 'TESTING', assigned_worker = ?2, updated_at = ?3
             WHERE id = ?1",
            params![hid, worker_id, now],
        )
        .context("Failed to claim hypothesis into TESTING state")?;
        let claimed = tx.query_row(
            "SELECT id, session_id, asset_key, category, title, state, confidence,
                    evidence_tx_ids, assigned_worker, parent_id, pivot_reason, created_at, updated_at
             FROM hypotheses WHERE id = ?1",
            params![hid],
            row_to_hypothesis,
        )?;
        tx.commit()?;
        Ok(Some(claimed))
    }

    pub fn transition_hypothesis(
        &self,
        id: &str,
        new_state: &str,
        evidence_tx_ids: &[u64],
        reason: Option<&str>,
    ) -> Result<HypothesisRow> {
        let norm_state = new_state.trim().to_ascii_uppercase();
        ensure!(
            matches!(norm_state.as_str(), "OPEN" | "TESTING" | "VERIFIED" | "REFUTED" | "PIVOT"),
            "Invalid hypothesis state '{new_state}' (expected OPEN, TESTING, VERIFIED, REFUTED, or PIVOT)"
        );
        if norm_state == "VERIFIED" {
            ensure!(
                !evidence_tx_ids.is_empty(),
                "Transitioning hypothesis '{id}' to VERIFIED requires at least one real evidence tx_id"
            );
        }

        let now = now_rfc3339();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("Failed to begin hypothesis transition transaction")?;

        let existing = tx
            .query_row(
                "SELECT id, session_id, asset_key, category, title, state, confidence,
                        evidence_tx_ids, assigned_worker, parent_id, pivot_reason, created_at, updated_at
                 FROM hypotheses WHERE id = ?1",
                params![id],
                row_to_hypothesis,
            )
            .optional()?
            .with_context(|| format!("Hypothesis '{id}' not found"))?;

        let mut merged_txs = existing.evidence_tx_ids;
        for &tid in evidence_tx_ids {
            let tid_i64 = i64::try_from(tid).unwrap_or(i64::MAX);
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT tx_id FROM traffic WHERE tx_id = ?1 AND session_id = ?2",
                    params![tid_i64, existing.session_id],
                    |r| r.get(0),
                )
                .optional()?;
            ensure!(
                exists.is_some(),
                "Traffic tx_id={tid} does not exist in session '{}'",
                existing.session_id
            );
            if !merged_txs.contains(&tid) {
                merged_txs.push(tid);
            }
        }
        let encoded_txs = serde_json::to_string(&merged_txs).unwrap_or_else(|_| "[]".to_string());

        tx.execute(
            "UPDATE hypotheses
             SET state = ?2,
                 evidence_tx_ids = ?3,
                 pivot_reason = COALESCE(?4, pivot_reason),
                 updated_at = ?5
             WHERE id = ?1",
            params![id, norm_state, encoded_txs, reason, now],
        )
        .context("Failed to update hypothesis state")?;

        let updated = tx.query_row(
            "SELECT id, session_id, asset_key, category, title, state, confidence,
                    evidence_tx_ids, assigned_worker, parent_id, pivot_reason, created_at, updated_at
             FROM hypotheses WHERE id = ?1",
            params![id],
            row_to_hypothesis,
        )?;
        tx.commit()?;
        Ok(updated)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn pivot_hypothesis(
        &self,
        parent_id: &str,
        new_asset_key: &str,
        new_category: &str,
        title: &str,
        pivot_reason: &str,
        confidence: f64,
        evidence_tx_ids: &[u64],
    ) -> Result<HypothesisRow> {
        ensure!(!pivot_reason.trim().is_empty(), "pivot_reason must not be empty");
        let parent = self
            .get_hypothesis(parent_id)?
            .with_context(|| format!("Parent hypothesis '{parent_id}' not found"))?;
        if matches!(parent.state.as_str(), "OPEN" | "TESTING") {
            let _ = self.transition_hypothesis(
                parent_id,
                "PIVOT",
                evidence_tx_ids,
                Some(pivot_reason),
            )?;
        }
        let child_id = self.upsert_hypothesis(
            &parent.session_id,
            new_asset_key,
            new_category,
            title,
            confidence,
            Some(parent_id),
            Some(pivot_reason),
        )?;
        self.get_hypothesis(&child_id)?
            .context("Failed to load newly created pivot hypothesis")
    }
}

fn list_nodes_on_conn(conn: &Connection, session_id: &str) -> Result<Vec<DagNode>> {
    let mut stmt = conn.prepare(
        "SELECT id, session_id, kind, state, title, body, assigned_worker, cold_since_round, created_at
         FROM dag_nodes
         WHERE session_id = ?1
         ORDER BY id ASC",
    )?;
    let rows = stmt.query_map(params![session_id], row_to_dag_node)?;
    rows.collect::<std::result::Result<Vec<_>, _>>()
        .context("Failed to list DAG nodes")
}

fn list_edges_on_conn(conn: &Connection, session_id: &str) -> Result<Vec<DagEdge>> {
    let mut stmt = conn.prepare(
        "SELECT e.from_id, e.rel, e.to_id
         FROM dag_edges e
         INNER JOIN dag_nodes n ON n.id = e.from_id
         WHERE n.session_id = ?1
         ORDER BY e.from_id ASC, e.rel ASC, e.to_id ASC",
    )?;
    let rows = stmt.query_map(params![session_id], |row| {
        Ok(DagEdge {
            from_id: row.get(0)?,
            rel: row.get(1)?,
            to_id: row.get(2)?,
        })
    })?;
    rows.collect::<std::result::Result<Vec<_>, _>>()
        .context("Failed to list DAG edges")
}

fn row_to_session_summary(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionSummary> {
    let round_raw: i64 = row.get(6)?;
    Ok(SessionSummary {
        session_id: row.get(0)?,
        target: row.get(1)?,
        goal: row.get(2)?,
        model: row.get(3)?,
        status: row.get(4)?,
        summary: row.get(5)?,
        round: u64::try_from(round_raw).unwrap_or(0),
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}

fn row_to_dag_node(row: &rusqlite::Row<'_>) -> rusqlite::Result<DagNode> {
    let cold_raw: Option<i64> = row.get(7)?;
    Ok(DagNode {
        id: row.get(0)?,
        session_id: row.get(1)?,
        kind: row.get(2)?,
        state: row.get(3)?,
        title: row.get(4)?,
        body: row.get(5)?,
        assigned_worker: row.get(6)?,
        cold_since_round: cold_raw.and_then(|v| u64::try_from(v).ok()),
        created_at: row.get(8)?,
    })
}

fn row_to_stored_traffic(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredTraffic> {
    let tx_id_raw: i64 = row.get(0)?;
    let status_raw: Option<i64> = row.get(7)?;
    let duration_raw: i64 = row.get(11)?;
    Ok(StoredTraffic {
        tx_id: u64::try_from(tx_id_raw).unwrap_or(0),
        session_id: row.get(1)?,
        source: row.get(2)?,
        method: row.get(3)?,
        host: row.get(4)?,
        path: row.get(5)?,
        request_wire: row.get(6)?,
        status: status_raw.and_then(|v| u16::try_from(v).ok()),
        response_headers_json: row.get(8)?,
        response_body: row.get(9)?,
        response_sha256: row.get(10)?,
        duration_ms: u64::try_from(duration_raw).unwrap_or(0),
        created_at: row.get(12)?,
    })
}

fn row_to_stored_finding(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredFinding> {
    let line_raw: i64 = row.get(8)?;
    let verified_raw: i64 = row.get(10)?;
    Ok(StoredFinding {
        id: row.get(0)?,
        session_id: row.get(1)?,
        title: row.get(2)?,
        severity: row.get(3)?,
        category: row.get(4)?,
        summary: row.get(5)?,
        remediation: row.get(6)?,
        source: row.get(7)?,
        line: u32::try_from(line_raw).unwrap_or(0),
        status: row.get(9)?,
        verified_by_reporter: verified_raw != 0,
        finding_json: row.get(11)?,
        created_at: row.get(12)?,
    })
}

fn row_to_human_hint(row: &rusqlite::Row<'_>) -> rusqlite::Result<HumanHint> {
    let consumed_raw: i64 = row.get(4)?;
    Ok(HumanHint {
        id: row.get(0)?,
        session_id: row.get(1)?,
        author: row.get(2)?,
        text: row.get(3)?,
        consumed: consumed_raw != 0,
        created_at: row.get(5)?,
    })
}

fn row_to_approval_request(row: &rusqlite::Row<'_>) -> rusqlite::Result<ApprovalRequest> {
    Ok(ApprovalRequest {
        id: row.get(0)?,
        session_id: row.get(1)?,
        worker_id: row.get(2)?,
        tool: row.get(3)?,
        summary: row.get(4)?,
        args_json: row.get(5)?,
        status: row.get(6)?,
        decision_note: row.get(7)?,
        created_at: row.get(8)?,
    })
}

fn row_to_hypothesis(row: &rusqlite::Row<'_>) -> rusqlite::Result<HypothesisRow> {
    let raw_txs: String = row.get(7)?;
    let evidence_tx_ids: Vec<u64> = serde_json::from_str(&raw_txs).unwrap_or_default();
    Ok(HypothesisRow {
        id: row.get(0)?,
        session_id: row.get(1)?,
        asset_key: row.get(2)?,
        category: row.get(3)?,
        title: row.get(4)?,
        state: row.get(5)?,
        confidence: row.get(6)?,
        evidence_tx_ids,
        assigned_worker: row.get(8)?,
        parent_id: row.get(9)?,
        pivot_reason: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dag_atomic_claim_and_hot_cold_compaction() -> Result<()> {
        let db = SessionDb::open_in_memory()?;
        let sid = db.create_session("http://127.0.0.1:4000", Some("Audit invoices API"), "test-model")?;
        assert!(sid.starts_with("sess_"));
        assert_eq!(db.bump_round(&sid)?, 1);

        let goal = db.add_node(&sid, "goal", "open", "Root goal", "Check tenant isolation", None)?;
        let done_parent = db.add_node(&sid, "intent", "done", "Enumerate routes", "Scanned /api", Some("w1"))?;
        let dead_branch = db.add_node(&sid, "intent", "done", "Old probe", "Tried /health", Some("w1"))?;
        let dead_fact = db.add_node(&sid, "fact", "done", "Health is 200", "Nothing interesting", None)?;
        let finding = db.add_node(&sid, "finding", "done", "BOLA on /invoices", "Confirmed", None)?;
        let open_intent_1 = db.add_node(&sid, "intent", "open", "Test invoice swap", "Swap user_a/user_b", None)?;
        let open_intent_2 = db.add_node(&sid, "intent", "open", "Test export endpoint", "Check CSV export", None)?;
        let live_child_fact = db.add_node(&sid, "fact", "done", "Invoice IDs are sequential", "2001, 2002", None)?;

        db.add_edge(goal, "spawns", done_parent)?;
        db.add_edge(goal, "spawns", dead_branch)?;
        db.add_edge(dead_branch, "yields", dead_fact)?;
        db.add_edge(dead_branch, "yields", finding)?;
        db.add_edge(done_parent, "spawns", open_intent_1)?;
        db.add_edge(open_intent_1, "yields", live_child_fact)?;
        db.add_edge(goal, "spawns", open_intent_2)?;

        // Atomic claims hand out distinct open intents and return None once exhausted.
        let c1 = db.claim_next_open_intent(&sid, "worker-a")?.expect("first intent");
        let c2 = db.claim_next_open_intent(&sid, "worker-b")?.expect("second intent");
        let c3 = db.claim_next_open_intent(&sid, "worker-c")?;
        assert_eq!(c1.id, open_intent_1);
        assert_eq!(c1.state, "running");
        assert_eq!(c1.assigned_worker.as_deref(), Some("worker-a"));
        assert_eq!(c2.id, open_intent_2);
        assert_eq!(c2.state, "running");
        assert!(c3.is_none());

        // Hot set must include live intents, their ancestors (done_parent, goal),
        // direct children (live_child_fact), and never-fold nodes (finding, goal).
        let nodes = db.list_nodes(&sid)?;
        let edges = db.list_edges(&sid)?;
        let hot = compute_hot_set(&nodes, &edges);
        assert!(hot.contains(&goal));
        assert!(hot.contains(&done_parent));
        assert!(hot.contains(&open_intent_1));
        assert!(hot.contains(&open_intent_2));
        assert!(hot.contains(&live_child_fact));
        assert!(hot.contains(&finding));
        // Dead branch and its fact must be COLD.
        assert!(!hot.contains(&dead_branch));
        assert!(!hot.contains(&dead_fact));

        // Round 1 stamps cold_since_round = 1; not ready to fold yet.
        assert!(db.maintain_cold_stamps(&sid, 1)?.is_empty());
        // Round 4 is 3 rounds elapsed (< 4); still not ready.
        assert!(db.maintain_cold_stamps(&sid, 4)?.is_empty());
        // Round 5 is 4 rounds elapsed (>= 4); dead_branch and dead_fact ready.
        let ready = db.maintain_cold_stamps(&sid, 5)?;
        assert_eq!(ready, vec![dead_branch, dead_fact]);

        // Attempt to fold dead nodes PLUS finding (finding must be silently skipped by recheck).
        let digest_id = db.fold_cold_nodes(
            &sid,
            &[dead_branch, dead_fact, finding, done_parent],
            "Compacted health probe",
            "Probed /health; returned 200 with no auth surface.",
        )?;

        let edges_after = db.list_edges(&sid)?;
        let covered_targets: BTreeSet<i64> = edges_after
            .iter()
            .filter(|e| e.from_id == digest_id && e.rel == "covers")
            .map(|e| e.to_id)
            .collect();
        assert!(covered_targets.contains(&dead_branch));
        assert!(covered_targets.contains(&dead_fact));
        assert!(!covered_targets.contains(&finding));
        assert!(!covered_targets.contains(&done_parent));

        // Already-covered nodes should not be reported again in subsequent rounds.
        assert!(db.maintain_cold_stamps(&sid, 9)?.is_empty());

        // Covers edges must not leak hotness back into folded cold nodes.
        let nodes_after = db.list_nodes(&sid)?;
        let hot_after = compute_hot_set(&nodes_after, &edges_after);
        assert!(hot_after.contains(&digest_id));
        assert!(!hot_after.contains(&dead_branch));
        assert!(!hot_after.contains(&dead_fact));

        Ok(())
    }

    #[test]
    fn permission_matrix_detects_cross_role_and_unauth_anomalies() -> Result<()> {
        let db = SessionDb::open_in_memory()?;
        let sid = db.create_session("https://staging.example.test", None, "test-model")?;

        let tx_admin = db.insert_traffic(
            &sid,
            "http_probe",
            "GET",
            "staging.example.test",
            "/api/admin/invoices/2002",
            "GET /api/admin/invoices/2002 HTTP/1.1\r\n\r\n",
            Some(200),
            "{}",
            r#"{"invoice":2002,"total":9900,"owner":"acme"}"#,
            "",
            12,
        )?;
        let tx_user_b = db.insert_traffic(
            &sid,
            "http_probe",
            "GET",
            "staging.example.test",
            "/api/admin/invoices/2002",
            "GET /api/admin/invoices/2002 HTTP/1.1\r\n\r\n",
            Some(200),
            "{}",
            r#"{"invoice":2002,"total":9900,"owner":"acme"}"#,
            "",
            11,
        )?;
        let tx_denied = db.insert_traffic(
            &sid,
            "http_probe",
            "GET",
            "staging.example.test",
            "/api/admin/audit-log",
            "GET /api/admin/audit-log HTTP/1.1\r\n\r\n",
            Some(403),
            "{}",
            r#"{"error":"forbidden"}"#,
            "",
            8,
        )?;

        let shared_hash = sha256_hex(br#"{"invoice":2002,"total":9900,"owner":"acme"}"#);
        db.record_perm_entry(&sid, "get", "/api/admin/invoices/2002", "admin", Some(200), 45, &shared_hash, tx_admin)?;
        db.record_perm_entry(&sid, "GET", "/api/admin/invoices/2002", "user_b", Some(200), 45, &shared_hash, tx_user_b)?;
        db.record_perm_entry(&sid, "GET", "/api/admin/audit-log", "admin", Some(200), 128, "hash_audit", tx_admin)?;
        db.record_perm_entry(&sid, "GET", "/api/admin/audit-log", "user_b", Some(403), 21, "hash_403", tx_denied)?;

        let anomalies = db.diff_permission_matrix(&sid, "admin")?;
        assert_eq!(anomalies.len(), 1);
        assert_eq!(anomalies[0].method, "GET");
        assert_eq!(anomalies[0].path, "/api/admin/invoices/2002");
        assert_eq!(anomalies[0].exposed_role, "user_b");
        assert_eq!(anomalies[0].exposed_status, 200);
        assert_eq!(anomalies[0].tx_id, tx_user_b);
        assert!(anomalies[0].reason.contains("sha256 match"));

        // Asset upsert deduplicates cleanly.
        let a1 = db.upsert_asset(&sid, "endpoint", "GET:/api/admin/invoices/2002", Some("get"), "/api/admin/invoices/2002", "{}", "spa-recon")?;
        let a2 = db.upsert_asset(&sid, "endpoint", "GET:/api/admin/invoices/2002", Some("GET"), "/api/admin/invoices/2002", r#"{"auth":"required"}"#, "worker-1")?;
        assert_eq!(a1, a2);
        let assets = db.list_assets(&sid)?;
        assert_eq!(assets.len(), 1);
        assert_eq!(assets[0].discovered_by, "worker-1");

        Ok(())
    }

    #[test]
    fn traffic_search_finding_binding_and_retest_transitions() -> Result<()> {
        let db = SessionDb::open_in_memory()?;
        let sid = db.create_session("http://127.0.0.1:4100", None, "test-model")?;

        let tx1 = db.insert_traffic(
            &sid,
            "http_probe",
            "GET",
            "127.0.0.1:4100",
            "/api/invoices/2002",
            "GET /api/invoices/2002 HTTP/1.1\r\nX-User: 1002\r\n\r\n",
            Some(200),
            r#"{"content-type":"application/json"}"#,
            r#"{"owner":"1002","secret":"INV-SECRET-99"}"#,
            "",
            15,
        )?;
        let tx2 = db.insert_traffic(
            &sid,
            "http_probe",
            "GET",
            "127.0.0.1:4100",
            "/api/invoices/2002",
            "GET /api/invoices/2002 HTTP/1.1\r\nX-User: 1001\r\n\r\n",
            Some(200),
            r#"{"content-type":"application/json"}"#,
            r#"{"owner":"1002","secret":"INV-SECRET-99"}"#,
            "",
            18,
        )?;
        let _tx3 = db.insert_traffic(
            &sid,
            "http_probe",
            "GET",
            "127.0.0.1:4100",
            "/api/health",
            "GET /api/health HTTP/1.1\r\n\r\n",
            Some(404),
            "{}",
            "not found",
            "",
            4,
        )?;

        assert_eq!(db.traffic_count(&sid)?, 3);
        let matches = db.search_traffic(&sid, Some("invoices"), Some(200), Some("inv-secret"), 10)?;
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].tx_id, tx1);
        assert_eq!(matches[1].tx_id, tx2);

        let fid = db.insert_finding(
            &sid,
            "Cross-tenant invoice BOLA",
            "high",
            "bola",
            "User 1001 read user 1002 invoice",
            "Verify invoice.owner_id == current_user.id",
            "src/invoices.rs",
            42,
            r#"{"title":"Cross-tenant invoice BOLA"}"#,
        )?;
        db.bind_finding_traffic(fid, tx2, "proof", "Cross-user unauthorized read", 2)?;
        db.bind_finding_traffic(fid, tx1, "baseline", "Owner positive control", 1)?;

        let bound = db.get_finding_traffic(fid)?;
        assert_eq!(bound.len(), 2);
        assert_eq!(bound[0].0.tx_id, tx1);
        assert_eq!(bound[0].1, "baseline");
        assert_eq!(bound[1].0.tx_id, tx2);
        assert_eq!(bound[1].1, "proof");

        db.mark_finding_verified(fid, true, "Enforce owner check on invoice lookup")?;
        let f = db.get_finding(fid)?.expect("finding exists");
        assert!(f.verified_by_reporter);
        assert_eq!(f.status, "open");
        assert_eq!(f.remediation, "Enforce owner check on invoice lookup");

        // Inconclusive retest must NOT change status.
        db.record_retest(fid, "inconclusive", "WAF challenge interrupted replay", "md1")?;
        assert_eq!(db.get_finding(fid)?.unwrap().status, "open");

        // Fixed retest marks finding fixed.
        db.record_retest(fid, "fixed", "403 cross-user, 200 owner", "md2")?;
        assert_eq!(db.get_finding(fid)?.unwrap().status, "fixed");

        // Subsequent inconclusive retest still leaves fixed unchanged.
        db.record_retest(fid, "inconclusive", "Server restarting", "md3")?;
        assert_eq!(db.get_finding(fid)?.unwrap().status, "fixed");

        // Reproduced retest reopens the finding.
        db.record_retest(fid, "reproduced", "Regression allowed 200 cross-user", "md4")?;
        assert_eq!(db.get_finding(fid)?.unwrap().status, "open");

        assert_eq!(db.list_retests(fid)?.len(), 4);
        Ok(())
    }

    #[test]
    fn guard_audit_human_hints_and_approval_lifecycle() -> Result<()> {
        let db = SessionDb::open_in_memory()?;
        let sid = db.create_session("http://127.0.0.1:4200", None, "test-model")?;

        db.insert_guard_audit(
            &sid,
            &GuardAuditEntry {
                timestamp: now_rfc3339(),
                turn: 1,
                tool: "http_probe".to_string(),
                action: "deny".to_string(),
                reason: "DELETE blocked".to_string(),
                summary: "DELETE /api/users/1".to_string(),
            },
        )?;
        let audits = db.list_guard_audit(&sid, 10)?;
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].action, "deny");

        // Human hints: pending -> consumed once -> empty on second consume.
        db.add_human_hint(&sid, "operator", "Check /api/v2/graphql introspection")?;
        db.add_human_hint(&sid, "operator", "User B cookie is in vault")?;
        let pending = db.consume_pending_hints(&sid)?;
        assert_eq!(pending.len(), 2);
        assert!(pending.iter().all(|h| h.consumed));
        assert!(db.consume_pending_hints(&sid)?.is_empty());
        assert_eq!(db.list_human_hints(&sid)?.len(), 2);

        // Approval lifecycle: pending -> approved / denied.
        let req1 = db.create_approval_request(
            &sid,
            "worker-1",
            "http_probe",
            "POST /api/billing/refund",
            r#"{"method":"POST","path":"/api/billing/refund"}"#,
        )?;
        let req2 = db.create_approval_request(
            &sid,
            "worker-2",
            "sandbox_exec",
            "nuclei -t cves",
            r#"{"command":"nuclei -t cves"}"#,
        )?;
        assert_eq!(db.get_approval(req1)?.unwrap().status, "pending");

        db.resolve_approval(req1, true, Some("Approved for staging test account"))?;
        db.resolve_approval(req2, false, Some("Out of scope"))?;

        let a1 = db.get_approval(req1)?.unwrap();
        assert_eq!(a1.status, "approved");
        assert_eq!(
            a1.decision_note.as_deref(),
            Some("Approved for staging test account")
        );
        let a2 = db.get_approval(req2)?.unwrap();
        assert_eq!(a2.status, "denied");
        assert_eq!(db.list_approvals(&sid)?.len(), 2);

        // Session status updates preserve summary when None is passed.
        db.update_session_status(&sid, "paused", Some("Waiting on approval"))?;
        db.update_session_status(&sid, "completed", None)?;
        let latest = db.latest_session()?.expect("latest session");
        assert_eq!(latest.session_id, sid);
        assert_eq!(latest.status, "completed");
        assert_eq!(latest.summary.as_deref(), Some("Waiting on approval"));

        Ok(())
    }

    #[test]
    fn opens_wal_database_in_project_august_dir() -> Result<()> {
        let temp_root = std::env::temp_dir().join(format!(
            "august-cli-sessiondb-test-{}",
            std::process::id()
        ));
        if temp_root.exists() {
            fs::remove_dir_all(&temp_root)?;
        }
        fs::create_dir_all(&temp_root)?;

        let db = SessionDb::open(&temp_root)?;
        let sid = db.create_session("http://127.0.0.1:4300", Some("Local test"), "test-model")?;
        assert!(temp_root.join(".august-cyber").join(SESSION_DB_FILENAME).is_file());
        assert_eq!(db.latest_session()?.unwrap().session_id, sid);

        fs::remove_dir_all(&temp_root)?;
        Ok(())
    }

    #[test]
    fn hypothesis_state_machine_enforces_tx_proof_and_pivots() -> Result<()> {
        let db = SessionDb::open_in_memory()?;
        let sid = db.create_session("http://127.0.0.1:47652", Some("Hypothesis board test"), "test-model")?;

        let h1 = db.upsert_hypothesis(
            &sid,
            "GET /users/<id>/documents/<doc>",
            "bola",
            "Verify cross-user document BOLA",
            0.90,
            None,
            None,
        )?;
        let h2 = db.upsert_hypothesis(
            &sid,
            "POST /graphql",
            "graphql_bola",
            "Verify GraphQL mutation BOLA",
            0.80,
            None,
            None,
        )?;
        assert_eq!(db.list_hypotheses(&sid, Some("OPEN"))?.len(), 2);

        // Highest confidence hypothesis is claimed first into TESTING.
        let claimed = db.claim_next_open_hypothesis(&sid, "worker-1")?.expect("claimed h1");
        assert_eq!(claimed.id, h1);
        assert_eq!(claimed.state, "TESTING");

        // VERIFIED without real traffic tx_ids MUST fail!
        assert!(db.transition_hypothesis(&h1, "VERIFIED", &[], None).is_err());
        assert!(db.transition_hypothesis(&h1, "VERIFIED", &[9999], None).is_err());

        // Insert real traffic tx and verify transition succeeds.
        let tx_id = db.insert_traffic(
            &sid,
            "http_probe",
            "GET",
            "127.0.0.1:47652",
            "/users/u1002/documents/doc1",
            "GET /users/u1002/documents/doc1 HTTP/1.1\r\n\r\n",
            Some(200),
            "{}",
            r#"{"owner":"u1002"}"#,
            "",
            5,
        )?;
        let verified = db.transition_hypothesis(&h1, "VERIFIED", &[tx_id], Some("200 cross-owner leak"))?;
        assert_eq!(verified.state, "VERIFIED");
        assert_eq!(verified.evidence_tx_ids, vec![tx_id]);

        // Pivot h2 into a child hypothesis while marking h2 PIVOT.
        let child = db.pivot_hypothesis(
            &h2,
            "POST /graphql#updateDocument",
            "graphql_bola",
            "Test updateDocument mutation cross-owner write",
            "Query blocked, pivoting to mutation",
            0.88,
            &[tx_id],
        )?;
        assert_eq!(child.state, "OPEN");
        assert_eq!(child.parent_id.as_deref(), Some(h2.as_str()));
        assert_eq!(db.get_hypothesis(&h2)?.unwrap().state, "PIVOT");
        Ok(())
    }
}

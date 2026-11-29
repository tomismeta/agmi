//! Qualify and dispatch the same private snapshot of the configured executable.
//! The operator must trust the executable; its native header is not proof that it is self-contained.
//! A loopback fixture measures the native encoder, not a substitute provider.
use super::*;
use std::borrow::Cow;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::sync::Arc;
use tokio::sync::Mutex;

mod probe;

const UNAVAILABLE: SolverNotStarted = SolverNotStarted("native_qualification_unavailable");
const FAILED: SolverNotStarted = SolverNotStarted("native_qualification_failed");
const MAX_IMAGE: u64 = 512 * 1024 * 1024;
const MAX_MODELS_DB: u64 = 64 * 1024 * 1024;
const STOCK_ENDPOINT: &str = "https://opencode.ai/inference/go/v1";
const STOCK_ANTHROPIC_ENDPOINT: &str = "https://opencode.ai/inference/go";
#[cfg(feature = "omp-go-fixture")]
const FIXTURE_KEY: &str = "agmi-loopback-fixture";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileStamp {
    device: u64,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl From<std::fs::Metadata> for FileStamp {
    fn from(m: std::fs::Metadata) -> Self {
        Self {
            device: m.dev(),
            inode: m.ino(),
            size: m.len(),
            modified: (m.mtime(), m.mtime_nsec()),
            changed: (m.ctime(), m.ctime_nsec()),
        }
    }
}

fn stamp(path: &Path) -> Result<Option<FileStamp>> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(Some(m.into())),
        Ok(_) => Err(UNAVAILABLE.into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(UNAVAILABLE.into()),
    }
}

fn executable_stamp(path: &Path) -> Result<FileStamp> {
    use std::os::unix::ffi::OsStrExt;

    let current = stamp(path)?.context(UNAVAILABLE)?;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).context(UNAVAILABLE)?;
    // An executable scratch copy must not bypass a disabled installation.
    ensure!(
        unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr(), libc::X_OK, libc::AT_EACCESS) }
            == 0,
        UNAVAILABLE
    );
    Ok(current)
}

#[derive(Debug, PartialEq, Eq)]
struct Scope {
    home: PathBuf,
    files: Inventory,
    endpoint: Cow<'static, str>,
    catalog_digest: Option<String>,
}

const MAX_MODELS_DB_ROW_BYTES: usize = 8 * 1024 * 1024;
const MAX_PROBE_MODEL_JSON: usize = 64 * 1024;

/// Non-credential `opencode-go` model descriptor keys permitted to cross from
/// `~/.omp/agent/models.db` into the isolated `bwrap` qualification sandbox.
const SAFE_CACHED_MODEL_KEYS: &[&str] = &[
    "api",
    "baseUrl",
    "capabilities",
    "compat",
    "compatConfig",
    "contextWindow",
    "cost",
    "defaultParams",
    "extraBody",
    "hostedImage",
    "id",
    "identity",
    "imageModel",
    "input",
    "int",
    "kind",
    "maxTokens",
    "maxTokensField",
    "modalities",
    "name",
    "options",
    "parameters",
    "provider",
    "providerOptions",
    "reasoning",
    "reasoningEffortMap",
    "requiresGlyphTokenization",
    "supportsComputerUse",
    "supportsDeveloperRole",
    "supportsReasoningEffort",
    "supportsStore",
    "supportsTools",
    "thinking",
    "thinkingFormat",
    "tokenizer",
    "tps",
    "webSearch",
    "webSearchModel",
    "wireModelId",
];

fn check_models_db_safe(home: &Path) -> Result<Option<PathBuf>> {
    for dir in [home.join(".omp"), home.join(".omp/agent")] {
        match std::fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(UNAVAILABLE.into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(UNAVAILABLE.into()),
        }
    }
    let db_path = home.join(".omp/agent/models.db");
    match std::fs::symlink_metadata(&db_path) {
        Ok(m) if m.is_file() && m.len() <= MAX_MODELS_DB => {}
        Ok(_) => return Err(UNAVAILABLE.into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(UNAVAILABLE.into()),
    }
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = PathBuf::from(sidecar);
        match std::fs::symlink_metadata(&sidecar_path) {
            Ok(m) if m.is_file() && m.len() <= MAX_MODELS_DB => {}
            Ok(_) => return Err(UNAVAILABLE.into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(UNAVAILABLE.into()),
        }
    }
    Ok(Some(db_path))
}

fn open_models_db_readonly(home: &Path) -> Result<Option<rusqlite::Connection>> {
    let Some(db_path) = check_models_db_safe(home)? else {
        return Ok(None);
    };
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = rusqlite::Connection::open_with_flags(&db_path, flags).context(UNAVAILABLE)?;
    let _ = conn.busy_timeout(std::time::Duration::from_secs(2));
    Ok(Some(conn))
}

fn has_table(conn: &rusqlite::Connection, table: &str) -> Result<bool> {
    let exists: i64 = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
            [table],
            |row| row.get(0),
        )
        .context(UNAVAILABLE)?;
    Ok(exists != 0)
}

fn has_column(conn: &rusqlite::Connection, table: &str, column: &str) -> Result<bool> {
    let exists: i64 = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2)",
            [table, column],
            |row| row.get(0),
        )
        .context(UNAVAILABLE)?;
    Ok(exists != 0)
}

fn opencode_go_catalog_digest(home: &Path) -> Result<Option<String>> {
    let Some(conn) = open_models_db_readonly(home)? else {
        return Ok(None);
    };
    if !has_table(&conn, "model_cache")? {
        return Ok(None);
    }
    let with_freshness = has_table(&conn, "model_cache_freshness")?;
    let with_cache_updated = has_column(&conn, "model_cache", "updated_at")?;
    let sql = match (with_freshness, with_cache_updated) {
        (true, true) => {
            "SELECT mc.provider_id, mc.materialization_policy, mc.models_hash, mc.models, \
                    MAX(COALESCE(mf.updated_at, 0), COALESCE(mc.updated_at, 0)) \
             FROM model_cache mc \
             LEFT JOIN model_cache_freshness mf \
               ON mc.provider_id = mf.provider_id \
               AND mc.materialization_policy = mf.materialization_policy \
             WHERE mc.provider_id = 'opencode-go' OR mc.provider_id LIKE 'opencode-go:%' \
             ORDER BY mc.provider_id, mc.materialization_policy"
        }
        (true, false) => {
            "SELECT mc.provider_id, mc.materialization_policy, mc.models_hash, mc.models, \
                    COALESCE(mf.updated_at, 0) \
             FROM model_cache mc \
             LEFT JOIN model_cache_freshness mf \
               ON mc.provider_id = mf.provider_id \
               AND mc.materialization_policy = mf.materialization_policy \
             WHERE mc.provider_id = 'opencode-go' OR mc.provider_id LIKE 'opencode-go:%' \
             ORDER BY mc.provider_id, mc.materialization_policy"
        }
        (false, true) => {
            "SELECT provider_id, materialization_policy, models_hash, models, \
                    COALESCE(updated_at, 0) \
             FROM model_cache \
             WHERE provider_id = 'opencode-go' OR provider_id LIKE 'opencode-go:%' \
             ORDER BY provider_id, materialization_policy"
        }
        (false, false) => {
            "SELECT provider_id, materialization_policy, models_hash, models, 0 \
             FROM model_cache \
             WHERE provider_id = 'opencode-go' OR provider_id LIKE 'opencode-go:%' \
             ORDER BY provider_id, materialization_policy"
        }
    };
    let mut stmt = conn.prepare(sql).context(UNAVAILABLE)?;
    let mut rows = stmt.query([]).context(UNAVAILABLE)?;
    let mut hasher = Sha256::new();
    let mut count = 0u64;
    while let Some(row) = rows.next().context(UNAVAILABLE)? {
        for idx in 0..4 {
            let val: String = row.get(idx).context(UNAVAILABLE)?;
            hasher.update((val.len() as u64).to_le_bytes());
            hasher.update(val.as_bytes());
        }
        let updated_at: i64 = row.get(4).context(UNAVAILABLE)?;
        hasher.update(updated_at.to_le_bytes());
        count += 1;
    }
    if count == 0 {
        return Ok(None);
    }
    hasher.update(count.to_le_bytes());
    Ok(Some(format!("{:x}", hasher.finalize())))
}

/// Extract ONLY the single requested `opencode-go` model descriptor (projected
/// to non-credential metadata keys) from `~/.omp/agent/models.db` for the
/// isolated qualification sandbox. Zero credentials, custom headers, or
/// third-party provider metadata enter the sandbox.
fn extract_opencode_go_cached_model(home: &Path, model_id: &str) -> Result<Option<Vec<u8>>> {
    let Some(conn) = open_models_db_readonly(home)? else {
        return Ok(None);
    };
    if !has_table(&conn, "model_cache")? {
        return Ok(None);
    }
    let with_freshness = has_table(&conn, "model_cache_freshness")?;
    let with_cache_updated = has_column(&conn, "model_cache", "updated_at")?;
    let sql = match (with_freshness, with_cache_updated) {
        (true, true) => {
            "SELECT mc.models \
             FROM model_cache mc \
             LEFT JOIN model_cache_freshness mf \
               ON mc.provider_id = mf.provider_id \
               AND mc.materialization_policy = mf.materialization_policy \
             WHERE mc.provider_id = 'opencode-go' OR mc.provider_id LIKE 'opencode-go:%' \
             ORDER BY MAX(COALESCE(mf.updated_at, 0), COALESCE(mc.updated_at, 0)) DESC, \
                      mc.materialization_policy DESC, mc.provider_id DESC"
        }
        (true, false) => {
            "SELECT mc.models \
             FROM model_cache mc \
             LEFT JOIN model_cache_freshness mf \
               ON mc.provider_id = mf.provider_id \
               AND mc.materialization_policy = mf.materialization_policy \
             WHERE mc.provider_id = 'opencode-go' OR mc.provider_id LIKE 'opencode-go:%' \
             ORDER BY COALESCE(mf.updated_at, 0) DESC, mc.materialization_policy DESC, mc.provider_id DESC"
        }
        (false, true) => {
            "SELECT models \
             FROM model_cache \
             WHERE provider_id = 'opencode-go' OR provider_id LIKE 'opencode-go:%' \
             ORDER BY COALESCE(updated_at, 0) DESC, materialization_policy DESC, provider_id DESC"
        }
        (false, false) => {
            "SELECT models \
             FROM model_cache \
             WHERE provider_id = 'opencode-go' OR provider_id LIKE 'opencode-go:%' \
             ORDER BY materialization_policy DESC, provider_id DESC"
        }
    };
    let mut stmt = conn.prepare(sql).context(UNAVAILABLE)?;
    let mut rows = stmt.query([]).context(UNAVAILABLE)?;
    while let Some(row) = rows.next().context(UNAVAILABLE)? {
        let raw: String = row.get(0).context(UNAVAILABLE)?;
        ensure!(raw.len() <= MAX_MODELS_DB_ROW_BYTES, UNAVAILABLE);
        let Value::Array(items) = serde_json::from_str::<Value>(&raw).context(UNAVAILABLE)? else {
            return Err(UNAVAILABLE.into());
        };
        for item in &items {
            let Value::Object(obj) = item else {
                continue;
            };
            let matches_id = obj.get("id").and_then(Value::as_str) == Some(model_id);
            let matches_provider =
                obj.get("provider").and_then(Value::as_str) == Some("opencode-go");
            if !matches_id || !matches_provider {
                continue;
            }
            // Refuse cached descriptors that carry embedded credentials or
            // custom headers, and project only allowlisted non-credential keys.
            ensure!(
                obj.get("apiKey").is_none_or(Value::is_null)
                    && obj.get("headers").is_none_or(|v| {
                        v.is_null() || v.as_object().is_some_and(serde_json::Map::is_empty)
                    }),
                UNAVAILABLE
            );
            let mut filtered = serde_json::Map::new();
            for (k, v) in obj {
                if v.is_null() || !SAFE_CACHED_MODEL_KEYS.contains(&k.as_str()) {
                    continue;
                }
                if k == "compat" && !v.is_object() {
                    // omp >= 19.3 `compat-ref-1` deduplicates `compat` objects by
                    // storing the integer index of an earlier model in `items`.
                    let target = v
                        .as_u64()
                        .and_then(|idx| usize::try_from(idx).ok())
                        .and_then(|idx| items.get(idx))
                        .and_then(|entry| entry.get("compat"))
                        .filter(|compat| compat.is_object())
                        .context(UNAVAILABLE)?;
                    filtered.insert(k.clone(), target.clone());
                } else {
                    filtered.insert(k.clone(), v.clone());
                }
            }
            let bytes = serde_json::to_vec(&Value::Object(filtered))?;
            ensure!(bytes.len() <= MAX_PROBE_MODEL_JSON, UNAVAILABLE);
            return Ok(Some(bytes));
        }
    }
    Ok(None)
}

impl Scope {
    fn current(model: &ModelConfig) -> Result<Self> {
        let home = dirs::home_dir().context(UNAVAILABLE)?;
        // This proof covers the stock catalog and native default auth store.
        // It cannot stand in for arbitrary executable provider overrides.
        let route = model.omp.as_ref();
        ensure!(
            route.is_none_or(|r| {
                r.profile
                    .as_deref()
                    .is_none_or(|profile| profile == "default")
                    && r.agent_dir.is_none()
                    && r.env.is_empty()
                    && r.provider_discovery_cwd
                        .as_ref()
                        .is_none_or(|cwd| *cwd == home)
            }),
            UNAVAILABLE
        );
        let (files, endpoint) = Self::inventory(&home)?;
        let catalog_digest = opencode_go_catalog_digest(&home)?;
        Ok(Self {
            home,
            files,
            endpoint,
            catalog_digest,
        })
    }

    fn inventory(home: &Path) -> Result<(Inventory, Cow<'static, str>)> {
        let mut files = Vec::new();
        #[cfg(feature = "omp-go-fixture")]
        let mut fixture_endpoint = None;
        for root in [
            home.join(".omp"),
            home.join(".omp/agent"),
            home.join(".pi"),
            home.join(".pi/agent"),
            home.join(".config/omp"),
            home.join(".config/omp/agent"),
        ] {
            for name in ["config.yml", "models.yml", "plugins.yml"] {
                let path = root.join(name);
                let state = stamp(&path)?;
                if state.is_some() {
                    ensure!(
                        root == home.join(".omp/agent") && name != "plugins.yml",
                        UNAVAILABLE
                    );
                    if name == "models.yml" {
                        #[cfg(feature = "omp-go-fixture")]
                        {
                            fixture_endpoint = Some(loopback_overlay(&path)?);
                        }
                        #[cfg(not(feature = "omp-go-fixture"))]
                        return Err(UNAVAILABLE.into());
                    }
                }
                files.push((path, state));
            }
        }
        #[cfg(feature = "omp-go-fixture")]
        let endpoint = {
            ensure!(
                fixture_endpoint.is_some() == (GoMode::inference() == GoMode::Fixture),
                UNAVAILABLE
            );
            fixture_endpoint.map_or(Cow::Borrowed(STOCK_ENDPOINT), Cow::Owned)
        };
        #[cfg(not(feature = "omp-go-fixture"))]
        let endpoint = Cow::Borrowed(STOCK_ENDPOINT);
        Ok((files, endpoint))
    }

    fn verify(&self) -> Result<()> {
        let (files, endpoint) = Self::inventory(&self.home)?;
        // Live `omp` opens/creates/refreshes its own `~/.omp/agent/models.db`
        // SQLite cache during startup. Still verify `models.db` remains a safe
        // bounded regular file (never a symlink) while `verify_before_dispatch`
        // pins exact `(route_url, route_digest)`.
        let _ = check_models_db_safe(&self.home)?;
        ensure!(
            files == self.files && endpoint == self.endpoint,
            UNAVAILABLE
        );
        Ok(())
    }
}

#[cfg(feature = "omp-go-fixture")]
fn loopback_overlay(path: &Path) -> Result<String> {
    // JSON is a YAML subset; only the isolated loopback fixture may replace
    // the stock endpoint, without changing route metadata or using a real key.
    ensure!(GoMode::inference() == GoMode::Fixture, UNAVAILABLE);
    ensure!(
        std::fs::metadata(path).context(UNAVAILABLE)?.len() <= 4096,
        UNAVAILABLE
    );
    let data: Value = serde_json::from_reader(std::fs::File::open(path).context(UNAVAILABLE)?)
        .context(UNAVAILABLE)?;
    let entry = &data["providers"]["opencode-go"];
    let endpoint = entry["baseUrl"].as_str().context(UNAVAILABLE)?;
    let url = reqwest::Url::parse(endpoint).context(UNAVAILABLE)?;
    ensure!(
        url.scheme() == "http"
            && url.host_str() == Some("127.0.0.1")
            && url.port().is_some()
            && url.path() == "/v1"
            && endpoint == format!("{}/v1", url.origin().ascii_serialization())
            && data
                == json!({"providers":{"opencode-go":{"baseUrl":endpoint,"apiKey":FIXTURE_KEY}}}),
        UNAVAILABLE
    );
    Ok(endpoint.to_owned())
}

type Inventory = Vec<(PathBuf, Option<FileStamp>)>;
struct Image {
    // Drop `_workspace` BEFORE `_lock` so the directory is removed while the
    // exclusive per-snapshot flock is still held.
    _workspace: Scratch,
    _lock: Option<std::fs::File>,
    executable: PathBuf,
}

fn flock_file(file: &std::fs::File, operation: libc::c_int) -> bool {
    use std::os::unix::io::AsRawFd;
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), operation) };
        if rc == 0 {
            return true;
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
    }
}

fn sweep_orphaned_snapshots(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        if !name.starts_with("agmi-model-") {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let lock_path = path.join(".lock");
        let Ok(lock) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(&lock_path)
        else {
            continue;
        };
        if flock_file(&lock, libc::LOCK_EX | libc::LOCK_NB) {
            let _ = std::fs::remove_dir_all(&path);
            drop(lock);
        }
    }
}

fn snapshot_workspace() -> Result<(Scratch, Option<std::fs::File>)> {
    // Prefer persistent disk storage under the user's local agmi data dir so
    // large standalone omp binaries do not exhaust RAM-backed tmpfs (TMPDIR).
    if let Some(base) = dirs::data_local_dir() {
        let agmi_dir = base.join("agmi");
        let root = agmi_dir.join("omp-snapshots");
        let ready = (|| -> std::io::Result<()> {
            match std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&agmi_dir)
            {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
            let agmi_meta = std::fs::symlink_metadata(&agmi_dir)?;
            if !agmi_meta.is_dir()
                || agmi_meta.file_type().is_symlink()
                || agmi_meta.uid() != unsafe { libc::geteuid() }
            {
                return Err(std::io::Error::other(
                    "agmi data dir is not a real user-owned directory",
                ));
            }
            match std::fs::DirBuilder::new().mode(0o700).create(&root) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
            let meta = std::fs::symlink_metadata(&root)?;
            if meta.is_dir()
                && !meta.file_type().is_symlink()
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.mode() & 0o077 == 0
            {
                Ok(())
            } else {
                Err(std::io::Error::other(
                    "snapshot root is not a private directory",
                ))
            }
        })();
        if ready.is_ok() {
            // Coordinate orphan sweeping and new workspace creation + lock
            // acquisition via a short root-level flock so a concurrent process
            // cannot sweep a newly created workspace before its `.lock` is held.
            let sweep_lock = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .custom_flags(libc::O_NOFOLLOW)
                .mode(0o600)
                .open(root.join(".sweep.lock"))
                .ok();
            let sweep_locked = sweep_lock
                .as_ref()
                .is_some_and(|file| flock_file(file, libc::LOCK_EX));
            if sweep_locked {
                sweep_orphaned_snapshots(&root);
            }
            if let Ok(scratch) = Scratch::in_dir(&root) {
                let lock = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .custom_flags(libc::O_NOFOLLOW)
                    .mode(0o600)
                    .open(scratch.0.join(".lock"))
                    .ok()
                    .filter(|file| flock_file(file, libc::LOCK_EX | libc::LOCK_NB));
                drop(sweep_lock);
                return Ok((scratch, lock));
            }
            drop(sweep_lock);
        }
    }
    Ok((Scratch::new()?, None))
}

fn snapshot(path: &Path, expected: FileStamp) -> Result<Image> {
    use std::io::{Read, Seek, SeekFrom};
    let (workspace, lock) = snapshot_workspace()?;
    let executable = workspace.0.join("omp");
    let mut source = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .context(FAILED)?;
    let source_meta = source.metadata().context(FAILED)?;
    ensure!(
        source_meta.is_file()
            && FileStamp::from(source_meta) == expected
            && expected.size <= MAX_IMAGE,
        FAILED
    );
    let mut magic = [0; 4];
    source.read_exact(&mut magic).context(FAILED)?;
    // Reject script launchers. A native header alone says nothing about what
    // the configured executable loads or runs after launch.
    let native = if cfg!(target_os = "macos") {
        matches!(
            u32::from_be_bytes(magic),
            0xfeedfacf | 0xcffaedfe | 0xcafebabe | 0xbebafeca | 0xcafebabf | 0xbfbafeca
        )
    } else {
        magic == *b"\x7fELF"
    };
    ensure!(native, UNAVAILABLE);
    source.seek(SeekFrom::Start(0)).context(FAILED)?;
    let mut target = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o500)
        .open(&executable)
        .context(FAILED)?;
    let copied =
        std::io::copy(&mut (&mut source).take(expected.size + 1), &mut target).context(FAILED)?;
    ensure!(
        copied == expected.size
            && FileStamp::from(source.metadata().context(FAILED)?) == expected
            && stamp(path)? == Some(expected),
        FAILED
    );
    target
        .set_permissions(std::fs::Permissions::from_mode(0o500))
        .context(FAILED)?;
    drop(target);
    Ok(Image {
        _workspace: workspace,
        _lock: lock,
        executable,
    })
}

pub(in crate::solver) struct Qualified {
    image: Arc<Image>,
    configured: PathBuf,
    source: PathBuf,
    stamp: FileStamp,
    selection: String,
    scope: Scope,
    route_url: Option<String>,
    model_digest: String,
}

impl Qualified {
    pub(in crate::solver) fn executable(&self) -> Result<&Path> {
        ensure!(
            resolve_executable(&self.configured).is_ok_and(|path| path == self.source),
            UNAVAILABLE
        );
        ensure!(executable_stamp(&self.source)? == self.stamp, UNAVAILABLE);
        self.scope.verify()?;
        Ok(&self.image.executable)
    }

    pub(super) fn verify_before_dispatch(&self, entry: &Value) -> Result<(String, String)> {
        self.executable()?;
        let (route_url, digest) = verify_descriptor(entry, &self.scope.endpoint)?;
        ensure!(
            self.route_url
                .as_deref()
                .is_none_or(|expected| route_url == expected)
                && digest == self.model_digest,
            FAILED
        );
        Ok((route_url, digest))
    }
}

// The two model lanes can share a receipt for identical scope, executable and
// route. A bounded positive cache owns only private, qualified snapshots.
static CACHE: Mutex<Vec<Arc<Qualified>>> = Mutex::const_new(Vec::new());

pub(in crate::solver) async fn release_cache() {
    let mut cache = CACHE.lock().await;
    cache.clear();
}

pub(in crate::solver) async fn qualify(
    model: &ModelConfig,
    source: &Path,
    deadline: ExecutionDeadline,
) -> Result<Option<Arc<Qualified>>> {
    let (provider, name) = model.omp_selection().map_err(|_| UNAVAILABLE)?;
    if provider != "opencode-go" {
        return Ok(None);
    }
    ensure!(model.reasoning != "off", UNAVAILABLE);
    let (_, _, selection) = selection(model)?;
    let scope = Scope::current(model)?;
    let current = executable_stamp(source)?;
    let cached_image = {
        let cache = CACHE.lock().await;
        if let Some(found) = cache.iter().find(|entry| {
            entry.source == source
                && entry.configured == model.executable
                && entry.stamp == current
                && entry.selection == selection
                && entry.scope == scope
        }) {
            return Ok(Some(found.clone()));
        }
        cache
            .iter()
            .find(|entry| entry.source == source && entry.stamp == current)
            .map(|entry| entry.image.clone())
    };
    let image = match cached_image {
        Some(found) => found,
        None => {
            let path = source.to_owned();
            Arc::new(
                tokio::task::spawn_blocking(move || snapshot(&path, current))
                    .await
                    .context(FAILED)??,
            )
        }
    };
    validate_settings(&image.executable, &scope, deadline).await?;
    #[cfg(feature = "omp-go-fixture")]
    let stock_probe_mode = GoMode::inference() != GoMode::Fixture;
    #[cfg(not(feature = "omp-go-fixture"))]
    let stock_probe_mode = true;
    let cached_model = if stock_probe_mode {
        extract_opencode_go_cached_model(&scope.home, name)?
    } else {
        None
    };
    let mut qualified: Option<(Option<String>, String)> = None;
    for case in [
        #[cfg(feature = "omp-go-fixture")]
        probe::Case::RejectAuth,
        probe::Case::Capture,
        probe::Case::RejectEffort,
        probe::Case::RejectServedModel,
    ] {
        let Some(observed) = run_probe(
            &image.executable,
            cached_model.as_deref(),
            provider,
            name,
            &model.reasoning,
            case,
            deadline,
        )
        .await
        .map_err(|error| {
            if error
                .downcast_ref::<crate::solver::cleanup::WorkspaceAllocationError>()
                .is_some()
                || error.downcast_ref::<SolverNotStarted>().is_some()
                || error.downcast_ref::<NativeFailure>().is_some()
            {
                error
            } else {
                error.context(FAILED)
            }
        })?
        else {
            continue;
        };
        ensure!(
            qualified
                .as_ref()
                .is_none_or(|previous| previous == &observed),
            FAILED
        );
        qualified = Some(observed);
    }
    ensure!(
        executable_stamp(source)? == current && Scope::current(model)? == scope,
        UNAVAILABLE
    );
    let (route_url, model_digest) = qualified.context(FAILED)?;
    let result = Arc::new(Qualified {
        image,
        configured: model.executable.clone(),
        source: source.to_owned(),
        stamp: current,
        selection,
        scope,
        route_url,
        model_digest,
    });
    let mut cache = CACHE.lock().await;
    if let Some(existing) = cache.iter().find(|entry| {
        entry.source == result.source
            && entry.configured == result.configured
            && entry.stamp == result.stamp
            && entry.selection == result.selection
            && entry.scope == result.scope
    }) {
        return Ok(Some(existing.clone()));
    }
    cache.retain(|entry| entry.source != result.source || entry.stamp == result.stamp);
    if cache.len() >= 4 {
        cache.remove(0);
    }
    cache.push(result.clone());
    Ok(Some(result))
}

fn spawn_isolated(
    executable: &Path,
    args: &[String],
    work: &Path,
    home: &Path,
) -> Result<OwnedChild> {
    #[cfg(target_os = "linux")]
    {
        // No host home, sockets or network routes are available to the probe.
        let mut command = Command::new("/usr/bin/bwrap");
        // SAFETY: this child-only hook makes one syscall. Mark descriptors
        // close-on-exec rather than closing Rust's exec-error pipe early.
        // A kernel without this facility must refuse the isolated launch.
        unsafe {
            command.pre_exec(|| {
                if libc::syscall(
                    libc::SYS_close_range,
                    3 as libc::c_uint,
                    libc::c_uint::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) == 0
                {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
        command.env_clear().args([
            "--unshare-user",
            "--unshare-all",
            "--unshare-net",
            "--disable-userns",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--tmpfs",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
        ]);
        for path in ["/lib", "/lib64", "/usr/lib", "/usr/lib64"] {
            command.args(["--ro-bind-try", path, path]);
        }
        command
            .arg("--bind")
            .arg(work)
            .arg(work)
            .arg("--ro-bind")
            .arg(executable)
            .arg("/agmi-omp")
            .arg("--chdir")
            .arg(work)
            .arg("--setenv")
            .arg("HOME")
            .arg(home)
            .arg("--setenv")
            .arg("TMPDIR")
            .arg(work.join("tmp"))
            .args([
                "--setenv",
                "LANG",
                "C.UTF-8",
                "--setenv",
                "OMP_PROFILE",
                "default",
            ])
            .args(["--", "/agmi-omp"])
            .args(args);
        spawn_owned(command).map_err(|_| UNAVAILABLE.into())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (executable, args, work, home);
        Err(UNAVAILABLE.into())
    }
}

async fn validate_settings(
    executable: &Path,
    scope: &Scope,
    deadline: ExecutionDeadline,
) -> Result<()> {
    // Let OMP interpret the one supported settings file in isolation. Never
    // expose the native credential store or run proof commands in the real home.
    use std::io::Read;
    let scratch = Scratch::new()?;
    let home = scratch.0.join("home");
    let agent = home.join(".omp/agent");
    std::fs::create_dir_all(&agent).context(UNAVAILABLE)?;
    std::fs::create_dir(scratch.0.join("tmp")).context(UNAVAILABLE)?;
    let settings = scope.home.join(".omp/agent/config.yml");
    if let Some((_, Some(expected))) = scope.files.iter().find(|(path, _)| *path == settings) {
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&settings)
            .context(UNAVAILABLE)?;
        ensure!(
            FileStamp::from(file.metadata().context(UNAVAILABLE)?) == *expected
                && expected.size <= 64 * 1024,
            UNAVAILABLE
        );
        let mut bytes = Vec::with_capacity(expected.size as usize);
        (&mut file)
            .take(expected.size + 1)
            .read_to_end(&mut bytes)
            .context(UNAVAILABLE)?;
        ensure!(
            bytes.len() as u64 == expected.size
                && FileStamp::from(file.metadata().context(UNAVAILABLE)?) == *expected,
            UNAVAILABLE
        );
        private_file(&agent.join("config.yml"), &bytes)?;
    }
    let args = ["config", "list", "--scope=global", "--json"].map(str::to_owned);
    #[cfg(feature = "omp-go-fixture")]
    let mut child = if GoMode::inference() == GoMode::Fixture {
        spawn_environment(
            executable,
            &args,
            &scratch.0,
            &OmpConfig::default(),
            &home,
            None,
        )?
    } else {
        spawn_isolated(executable, &args, &scratch.0, &home)?
    };
    #[cfg(not(feature = "omp-go-fixture"))]
    let mut child = spawn_isolated(executable, &args, &scratch.0, &home)?;
    let bytes = tokio::time::timeout_at(
        deadline.at,
        collect_native_evidence(
            &mut child,
            Vec::new(),
            NativeProtocol::Discovery,
            None,
            &mut Default::default(),
        ),
    )
    .await
    .context(UNAVAILABLE)?
    .context(UNAVAILABLE)?;
    let global: Value = serde_json::from_slice(&bytes).context(UNAVAILABLE)?;
    ensure!(
        global
            .as_object()
            .is_some_and(
                |settings| settings.iter().all(|(key, entry)| match key.as_str() {
                    "modelRoles" | "update" | "setupVersion" => true,
                    // Native OMP may report nested settings as separate dotted keys.
                    "update.auto" => entry["value"].is_boolean(),
                    "retry.enabled" | "retry.modelFallback" => entry["value"] == false,
                    "retry" => entry["value"]
                        .as_object()
                        .is_some_and(|retry| retry.iter().all(|(name, value)| matches!(
                            name.as_str(),
                            "enabled" | "modelFallback"
                        ) && value == false)),
                    _ => false,
                })
            ),
        UNAVAILABLE
    );
    Ok(())
}

async fn run_probe(
    executable: &Path,
    cached_model: Option<&[u8]>,
    provider: &str,
    name: &str,
    effort: &str,
    case: probe::Case,
    deadline: ExecutionDeadline,
) -> Result<Option<(Option<String>, String)>> {
    #[cfg(feature = "omp-go-fixture")]
    if matches!(case, probe::Case::RejectAuth) && GoMode::inference() != GoMode::Fixture {
        return Ok(None);
    }
    #[cfg(feature = "omp-go-fixture")]
    let endpoint = if GoMode::inference() == GoMode::Fixture {
        Some(probe::Probe::start(case, name, effort).await?)
    } else {
        None
    };
    let scratch = Scratch::new()?;
    let home = scratch.0.join("home");
    let agent = home.join(".omp/agent");
    std::fs::create_dir_all(&agent)?;
    #[cfg(feature = "omp-go-fixture")]
    if let Some(endpoint) = &endpoint {
        let key = if matches!(case, probe::Case::RejectAuth) {
            "agmi-loopback-wrong-fixture-key"
        } else {
            FIXTURE_KEY
        };
        private_file(
            &agent.join("models.yml"),
            &serde_json::to_vec(&json!({"providers":{(provider):{
                "baseUrl":format!("{}/v1",endpoint.origin()), "apiKey":key
            }}}))?,
        )?;
    }
    #[cfg(feature = "omp-go-fixture")]
    let mode = if endpoint.is_some() {
        GoMode::Probe
    } else {
        GoMode::StockProbe
    };
    #[cfg(not(feature = "omp-go-fixture"))]
    let mode = GoMode::StockProbe;
    if mode == GoMode::StockProbe {
        if let Some(cached_model) = cached_model {
            private_file(
                &scratch.0.join("omp-probe-catalog-model.json"),
                cached_model,
            )?;
        }
        private_file(
            &scratch.0.join("omp-probe-response.json"),
            &serde_json::to_vec(&probe::response(case, name, effort)?)?,
        )?;
    }
    let model = ModelConfig {
        harness: Harness::Omp,
        executable: executable.to_owned(),
        model: format!("{provider}/{name}"),
        reasoning: effort.to_owned(),
        omp: Some(OmpConfig {
            provider_discovery_cwd: Some(home.clone()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let invocation = launch::new_invocation_id()?;
    let prepared = prepare_json(
        &model,
        json!({"kind":"answer","probe":probe::REQUEST_MARKER}).to_string(),
        probe::POLICY,
        &invocation,
        &scratch.0,
        deadline,
        mode,
    )?;
    #[cfg(feature = "omp-go-fixture")]
    let (mut owner, origin) = if let Some(endpoint) = &endpoint {
        (
            spawn_environment(
                executable,
                &prepared.args,
                &scratch.0,
                &OmpConfig::default(),
                &home,
                Some(endpoint.proxy()),
            )?,
            Cow::Owned(format!("{}/v1", endpoint.origin())),
        )
    } else {
        (
            spawn_isolated(executable, &prepared.args, &scratch.0, &home)?,
            Cow::Borrowed(STOCK_ENDPOINT),
        )
    };
    #[cfg(not(feature = "omp-go-fixture"))]
    let (mut owner, origin) = (
        spawn_isolated(executable, &prepared.args, &scratch.0, &home)?,
        Cow::Borrowed(STOCK_ENDPOINT),
    );
    let (terminal, descriptor) = exchange_inference(
        &mut owner,
        prepared.input,
        deadline,
        Descriptor::Probe(origin.as_ref()),
        None,
    )
    .await?;
    if mode == GoMode::StockProbe {
        // Only the guarded synthetic fetch callback emits this dispatch witness.
        ensure!(
            terminal.entries["entries"]
                .as_array()
                .is_some_and(|entries| entries.len() == 2 && entries[0]["customType"] == DISPATCH),
            FAILED
        );
    }
    let mut report = NativeReportedEvidence::default();
    let returned = terminal.verify(model.model, &mut report);
    #[cfg(feature = "omp-go-fixture")]
    if let Some(endpoint) = endpoint {
        endpoint.finish().await?;
    }
    match case {
        #[cfg(feature = "omp-go-fixture")]
        probe::Case::RejectAuth => {
            ensure!(
                descriptor.is_none()
                    && returned.is_err_and(|e| failure_code(&e) == "native_auth_unavailable"),
                FAILED
            );
            return Ok(None);
        }
        probe::Case::Capture => {
            let (_, _, _, output) = returned?;
            ensure!(
                output == probe::OUTPUT && report.model.is_some_and(|model| model.value == name),
                FAILED
            );
        }
        probe::Case::RejectEffort => ensure!(
            returned.is_err_and(|e| matches!(
                failure_code(&e),
                "native_api_unsupported" | "native_stream_failed"
            )),
            FAILED
        ),
        probe::Case::RejectServedModel => ensure!(
            returned.is_err_and(|e| failure_code(&e) == "native_provenance_mismatch"),
            FAILED
        ),
    }
    let (route_url, digest) = descriptor.context(FAILED)?;
    // Pin the exact stock route URL (e.g. /v1 vs Anthropic base) in StockProbe mode;
    // loopback test probes bind ephemeral ports so live dispatch checks scope.endpoint instead.
    let pinned_url = (mode == GoMode::StockProbe).then_some(route_url);
    Ok(Some((pinned_url, digest)))
}

pub(super) fn verify_descriptor(entry: &Value, endpoint: &str) -> Result<(String, String)> {
    let route_url = entry["route_url"]
        .as_str()
        .map(|url| url.trim_end_matches('/'))
        .filter(|trimmed| {
            *trimmed == endpoint
                || (endpoint == STOCK_ENDPOINT && *trimmed == STOCK_ANTHROPIC_ENDPOINT)
        })
        .context(FAILED)?;
    let digest = entry["route_digest"].as_str().context(FAILED)?;
    ensure!(
        digest.len() == 64 && digest.bytes().all(|c| c.is_ascii_hexdigit()),
        FAILED
    );
    Ok((route_url.to_owned(), digest.to_owned()))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::Duration;

    #[tokio::test]
    #[ignore = "requires Bubblewrap and unprivileged Linux namespaces"]
    async fn isolated_probe_closes_host_descriptors_and_stops_with_parent() -> Result<()> {
        let scratch = Scratch::new()?;
        std::fs::create_dir(scratch.0.join("tmp"))?;
        // A real inherited descriptor to a file outside the mounted scratch.
        let canary = tempfile::tempfile()?;
        // SAFETY: F_DUPFD returns a fresh non-CLOEXEC descriptor owned by us.
        let raw = unsafe { libc::fcntl(canary.as_raw_fd(), libc::F_DUPFD, 64) };
        ensure!(raw >= 64, "failed to create inheritable test descriptor");
        // SAFETY: raw was just allocated and has no other owner.
        let inherited = unsafe { OwnedFd::from_raw_fd(raw) };
        let args = [
            "-ec".into(),
            "test ! -e /proc/self/fd/$1; printf R; read -r input".into(),
            "agmi-probe".into(),
            inherited.as_raw_fd().to_string(),
        ];
        let shell = std::fs::canonicalize("/bin/sh")?;
        let mut child = spawn_isolated(&shell, &args, &scratch.0, &scratch.0)?;
        let input = child.child.stdin.take().context("missing test stdin")?;
        let mut output = child.child.stdout.take().context("missing test stdout")?;
        let mut ready = [0];
        if let Err(error) =
            tokio::time::timeout(Duration::from_secs(5), output.read_exact(&mut ready)).await?
        {
            let mut diagnostics = Vec::new();
            if let Some(stderr) = child.child.stderr.take() {
                let _ = tokio::time::timeout(
                    Duration::from_secs(1),
                    stderr.take(4096).read_to_end(&mut diagnostics),
                )
                .await;
            }
            return Err(error).with_context(|| {
                format!(
                    "isolated fixture did not start: {}",
                    String::from_utf8_lossy(&diagnostics)
                )
            });
        }
        assert_eq!(ready, *b"R");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), child.wait())
                .await
                .is_err(),
            "probe should be blocked while stdin remains open"
        );
        drop(child);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), output.read(&mut ready)).await??,
            0,
            "sandbox payload must exit with its parent, even with stdin open"
        );
        drop(input);
        Ok(())
    }

    #[test]
    fn sweep_orphaned_snapshots_preserves_locked_and_removes_unlocked() {
        let root = tempfile::tempdir().unwrap();
        let orphan = root.path().join("agmi-model-orphan-1");
        let active = root.path().join("agmi-model-active-2");
        let unrelated = root.path().join("other-dir");
        for dir in [&orphan, &active, &unrelated] {
            std::fs::create_dir(dir).unwrap();
            std::fs::write(dir.join("omp"), b"dummy").unwrap();
        }
        let active_lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(active.join(".lock"))
            .unwrap();
        assert!(flock_file(&active_lock, libc::LOCK_EX | libc::LOCK_NB));

        sweep_orphaned_snapshots(root.path());

        assert!(!orphan.exists(), "unlocked orphan snapshot should be swept");
        assert!(active.exists(), "locked active snapshot must be preserved");
        assert!(unrelated.exists(), "unrelated directory must be untouched");
        drop(active_lock);

        sweep_orphaned_snapshots(root.path());
        assert!(!active.exists(), "released snapshot should be swept");
    }
}

#[cfg(test)]
mod catalog_tests {
    use super::*;

    #[test]
    fn extract_opencode_go_cached_model_prefers_freshest_and_strips_nulls() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = dir.path();
        let agent = home.join(".omp/agent");
        std::fs::create_dir_all(&agent)?;
        let src = agent.join("models.db");
        {
            let conn = rusqlite::Connection::open(&src)?;
            conn.execute_batch(
                "CREATE TABLE model_cache (
                    provider_id TEXT NOT NULL,
                    materialization_policy TEXT NOT NULL DEFAULT '',
                    models_hash TEXT NOT NULL DEFAULT '',
                    models TEXT NOT NULL,
                    PRIMARY KEY (provider_id, materialization_policy)
                );
                CREATE TABLE model_cache_freshness (
                    provider_id TEXT NOT NULL,
                    materialization_policy TEXT NOT NULL,
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY (provider_id, materialization_policy)
                );
                INSERT INTO model_cache VALUES ('opencode-go:v3', 'app-19.0.1', 'h0', '[{\"id\":\"hy4-flash-free\",\"provider\":\"opencode-go\",\"maxTokens\":32000}]');
                INSERT INTO model_cache VALUES ('opencode-go:v3', 'app-19.1.1', 'h1', '[{\"id\":\"hy4-flash-free\",\"provider\":\"opencode-go\",\"maxTokens\":65536,\"supportsComputerUseConfig\":null}]');
                INSERT INTO model_cache VALUES ('openrouter:v3', 'app-19.1.1', 'h3', '[{\"id\":\"secret-custom\",\"provider\":\"openrouter\"}]');
                INSERT INTO model_cache_freshness VALUES ('opencode-go:v3', 'app-19.0.1', 100);
                INSERT INTO model_cache_freshness VALUES ('opencode-go:v3', 'app-19.1.1', 200);
                INSERT INTO model_cache_freshness VALUES ('openrouter:v3', 'app-19.1.1', 300);",
            )?;
        }
        let d1 = opencode_go_catalog_digest(home)?;
        assert!(d1.is_some());

        let extracted = extract_opencode_go_cached_model(home, "hy4-flash-free")?
            .expect("expected cached opencode-go model");
        let parsed: Value = serde_json::from_slice(&extracted)?;
        assert_eq!(parsed["id"], "hy4-flash-free");
        assert_eq!(parsed["maxTokens"], 65536);
        assert!(parsed.get("supportsComputerUseConfig").is_none());

        // Non-opencode-go models are never extracted.
        assert!(extract_opencode_go_cached_model(home, "secret-custom")?.is_none());

        // Updating a non-opencode-go provider does not perturb the catalog digest.
        {
            let conn = rusqlite::Connection::open(&src)?;
            conn.execute(
                "UPDATE model_cache SET models = '[{\"id\":\"other\"}]' WHERE provider_id = 'openrouter:v3'",
                [],
            )?;
        }
        assert_eq!(opencode_go_catalog_digest(home)?, d1);

        // Updating freshness ordering invalidates the catalog digest.
        {
            let conn = rusqlite::Connection::open(&src)?;
            conn.execute(
                "UPDATE model_cache_freshness SET updated_at = 250 WHERE materialization_policy = 'app-19.0.1' AND provider_id = 'opencode-go:v3'",
                [],
            )?;
        }
        let d2 = opencode_go_catalog_digest(home)?;
        assert_ne!(d2, d1);

        // omp >= 19.3 `compat-ref-1` integer compat references dereference cleanly,
        // and out-of-bounds references fail closed.
        {
            let conn = rusqlite::Connection::open(&src)?;
            conn.execute(
                "UPDATE model_cache SET models = '[{\"id\":\"beam-free\",\"provider\":\"opencode-go\",\"compat\":{\"supportsStore\":false}},{\"id\":\"hy4-flash-free\",\"provider\":\"opencode-go\",\"compat\":0},{\"id\":\"broken-ref\",\"provider\":\"opencode-go\",\"compat\":99}]' WHERE materialization_policy = 'app-19.0.1' AND provider_id = 'opencode-go:v3'",
                [],
            )?;
        }
        let deref_bytes = extract_opencode_go_cached_model(home, "hy4-flash-free")?
            .expect("expected dereferenced compat-ref-1 model");
        let deref: Value = serde_json::from_slice(&deref_bytes)?;
        assert_eq!(deref["compat"], json!({"supportsStore": false}));
        assert!(extract_opencode_go_cached_model(home, "broken-ref").is_err());

        // Embedded apiKey or custom headers in models.db are rejected before entering bwrap.
        {
            let conn = rusqlite::Connection::open(&src)?;
            conn.execute(
                "UPDATE model_cache SET models = '[{\"id\":\"hy4-flash-free\",\"provider\":\"opencode-go\",\"apiKey\":\"leaked-secret\"}]' WHERE materialization_policy = 'app-19.0.1' AND provider_id = 'opencode-go:v3'",
                [],
            )?;
        }
        assert!(extract_opencode_go_cached_model(home, "hy4-flash-free").is_err());

        // Updating opencode-go rows invalidates the catalog digest.
        {
            let conn = rusqlite::Connection::open(&src)?;
            conn.execute(
                "UPDATE model_cache SET models = '[{\"id\":\"hungerg-free\",\"provider\":\"opencode-go\"}]' WHERE materialization_policy = 'app-19.1.1' AND provider_id = 'opencode-go:v3'",
                [],
            )?;
        }
        assert_ne!(opencode_go_catalog_digest(home)?, d2);
        Ok(())
    }

    #[test]
    fn verify_descriptor_accepts_stock_and_anthropic_go_endpoints() {
        let digest = "a".repeat(64);
        assert!(
            verify_descriptor(
                &json!({"route_url": STOCK_ENDPOINT, "route_digest": digest}),
                STOCK_ENDPOINT
            )
            .is_ok()
        );
        assert!(
            verify_descriptor(
                &json!({"route_url": STOCK_ANTHROPIC_ENDPOINT, "route_digest": digest}),
                STOCK_ENDPOINT
            )
            .is_ok()
        );
        assert!(
            verify_descriptor(
                &json!({"route_url": "https://evil.invalid/go", "route_digest": digest}),
                STOCK_ENDPOINT
            )
            .is_err()
        );
        // Loopback fixture endpoint does not accept the stock anthropic URL.
        assert!(
            verify_descriptor(
                &json!({"route_url": STOCK_ANTHROPIC_ENDPOINT, "route_digest": digest}),
                "http://127.0.0.1:4321/v1"
            )
            .is_err()
        );
    }
}

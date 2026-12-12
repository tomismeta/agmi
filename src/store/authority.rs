//! Private directory/file boundaries, account locks, admission guards, and writer bindings.
use super::*;

pub(super) fn private_dir(path: &Path) -> Result<()> {
    if !path.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(path)
            .context("cannot create private state directory")?;
    }
    validate_private_dir(path)
}

pub(super) fn validate_private_dir(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("state and lock directories must be real directories");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            bail!("state and lock directories must be owned by this user and private (0700)");
        }
    }
    Ok(())
}

pub(super) fn private_file(path: &Path) -> Result<File> {
    private_dir(path.parent().context("private file parent missing")?)?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options
        .open(path)
        .context("cannot open private state or lock file")?;
    validate_private_file(&file.metadata()?)?;
    Ok(file)
}

pub(super) fn validate_private_file(metadata: &fs::Metadata) -> Result<()> {
    if !metadata.is_file() {
        bail!("state and lock files must be regular files");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
        {
            bail!("state and lock files must be private, owned by this user, and not hardlinked");
        }
    }
    Ok(())
}

pub(super) fn check_sqlite_has_moved(db: &Connection) -> Result<()> {
    let mut moved: std::ffi::c_int = 0;
    let rc = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            db.handle(),
            c"main".as_ptr(),
            rusqlite::ffi::SQLITE_FCNTL_HAS_MOVED,
            (&mut moved as *mut std::ffi::c_int).cast(),
        )
    };
    if rc == rusqlite::ffi::SQLITE_OK {
        if moved != 0 {
            bail!("bound journal file moved or unlinked");
        }
        return Ok(());
    }
    if rc == rusqlite::ffi::SQLITE_NOTFOUND {
        return Ok(());
    }
    bail!("cannot verify SQLite journal file continuity (rc={rc})");
}

#[cfg(test)]
pub(super) fn prepare_database(path: &Path) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    match options.open(path) {
        Ok(file) => validate_private_file(&file.metadata()?)?,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            validate_private_file(&fs::symlink_metadata(path)?)?;
        }
        Err(error) => return Err(error).context("cannot create private database"),
    }
    Ok(())
}

pub(super) fn database_entry_exists(state_dir: &Path) -> Result<bool> {
    match fs::symlink_metadata(state_dir.join("state.sqlite3")) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn ensure_no_stale_database_artifacts(state_dir: &Path) -> Result<()> {
    for name in [
        "state.sqlite3",
        "state.sqlite3-wal",
        "state.sqlite3-shm",
        "state.sqlite3-journal",
    ] {
        match fs::symlink_metadata(state_dir.join(name)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => {
                bail!(
                    "unexpected existing database or sidecar artifact ({name}) in state directory; authoritative recovery required"
                );
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn random_init_database_name() -> Result<String> {
    #[cfg(unix)]
    {
        let mut bytes = [0_u8; 16];
        File::open("/dev/urandom")
            .context("cannot open OS entropy source for temporary database creation")?
            .read_exact(&mut bytes)
            .context("cannot read OS entropy for temporary database creation")?;
        let mut hex = String::with_capacity(32);
        for byte in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        Ok(format!(".agmi-init-{hex}.sqlite3"))
    }
    #[cfg(not(unix))]
    {
        static NEXT_INIT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let serial = NEXT_INIT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let token = digest(format!("{}:{stamp}:{serial}", std::process::id()));
        Ok(format!(".agmi-init-{}.sqlite3", &token[..32]))
    }
}

pub(super) fn create_private_temp_database(state_dir: &Path) -> Result<(PathBuf, fs::Metadata)> {
    validate_private_dir(state_dir)?;
    for _ in 0..16 {
        let candidate = state_dir.join(random_init_database_name()?);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        match options.open(&candidate) {
            Ok(file) => {
                let metadata = file.metadata()?;
                validate_private_file(&metadata)?;
                lane_control::check_opened_path(&candidate, &file)?;
                return Ok((candidate, metadata));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).context("cannot create temporary private database");
            }
        }
    }
    bail!("cannot allocate unique temporary database name in state directory")
}

pub(super) fn publish_new_file_in_dir(
    dir_path: &Path,
    temp_name: &std::ffi::OsStr,
    final_name: &std::ffi::OsStr,
) -> Result<()> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;

        validate_private_dir(dir_path)?;
        let dir_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dir_path)
            .context("cannot open private state directory for atomic publication")?;
        validate_private_dir(dir_path)?;
        let dir_fd = dir_file.as_raw_fd();
        let temp_c =
            CString::new(temp_name.as_bytes()).context("invalid temporary database filename")?;
        let final_c =
            CString::new(final_name.as_bytes()).context("invalid final database filename")?;
        #[cfg(target_os = "linux")]
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dir_fd,
                temp_c.as_ptr(),
                dir_fd,
                final_c.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        #[cfg(target_os = "macos")]
        let rc = unsafe {
            libc::renameatx_np(
                dir_fd,
                temp_c.as_ptr(),
                dir_fd,
                final_c.as_ptr(),
                libc::RENAME_EXCL,
            ) as libc::c_long
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let rc = unsafe {
            let linked = libc::linkat(dir_fd, temp_c.as_ptr(), dir_fd, final_c.as_ptr(), 0);
            if linked == 0 {
                libc::unlinkat(dir_fd, temp_c.as_ptr(), 0);
            }
            linked as libc::c_long
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(err)
                .context("cannot atomically publish initialized database without replacement");
        }
        dir_file
            .sync_all()
            .context("cannot sync private state directory after database publication")?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let temp_path = dir_path.join(temp_name);
        let final_path = dir_path.join(final_name);
        fs::hard_link(&temp_path, &final_path)
            .context("cannot atomically publish initialized database without replacement")?;
        fs::remove_file(&temp_path)
            .context("cannot remove temporary database link after publication")?;
        Ok(())
    }
}

#[cfg(unix)]
pub(crate) fn account_home() -> Result<PathBuf> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;
    let mut record = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    let mut buffer = vec![0_u8; 65536];
    let error = unsafe {
        libc::getpwuid_r(
            libc::geteuid(),
            record.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if error != 0 || result.is_null() {
        bail!("cannot resolve canonical OS account home");
    }
    let record = unsafe { record.assume_init() };
    if record.pw_dir.is_null() {
        bail!("OS account has no home directory");
    }
    let bytes = unsafe { CStr::from_ptr(record.pw_dir) }.to_bytes();
    let home = PathBuf::from(std::ffi::OsStr::from_bytes(bytes));
    if !home.is_absolute() {
        bail!("OS account home must be absolute");
    }
    Ok(home)
}

/// Deliberately independent of state_dir, endpoint, XDG paths and working directory.
/// One OS user cannot run two writers for an account by selecting another database.
pub(super) fn lock_path(config: &Config, suffix: &str) -> Result<PathBuf> {
    account_lock_path(&config.network.chain, &config.network.address, suffix)
}

pub(super) fn account_lock_path(chain: &str, address: &str, suffix: &str) -> Result<PathBuf> {
    #[cfg(unix)]
    let root = account_home()?.join(".agmi-account-locks");
    #[cfg(not(unix))]
    let root = dirs::home_dir()
        .context("home directory unavailable")?
        .join(".agmi-account-locks");
    let key = digest(format!("{chain}\n{address}"));
    Ok(root.join(format!("{key}.{suffix}")))
}

pub(crate) struct AccountLock(pub(super) File);
pub(super) const WRITER_MARKER: &[u8] = b"agmi-authority-v2\n";

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    pub(super) location: String,
    pub(super) identity: String,
    pub(super) database_id: String,
    pub(super) dispatch_sequence: i64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_writer_inode"
    )]
    pub(super) writer_inode: Option<WriterInode>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_writer_inode"
    )]
    pub(super) admission_inode: Option<WriterInode>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WriterInode {
    pub(super) device: u64,
    pub(super) inode: u64,
}

fn deserialize_writer_inode<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<WriterInode>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // Only absence is legacy. A present null/partial/malformed anchor is not.
    <WriterInode as serde::Deserialize>::deserialize(deserializer).map(Some)
}

impl WriterInode {
    pub(super) fn from_metadata(metadata: &fs::Metadata) -> Result<Self> {
        validate_private_file(metadata)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Ok(Self {
                device: metadata.dev(),
                inode: metadata.ino(),
            })
        }
        #[cfg(not(unix))]
        {
            bail!("writer authority requires stable operating-system file identities")
        }
    }
}

/// Linux `makedev(3)` / `<sys/sysmacros.h>` major/minor decomposition.
#[cfg(any(target_os = "linux", test))]
pub(super) const fn linux_dev_major(dev: u64) -> u64 {
    ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000)
}

#[cfg(any(target_os = "linux", test))]
pub(super) const fn linux_dev_minor(dev: u64) -> u64 {
    (dev & 0xff) | ((dev >> 12) & 0xffff_ff00)
}

/// Pure Linux dynamic block-device major-shift check (e.g. `virtio-blk` `254:0 -> 253:0`).
/// Rejects identical devices, anonymous filesystems (major 0: btrfs subvolumes, overlay,
/// NFS, tmpfs), and minor-number changes (partition/volume shifts).
#[cfg(any(target_os = "linux", test))]
pub(super) const fn linux_block_major_shift_devs(old_dev: u64, new_dev: u64) -> bool {
    if old_dev == new_dev {
        return false;
    }
    let old_major = linux_dev_major(old_dev);
    let new_major = linux_dev_major(new_dev);
    old_major != 0 && new_major != 0 && linux_dev_minor(old_dev) == linux_dev_minor(new_dev)
}

#[cfg(test)]
std::thread_local! {
    static TEST_DEVICE_SHIFT_OVERRIDE: std::cell::Cell<Option<(u64, u64)>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(super) struct TestDeviceShiftGuard(Option<(u64, u64)>);

#[cfg(test)]
impl Drop for TestDeviceShiftGuard {
    fn drop(&mut self) {
        TEST_DEVICE_SHIFT_OVERRIDE.with(|cell| cell.set(self.0));
    }
}

#[cfg(test)]
pub(super) fn with_test_device_shift(old_dev: u64, new_dev: u64) -> TestDeviceShiftGuard {
    let prev = TEST_DEVICE_SHIFT_OVERRIDE.with(|cell| cell.replace(Some((old_dev, new_dev))));
    TestDeviceShiftGuard(prev)
}

/// Returns true iff `old_dev -> new_dev` is an eligible dynamic block-device major shift
/// on this platform. Production permits this ONLY on Linux for non-zero major numbers
/// with matching minor number; non-Linux platforms (e.g. macOS) remain strictly exact.
pub(super) fn device_shift_permitted(old_dev: u64, new_dev: u64) -> bool {
    #[cfg(test)]
    if let Some((allowed_old, allowed_new)) = TEST_DEVICE_SHIFT_OVERRIDE.with(|cell| cell.get()) {
        return old_dev == allowed_old && new_dev == allowed_new;
    }
    #[cfg(target_os = "linux")]
    {
        linux_block_major_shift_devs(old_dev, new_dev)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (old_dev, new_dev);
        false
    }
}

#[cfg(unix)]
pub(super) fn dir_device(path: &Path) -> Result<u64> {
    use std::os::unix::fs::MetadataExt;
    validate_private_dir(path)?;
    Ok(fs::symlink_metadata(path)?.dev())
}

#[cfg(not(unix))]
pub(super) fn dir_device(_path: &Path) -> Result<u64> {
    bail!("writer authority requires stable operating-system file identities")
}

impl Binding {
    pub(super) fn validate(&self) -> Result<()> {
        if self.database_id.len() != 32
            || !self
                .database_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || self.dispatch_sequence < 0
            || self.identity.len() != 64
            || !self.identity.bytes().all(|byte| byte.is_ascii_hexdigit())
            || !Path::new(&self.location).is_absolute()
            || self
                .writer_inode
                .is_some_and(|identity| identity.inode == 0)
            || self
                .admission_inode
                .is_some_and(|identity| identity.inode == 0)
        {
            bail!("invalid account binding");
        }
        Ok(())
    }

    /// Verify a uniform Linux dynamic block-device major shift (`D_old -> D_new`) across
    /// the private lock directory and both anchored files (`.writer` and `.admission`)
    /// with exact inode matches on both files. Returns `Ok(Some((D_old, D_new)))` only
    /// when every invariant holds simultaneously; returns `Ok(None)` otherwise.
    pub(super) fn verified_anchor_device_shift(
        &self,
        anchor_path: &Path,
        live_device: u64,
    ) -> Result<Option<(u64, u64)>> {
        let (Some(writer_anchor), Some(admission_anchor)) =
            (self.writer_inode, self.admission_inode)
        else {
            return Ok(None);
        };
        let old_device = writer_anchor.device;
        if admission_anchor.device != old_device || !device_shift_permitted(old_device, live_device)
        {
            return Ok(None);
        }
        let Some(parent) = anchor_path.parent() else {
            return Ok(None);
        };
        if dir_device(parent)? != live_device {
            return Ok(None);
        }
        let writer_path = anchor_path.with_extension("writer");
        let admission_path = anchor_path.with_extension("admission");
        let Ok(writer_meta) = fs::symlink_metadata(&writer_path) else {
            return Ok(None);
        };
        let Ok(admission_meta) = fs::symlink_metadata(&admission_path) else {
            return Ok(None);
        };
        let Ok(live_writer) = WriterInode::from_metadata(&writer_meta) else {
            return Ok(None);
        };
        let Ok(live_admission) = WriterInode::from_metadata(&admission_meta) else {
            return Ok(None);
        };
        if live_writer.device != live_device
            || live_admission.device != live_device
            || live_writer.inode != writer_anchor.inode
            || live_admission.inode != admission_anchor.inode
        {
            return Ok(None);
        }
        Ok(Some((old_device, live_device)))
    }

    pub(super) fn check_writer(&self, path: &Path, metadata: &fs::Metadata) -> Result<()> {
        let anchor = self.writer_inode.context(
            "writer authority is unanchored; stop all controllers and native work, then explicitly recover adopt",
        )?;
        let live = WriterInode::from_metadata(metadata)?;
        if live != anchor
            && !(live.inode == anchor.inode
                && self
                    .verified_anchor_device_shift(path, live.device)?
                    .is_some())
        {
            bail!(
                "writer inode differs from immutable account binding; authoritative recovery required"
            );
        }
        lane_control::check_file_identity(path, metadata)?;
        Ok(())
    }

    pub(super) fn check_admission(&self, path: &Path, metadata: &fs::Metadata) -> Result<()> {
        let anchor = self.admission_inode.context(
            "account admission authority is unanchored; stop all controllers and native work, then explicitly recover adopt",
        )?;
        let live = WriterInode::from_metadata(metadata)?;
        if live != anchor
            && !(live.inode == anchor.inode
                && self
                    .verified_anchor_device_shift(path, live.device)?
                    .is_some())
        {
            bail!(
                "account admission inode differs from immutable account binding; authoritative recovery required"
            );
        }
        lane_control::check_file_identity(path, metadata)
    }

    pub(super) fn check_context(&self, config: &Config) -> Result<()> {
        if self.identity != digest(identity(config)?)
            || self.location != fs::canonicalize(&config.state_dir)?.to_string_lossy()
        {
            bail!("account admission binding context differs from configuration");
        }
        Ok(())
    }

    pub(super) fn same_authority(&self, other: &Self) -> bool {
        self.location == other.location
            && self.identity == other.identity
            && self.database_id == other.database_id
            && self.writer_inode == other.writer_inode
            && self.admission_inode == other.admission_inode
    }
}

pub(super) fn read_private_bytes(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    let mut file = lane_control::opened_file(path, false, false)?;
    if file.metadata()?.len() > limit {
        bail!("authority document exceeds its size limit");
    }
    let mut bytes = Vec::new();
    (&mut file).take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        bail!("authority document exceeds its size limit");
    }
    lane_control::check_opened_path(path, &file)?;
    Ok(Some(bytes))
}

/// Open a private regular file for reading with `O_NOFOLLOW`, classifying a verified
/// concurrent atomic-rename unlinking (`nlink == 0` on the opened fd while the current
/// path holds a valid private regular file at a different inode) as `LaneControlError::Continuity`
/// so `binding_at()` can retry cleanly without weakening symlink, owner, mode, or hardlink checks.
fn check_private_binding_metadata(meta: &fs::Metadata) -> Result<bool> {
    if !meta.is_file() || meta.file_type().is_symlink() {
        bail!("state and lock files must be regular files");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 || meta.nlink() > 1
        {
            bail!("state and lock files must be private, owned by this user, and not hardlinked");
        }
        Ok(meta.nlink() == 0)
    }
    #[cfg(not(unix))]
    {
        Ok(false)
    }
}

fn check_binding_path_matches_opened(path: &Path, file: &File) -> Result<()> {
    let fd_meta = file.metadata()?;
    let fd_unlinked = check_private_binding_metadata(&fd_meta)?;
    let path_meta = fs::symlink_metadata(path)?;
    let path_unlinked = check_private_binding_metadata(&path_meta)?;
    if fd_unlinked || path_unlinked || !same_journal_file(&path_meta, &fd_meta) {
        return Err(LaneControlError::Continuity.into());
    }
    Ok(())
}

fn open_private_read_file_for_binding(path: &Path) -> Result<Option<File>> {
    let parent = path.parent().context("private file parent missing")?;
    match fs::symlink_metadata(parent) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(_) => validate_private_dir(parent)?,
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    check_binding_path_matches_opened(path, &file)?;
    Ok(Some(file))
}

fn read_binding_bytes(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    let Some(mut file) = open_private_read_file_for_binding(path)? else {
        return Ok(None);
    };
    if file.metadata()?.len() > limit {
        bail!("authority document exceeds its size limit");
    }
    let mut bytes = Vec::new();
    (&mut file).take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        bail!("authority document exceeds its size limit");
    }
    check_binding_path_matches_opened(path, &file)?;
    Ok(Some(bytes))
}

pub(super) fn binding_at(path: &Path) -> Result<Option<Binding>> {
    // `write_binding_bytes` atomically renames a fresh inode over `.binding` whenever
    // the writer starts or advances `dispatch_sequence`. Retry boundedly ONLY on a
    // verified concurrent atomic-rename inode swap (`LaneControlError::Continuity`),
    // while still failing closed on symlinks, bad ownership/mode, hardlinks, malformed
    // JSON, or sustained churn.
    let mut attempts = 0u8;
    let bytes = loop {
        match read_binding_bytes(path, 4096) {
            Ok(bytes) => break bytes,
            Err(err)
                if attempts < 3
                    && matches!(
                        err.downcast_ref::<LaneControlError>(),
                        Some(LaneControlError::Continuity)
                    ) =>
            {
                attempts += 1;
                if attempts == 1 {
                    std::thread::yield_now();
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(u64::from(attempts - 1)));
                }
            }
            Err(err) => return Err(err),
        }
    };
    bytes
        .map(|bytes| {
            let binding: Binding =
                serde_json::from_slice(&bytes).context("invalid account binding")?;
            binding.validate()?;
            Ok(binding)
        })
        .transpose()
}

pub(super) fn read_binding(config: &Config) -> Result<Option<Binding>> {
    read_account_binding(&lock_path(config, "binding")?)
}

pub(super) fn read_account_binding(path: &Path) -> Result<Option<Binding>> {
    let binding = binding_at(path)?;
    if binding.is_none()
        && read_private_bytes(&path.with_extension("writer"), 64)?
            .is_some_and(|marker| marker == WRITER_MARKER)
    {
        bail!("independent account binding is missing; authoritative recovery required");
    }
    Ok(binding)
}

pub(super) fn writer_marker(file: &File) -> Result<Vec<u8>> {
    let mut reader = file;
    reader.rewind()?;
    let mut bytes = Vec::new();
    reader.take(65).read_to_end(&mut bytes)?;
    if bytes.len() > 64 {
        bail!("invalid stable writer marker");
    }
    Ok(bytes)
}

pub(crate) fn validate_page(before: Option<i64>, limit: usize) -> Result<()> {
    if !(1..=1000).contains(&limit) || before.is_some_and(|id| id <= 0) {
        bail!("pagination requires limit 1..1000 and a positive before ID");
    }
    Ok(())
}

/// Metadata-only initialization probe for CLI configuration updates.
pub(crate) fn admin_identity_initialized(config: &Config) -> Result<bool> {
    // Resolve authority from stored identity, not an edited config's lock namespace.
    Ok(Store::read_only(config)?.is_some())
}

pub(super) fn write_binding(path: &Path, binding: &Binding) -> Result<()> {
    binding.validate()?;
    write_binding_bytes(path, &serde_json::to_vec(binding)?)
}

pub(super) fn write_binding_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let temporary = path.with_extension("binding-next");
    let mut file = lane_control::opened_file(&temporary, true, true)?;
    file.set_len(0)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    File::open(path.parent().context("binding parent missing")?)?.sync_all()?;
    Ok(())
}

impl AccountLock {
    pub(super) fn rotation_lock_file(config: &Config, suffix: &str) -> Result<File> {
        lane_control::opened_file(&lock_path(config, suffix)?, true, false)
            .context("initialize and pause the account before stopped maintenance")
    }

    /// Existing gate only: even previews must not create lock/state artifacts.
    pub(crate) fn rotation_admission(config: &Config) -> Result<AccountAdmissionGuard> {
        AccountAdmissionGuard::acquire(config)
    }

    /// Caller holds admission. Migration validates its own approved historical snapshot.
    pub(super) fn stopped_for_migration(config: &Config) -> Result<Self> {
        let file = Self::rotation_lock_file(config, "writer")?;
        file.try_lock()
            .map_err(std::io::Error::from)
            .context("stop the runtime before account maintenance")?;
        lane_control::check_opened_path(&lock_path(config, "writer")?, &file)?;
        Ok(Self(file))
    }

    /// Ordinary stopped maintenance requires current, independently anchored authority.
    pub(crate) fn stopped(config: &Config) -> Result<Self> {
        let lock = Self::stopped_for_migration(config)?;
        let binding = read_binding(config)?.context("independent account binding missing")?;
        binding.check_writer(&lock_path(config, "writer")?, &lock.0.metadata()?)?;
        let admission_path = lock_path(config, "admission")?;
        binding.check_admission(&admission_path, &fs::symlink_metadata(&admission_path)?)?;
        if writer_marker(&lock.0)? != WRITER_MARKER {
            bail!("permanent writer marker missing; explicit stopped adoption required");
        }
        let store = Store::read_only(config)?.context("bound journal missing")?;
        migration::ensure_complete(&store.db)?;
        store.check_config_identity(config)?;
        Ok(lock)
    }

    pub(crate) fn acquire(config: &Config) -> Result<(Self, Store)> {
        Self::acquire_with_migration(config, false)
    }

    pub(crate) fn acquire_existing_matching_routing(
        config: &Config,
    ) -> Result<(Self, AccountAdmissionGuard, Store)> {
        migration::ensure_no_pending(config)?;
        let gate = AccountAdmissionGuard::acquire(config)?;
        let mut file = lane_control::opened_file(&lock_path(config, "writer")?, true, false)
            .context("writer authority missing or unsafe; authoritative recovery required")?;
        file.try_lock()
            .map_err(std::io::Error::from)
            .context("another runtime already owns this account")?;
        let store = Self::open_bound_store_inner(
            &mut file, config, &gate, false, true, false, true, false, None,
        )?
        .context("journal not initialized")?;
        Ok((Self(file), gate, store))
    }

    pub(crate) fn acquire_existing_nonmutating(
        config: &Config,
    ) -> Result<(Self, AccountAdmissionGuard, Store)> {
        Self::acquire_existing_with_precheck(config, None, |_| Ok(()))
    }

    pub(crate) fn acquire_existing_with_precheck(
        config: &Config,
        mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
        precheck: impl FnOnce(&Store) -> Result<()>,
    ) -> Result<(Self, AccountAdmissionGuard, Store)> {
        migration::ensure_no_pending(config)?;
        let gate = AccountAdmissionGuard::acquire(config)?;
        let mut file = lane_control::opened_file(&lock_path(config, "writer")?, true, false)
            .context("writer authority missing or unsafe; authoritative recovery required")?;
        file.try_lock()
            .map_err(std::io::Error::from)
            .context("another runtime already owns this account")?;
        {
            let ro = Store::read_only(config)?.context("journal not initialized")?;
            migration::ensure_complete(&ro.db)?;
            ro.check_config_identity(config)?;
            precheck(&ro)?;
        }
        if let Some(g) = guard.as_mut() {
            g.cancel_before_effect()?;
        }
        let store = Self::open_bound_store_inner(
            &mut file, config, &gate, false, true, false, false, true, None,
        )?
        .context("journal not initialized")?;
        Ok((Self(file), gate, store))
    }

    #[cfg(test)]
    pub(crate) fn adopt(config: &Config) -> Result<(Self, Store)> {
        Self::acquire_with_migration(config, true)
    }

    #[cfg(test)]
    pub(crate) fn adopt_authority(config: &Config) -> Result<Option<(Self, Store)>> {
        Self::adopt_authority_with_guard(config, None)
    }

    pub(crate) fn adopt_authority_with_guard(
        config: &Config,
        mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
    ) -> Result<Option<(Self, Store)>> {
        migration::ensure_no_pending(config)?;
        Self::refresh_shifted_device_if_needed(config, true, true, guard.as_deref_mut())?;
        let gate = AccountAdmissionGuard::for_initialization(config, true)?;
        let mut file = Self::open_writer(config, true)?;
        file.try_lock()
            .map_err(std::io::Error::from)
            .context("another runtime already owns this account")?;
        let store = Self::open_bound_store_inner(
            &mut file, config, &gate, true, true, true, false, false, guard,
        )?;
        Ok(store.map(|store| (Self(file), store)))
    }

    pub(super) fn refresh_shifted_device_after_migration(
        config: &Config,
        target: i64,
    ) -> Result<()> {
        if target < 4 {
            return Ok(());
        }
        Self::refresh_shifted_device_if_needed(config, false, target == 4, None)
    }

    fn refresh_shifted_device_if_needed(
        config: &Config,
        adopt: bool,
        allow_format4_authority: bool,
        mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
    ) -> Result<()> {
        let Some(pre_binding) = read_binding(config)? else {
            return Ok(());
        };
        let (Some(w_anchor), Some(a_anchor)) =
            (pre_binding.writer_inode, pre_binding.admission_inode)
        else {
            return Ok(());
        };
        if w_anchor.device != a_anchor.device {
            return Ok(());
        }
        let writer_path = lock_path(config, "writer")?;
        let Ok(writer_meta) = fs::symlink_metadata(&writer_path) else {
            return Ok(());
        };
        let Ok(live_writer) = WriterInode::from_metadata(&writer_meta) else {
            return Ok(());
        };
        if live_writer.device == w_anchor.device
            || live_writer.inode != w_anchor.inode
            || !device_shift_permitted(w_anchor.device, live_writer.device)
            || !database_entry_exists(&config.state_dir)?
        {
            return Ok(());
        }

        // Acquire exclusive guards in canonical lock order: admission -> writer -> lane gates.
        // Adoption must use the adoption-aware guard so an interrupted-initialization empty
        // `.writer` file after a device shift is still verified and repaired under writer lock.
        let gate = if adopt {
            AccountAdmissionGuard::for_initialization(config, true)?
        } else {
            AccountAdmissionGuard::acquire(config)?
        };
        let writer = lane_control::opened_file(&writer_path, true, false)
            .context("writer authority missing or unsafe; authoritative recovery required")?;
        writer
            .try_lock()
            .map_err(std::io::Error::from)
            .context("another runtime already owns this account")?;
        let admission_path = lock_path(config, "admission")?;
        let binding_path = lock_path(config, "binding")?;
        let Some(binding) = read_binding(config)? else {
            return Ok(());
        };
        let writer_meta = writer.metadata()?;
        let admission_meta = gate.0.metadata()?;
        let live_writer = WriterInode::from_metadata(&writer_meta)?;
        let live_admission = WriterInode::from_metadata(&admission_meta)?;
        if binding.writer_inode == Some(live_writer)
            && binding.admission_inode == Some(live_admission)
        {
            return Ok(());
        }
        binding.check_context(config)?;
        binding.check_writer(&writer_path, &writer_meta)?;
        binding.check_admission(&admission_path, &admission_meta)?;
        let marker = writer_marker(&writer)?;
        if !(marker == WRITER_MARKER || (adopt && marker.is_empty())) {
            bail!("permanent writer marker missing; explicit stopped adoption required");
        }
        let Some((old_dev, new_dev)) =
            binding.verified_anchor_device_shift(&writer_path, live_writer.device)?
        else {
            bail!(
                "writer inode differs from immutable account binding; authoritative recovery required"
            );
        };

        let (existing, _version) = if allow_format4_authority {
            Store::read_only_for_adoption(config)?.context("bound journal is missing")?
        } else {
            (
                Store::read_only(config)?.context("bound journal is missing")?,
                CURRENT_JOURNAL_FORMAT,
            )
        };
        migration::ensure_complete(&existing.db)?;
        existing.check_config_identity(config)?;
        let (db_id, db_seq) = existing.database_identity()?;
        anyhow::ensure!(
            db_id == binding.database_id && db_seq >= binding.dispatch_sequence,
            "bound journal identity or dispatch witness mismatch"
        );
        if adopt && !existing.routing_matches_config(config)? {
            bail!("adoption requires matching existing routing evidence");
        }
        let db_file = existing
            .database_file
            .as_ref()
            .context("bound journal metadata missing")?
            .clone();
        let needs_lane_refresh =
            lane_control::lane_devices_need_refresh(&existing.db, old_dev, new_dev)?;
        drop(existing);

        lane_control::check_opened_path(&admission_path, &gate.0)?;
        lane_control::check_opened_path(&writer_path, &writer)?;
        if needs_lane_refresh {
            lane_control::refresh_lane_gate_devices(
                config,
                &db_file.0,
                &db_file.1,
                &db_id,
                old_dev,
                new_dev,
                guard.as_deref_mut(),
            )?;
        }

        lane_control::check_opened_path(&admission_path, &gate.0)?;
        lane_control::check_opened_path(&writer_path, &writer)?;
        if let Some(g) = guard.as_mut() {
            g.cancel_before_effect()?;
        }
        let mut refreshed = binding;
        refreshed.writer_inode = Some(WriterInode {
            device: new_dev,
            inode: live_writer.inode,
        });
        refreshed.admission_inode = Some(WriterInode {
            device: new_dev,
            inode: live_admission.inode,
        });
        write_binding(&binding_path, &refreshed)?;
        drop(writer);
        drop(gate);
        Ok(())
    }

    pub(super) fn open_writer(config: &Config, adopt: bool) -> Result<File> {
        let binding = read_binding(config)?;
        let database_exists = database_entry_exists(&config.state_dir)?;
        if adopt && !database_exists {
            bail!("adoption requires an existing initialized journal");
        }
        if database_exists && binding.is_none() && !adopt {
            bail!("unanchored journal requires explicit stopped-writer adoption");
        }
        let create = binding.is_none() && (!database_exists || adopt);
        lane_control::opened_file(&lock_path(config, "writer")?, true, create)
            .context("writer authority missing or unsafe; authoritative recovery required")
    }

    pub(super) fn acquire_with_migration(config: &Config, adopt: bool) -> Result<(Self, Store)> {
        migration::ensure_no_pending(config)?;
        Self::refresh_shifted_device_if_needed(config, adopt, false, None)?;
        let gate = AccountAdmissionGuard::for_initialization(config, adopt)?;
        let mut file = Self::open_writer(config, adopt)?;
        file.try_lock()
            .map_err(std::io::Error::from)
            .context("another runtime already owns this account")?;
        let store = Self::open_bound_store(&mut file, config, &gate, adopt, true)?;
        Ok((Self(file), store))
    }

    pub(super) fn open_bound_store(
        file: &mut File,
        config: &Config,
        gate: &AccountAdmissionGuard,
        adopt: bool,
        stopped: bool,
    ) -> Result<Store> {
        Self::open_bound_store_inner(
            file, config, gate, adopt, stopped, false, false, false, None,
        )?
        .context("bound store missing")
    }

    #[allow(clippy::too_many_arguments)]
    fn open_bound_store_inner(
        file: &mut File,
        config: &Config,
        gate: &AccountAdmissionGuard,
        adopt: bool,
        stopped: bool,
        allow_format4_authority: bool,
        require_existing_matching_routing: bool,
        nonmutating_existing: bool,
        mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
    ) -> Result<Option<Store>> {
        if config.network.address.is_empty()
            || config.network.credential_file.as_os_str().is_empty()
        {
            bail!("durable control requires a configured account and credential file");
        }
        gate.check_acquired(config)?;
        let admission_path = lock_path(config, "admission")?;
        let admission_metadata = gate.0.metadata()?;
        let admission_anchor = WriterInode::from_metadata(&admission_metadata)?;
        let writer_path = lock_path(config, "writer")?;
        lane_control::check_opened_path(&writer_path, file)?;
        let writer_metadata = file.metadata()?;
        let anchor = WriterInode::from_metadata(&writer_metadata)?;
        let bytes = writer_marker(file)?;
        let marked = bytes == WRITER_MARKER;
        let binding_path = lock_path(config, "binding")?;
        let mut binding = read_binding(config)?;
        let database_exists = database_entry_exists(&config.state_dir)?;
        let fresh = !database_exists && binding.is_none() && bytes.is_empty();
        let binding_was_none = binding.is_none();
        if (require_existing_matching_routing || nonmutating_existing) && fresh {
            bail!("journal not initialized");
        }
        if fresh && (!stopped || adopt) {
            let step = Store::evaluate_initialize_step(InitObservation {
                init: crate::decision::lifecycle::Init::Fresh,
                stopped: false,
                authority: false,
                no_seal: true,
                exact_destination: false,
                absent_binding: true,
                empty_marker: true,
                absent_final: true,
            });
            anyhow::ensure!(
                step != crate::decision::lifecycle::Step::Hold,
                "initialization requires exclusive writer ownership"
            );
            bail!("initialization requires exclusive writer ownership");
        }
        if !fresh && !database_exists {
            let step = Store::evaluate_initialize_step(InitObservation {
                init: crate::decision::lifecycle::Init::Broken,
                stopped,
                authority: false,
                no_seal: true,
                exact_destination: false,
                absent_binding: binding_was_none,
                empty_marker: bytes.is_empty(),
                absent_final: true,
            });
            anyhow::ensure!(
                step != crate::decision::lifecycle::Step::Hold,
                "bound journal is missing; authoritative recovery required"
            );
            bail!("bound journal is missing; authoritative recovery required");
        }
        if let Some(binding) = &binding {
            if binding.admission_inode.is_some() {
                binding.check_admission(&admission_path, &admission_metadata)?;
            } else if !(adopt && stopped) {
                bail!("account admission authority requires explicit stopped adoption");
            }
            if binding.writer_inode.is_some() {
                binding.check_writer(&writer_path, &writer_metadata)?;
                if !(marked || adopt && stopped && bytes.is_empty()) {
                    bail!("permanent writer marker missing; explicit stopped adoption required");
                }
            } else if !(adopt && stopped && marked) {
                bail!(
                    "unanchored established writer requires its intact permanent marker and explicit stopped adoption"
                );
            }
        } else if !fresh
            && (!(adopt && stopped)
                || !(bytes.is_empty()
                    || bytes == digest(config.state_dir.as_os_str().as_encoded_bytes()).as_bytes()))
        {
            bail!("unbound journal requires intact evidence and explicit stopped adoption");
        }
        let mut existing_version: Option<i64> = None;
        if !fresh {
            // All authority checks precede writable SQLite setup, routing and recovery.
            let (existing, version) = if allow_format4_authority && adopt && stopped {
                Store::read_only_for_adoption(config)?.context("bound journal is missing")?
            } else {
                (
                    Store::read_only(config)?.context("bound journal is missing")?,
                    CURRENT_JOURNAL_FORMAT,
                )
            };
            existing_version = Some(version);
            migration::ensure_complete(&existing.db)?;
            existing.check_config_identity(config)?;
            let (database_id, sequence) = existing.database_identity()?;
            let candidate = binding.get_or_insert(Binding {
                location: fs::canonicalize(&config.state_dir)?
                    .to_string_lossy()
                    .into_owned(),
                identity: digest(identity(config)?),
                database_id,
                dispatch_sequence: sequence,
                writer_inode: None,
                admission_inode: None,
            });
            candidate.validate()?;
            if adopt && !existing.routing_matches_config(config)? {
                bail!("adoption requires matching existing routing evidence");
            }
            if !stopped && !existing.routing_matches_config(config)? {
                bail!("stop the runtime before changing API routing");
            }
            if require_existing_matching_routing && !existing.routing_matches_config(config)? {
                bail!(
                    "configured API routing does not match recorded journal routing; apply or revert routing separately before acknowledging"
                );
            }
        }
        if !fresh && adopt {
            if binding_was_none && bytes.is_empty() {
                let step = Store::evaluate_initialize_step(InitObservation {
                    init: crate::decision::lifecycle::Init::Published,
                    stopped,
                    authority: true,
                    no_seal: true,
                    exact_destination: false,
                    absent_binding: true,
                    empty_marker: true,
                    absent_final: false,
                });
                anyhow::ensure!(
                    step == crate::decision::lifecycle::Step::Bind,
                    "published journal binding transition refused"
                );
            }
            let binding = binding.as_mut().context("adoption binding missing")?;
            binding.writer_inode = Some(anchor);
            binding.admission_inode = Some(admission_anchor);
            lane_control::check_opened_path(&admission_path, &gate.0)?;
            gate.0.sync_all()?;
            lane_control::check_opened_path(&writer_path, file)?;
            file.sync_all()?;
            gate.check_acquired(config)?;
            if let Some(g) = guard.as_mut() {
                g.cancel_before_effect()?;
            }
            File::open(writer_path.parent().context("writer parent missing")?)?.sync_all()?;
            write_binding(&binding_path, binding)?;
        }
        if !fresh && !marked {
            let bound_now = read_binding(config)?.is_some();
            let step = Store::evaluate_initialize_step(InitObservation {
                init: if bound_now {
                    crate::decision::lifecycle::Init::Bound
                } else {
                    crate::decision::lifecycle::Init::Broken
                },
                stopped,
                authority: bound_now,
                no_seal: true,
                exact_destination: bound_now,
                absent_binding: !bound_now,
                empty_marker: bytes.is_empty(),
                absent_final: false,
            });
            anyhow::ensure!(
                step == crate::decision::lifecycle::Step::MarkEstablished,
                "bound writer establishment transition refused"
            );
            lane_control::check_opened_path(&writer_path, file)?;
            if let Some(g) = guard.as_mut() {
                g.cancel_before_effect()?;
            }
            Self::mark_writer(file, &writer_path)?;
        }
        if fresh {
            lane_control::check_opened_path(&admission_path, &gate.0)?;
            lane_control::check_opened_path(&writer_path, file)?;
            gate.0.sync_all()?;
            file.sync_all()?;
            File::open(writer_path.parent().context("writer parent missing")?)?.sync_all()?;
            if let Some(g) = guard.as_mut() {
                g.cancel_before_effect()?;
            }
        } else {
            gate.validate(config)?;
            let established = writer_marker(file)? == WRITER_MARKER;
            let step = Store::evaluate_initialize_step(InitObservation {
                init: if established {
                    crate::decision::lifecycle::Init::Established
                } else {
                    crate::decision::lifecycle::Init::Broken
                },
                stopped,
                authority: established,
                no_seal: true,
                exact_destination: established,
                absent_binding: false,
                empty_marker: !established,
                absent_final: false,
            });
            anyhow::ensure!(
                step == crate::decision::lifecycle::Step::Ready,
                "established authority precondition failed"
            );
        }
        if allow_format4_authority && existing_version == Some(4) {
            return Ok(None);
        }
        let authority = binding.map(|binding| {
            (
                (binding_path.clone(), binding),
                (writer_path.clone(), writer_metadata),
            )
        });
        let mut store = Store::open_inner_with_routing(
            config,
            authority,
            !(require_existing_matching_routing || nonmutating_existing),
            fresh,
        )?;
        if fresh {
            lane_control::check_opened_path(&admission_path, &gate.0)?;
            lane_control::check_opened_path(&writer_path, file)?;
            file.sync_all()?;
            File::open(writer_path.parent().context("writer parent missing")?)?.sync_all()?;
            let (database_id, sequence) = store.database_identity()?;
            let binding = Binding {
                location: fs::canonicalize(&config.state_dir)?
                    .to_string_lossy()
                    .into_owned(),
                identity: digest(identity(config)?),
                database_id,
                dispatch_sequence: sequence,
                writer_inode: Some(anchor),
                admission_inode: Some(admission_anchor),
            };
            gate.check_acquired(config)?;
            let published_absent_final = !database_entry_exists(&config.state_dir)?;
            let published_absent_binding = read_binding(config)?.is_none();
            let published_empty_marker = writer_marker(file)?.is_empty();
            let bind_step = Store::evaluate_initialize_step(InitObservation {
                init: if !published_absent_final
                    && published_absent_binding
                    && published_empty_marker
                {
                    crate::decision::lifecycle::Init::Published
                } else {
                    crate::decision::lifecycle::Init::Broken
                },
                stopped,
                authority: true,
                no_seal: true,
                exact_destination: false,
                absent_binding: published_absent_binding,
                empty_marker: published_empty_marker,
                absent_final: published_absent_final,
            });
            anyhow::ensure!(
                bind_step == crate::decision::lifecycle::Step::Bind,
                "fresh journal binding transition refused"
            );
            write_binding(&binding_path, &binding)?;
            let bound_now = read_binding(config)?.is_some_and(|b| b == binding);
            let mark_empty = writer_marker(file)?.is_empty();
            let mark_step = Store::evaluate_initialize_step(InitObservation {
                init: if !published_absent_final && bound_now && mark_empty {
                    crate::decision::lifecycle::Init::Bound
                } else {
                    crate::decision::lifecycle::Init::Broken
                },
                stopped,
                authority: bound_now,
                no_seal: true,
                exact_destination: bound_now,
                absent_binding: !bound_now,
                empty_marker: mark_empty,
                absent_final: published_absent_final,
            });
            anyhow::ensure!(
                mark_step == crate::decision::lifecycle::Step::MarkEstablished,
                "fresh journal establishment transition refused"
            );
            lane_control::check_opened_path(&writer_path, file)?;
            Self::mark_writer(file, &writer_path)?;
            let established = writer_marker(file)? == WRITER_MARKER;
            let ready_step = Store::evaluate_initialize_step(InitObservation {
                init: if established {
                    crate::decision::lifecycle::Init::Established
                } else {
                    crate::decision::lifecycle::Init::Broken
                },
                stopped,
                authority: established,
                no_seal: true,
                exact_destination: bound_now,
                absent_binding: !bound_now,
                empty_marker: !established,
                absent_final: published_absent_final,
            });
            anyhow::ensure!(
                ready_step == crate::decision::lifecycle::Step::Ready,
                "fresh journal ready transition refused"
            );
            store.binding = Some((binding_path, binding));
            store.writer_path = Some((writer_path, file.metadata()?));
        }
        gate.validate(config)?;
        store.continuity()?;
        if require_existing_matching_routing {
            anyhow::ensure!(
                store.routing_matches_config(config)?,
                "configured API routing does not match recorded journal routing; apply or revert routing separately before acknowledging"
            );
            if let Some((_, ref expected_binding)) = store.binding {
                let (db_id, db_seq) = store.database_identity()?;
                anyhow::ensure!(
                    db_id == expected_binding.database_id
                        && db_seq == expected_binding.dispatch_sequence,
                    "journal dispatch witness changed; recover or rerun to reselect before acknowledging"
                );
            }
        } else if !nonmutating_existing {
            store.bind_routing(config)?;
            if !adopt {
                store.publish_dispatch_witness()?;
            }
        }
        store.continuity()?;
        gate.validate(config)?;
        Ok(Some(store))
    }

    pub(super) fn mark_writer(file: &mut File, path: &Path) -> Result<()> {
        file.rewind()?;
        file.write_all(WRITER_MARKER)?;
        file.set_len(WRITER_MARKER.len() as u64)?;
        file.sync_all()?;
        File::open(path.parent().context("writer parent missing")?)?.sync_all()?;
        Ok(())
    }

    pub(crate) fn control_store(config: &Config, gate: &AccountAdmissionGuard) -> Result<Store> {
        Self::control_store_with_guard(config, gate, None)
    }

    pub(crate) fn control_store_with_guard(
        config: &Config,
        gate: &AccountAdmissionGuard,
        guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
    ) -> Result<Store> {
        migration::ensure_no_pending(config)?;
        let mut file = Self::open_writer(config, false)?;
        let stopped = match file.try_lock() {
            Ok(()) => true,
            Err(error) => {
                let error = std::io::Error::from(error);
                if error.kind() != std::io::ErrorKind::WouldBlock {
                    return Err(error.into());
                }
                false
            }
        };
        let result = Self::open_bound_store_inner(
            &mut file, config, gate, false, stopped, false, false, false, guard,
        )
        .and_then(|store| store.context("bound store missing"));
        if stopped {
            let _ = file.unlock();
        }
        result
    }
}
impl Drop for AccountLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Pause commits under the same gate used for admission. HTTP dispatch holds this
/// gate until its bounded response completes; a pause acknowledgment cannot race it.
pub(crate) struct AccountAdmissionGuard(
    pub(super) File,
    pub(super) PathBuf,
    pub(super) Option<Binding>,
);
impl AccountAdmissionGuard {
    pub(crate) fn acquire(config: &Config) -> Result<Self> {
        Self::ordinary(config, false)
    }

    pub(crate) fn try_acquire(config: &Config) -> Result<Self> {
        Self::ordinary(config, true)
    }

    pub(super) fn ordinary(config: &Config, nonblocking: bool) -> Result<Self> {
        let binding = read_binding(config)?.context("independent account binding missing")?;
        binding.check_context(config)?;
        if binding.writer_inode.is_none() || binding.admission_inode.is_none() {
            bail!(
                "account authority is unanchored; stop all controllers and native work, then explicitly recover adopt"
            );
        }
        let path = lock_path(config, "admission")?;
        let file = lane_control::opened_file(&path, true, false)?;
        binding.check_admission(&path, &file.metadata()?)?;
        if nonblocking {
            file.try_lock()
                .map_err(std::io::Error::from)
                .context("account admission is busy")?;
        } else {
            file.lock()
                .context("cannot acquire account admission gate")?;
        }
        let guard = Self(file, path, Some(binding));
        guard.validate(config)?;
        Ok(guard)
    }

    /// Config-only fencing never adopts or initializes an existing journal.
    pub(crate) fn for_provisioning(config: &Config) -> Result<Self> {
        if read_binding(config)?.is_some() {
            return Self::acquire(config);
        }
        Self::for_initialization(config, false)
    }

    pub(crate) fn for_control(config: &Config) -> Result<Self> {
        Self::for_initialization(config, false)
    }

    pub(super) fn for_initialization(config: &Config, adopt: bool) -> Result<Self> {
        let binding = read_binding(config)?;
        if binding.is_some() && !adopt {
            return Self::acquire(config);
        }
        let database_exists = database_entry_exists(&config.state_dir)?;
        if database_exists != adopt && binding.is_none() {
            bail!(
                "existing journals require explicit stopped adoption; adoption requires an initialized journal"
            );
        }
        let marker = read_private_bytes(&lock_path(config, "writer")?, 64)?;
        if binding.is_none() && !adopt && marker.as_ref().is_some_and(|bytes| !bytes.is_empty()) {
            bail!("established writer authority cannot be provisioned as a fresh account");
        }
        let guard = Self::raw(config, binding.is_none(), binding)?;
        if database_entry_exists(&config.state_dir)? != database_exists
            || read_private_bytes(&lock_path(config, "writer")?, 64)? != marker
        {
            bail!("account initialization authority changed while acquiring admission");
        }
        Ok(guard)
    }

    /// Isolated stopped migration acquisition; absence is not ordinary authority.
    pub(super) fn for_migration(config: &Config, create: bool) -> Result<Self> {
        let binding = read_binding(config)?;
        Self::raw(config, create, binding)
    }

    pub(super) fn raw(config: &Config, create: bool, binding: Option<Binding>) -> Result<Self> {
        let path = lock_path(config, "admission")?;
        if let Some(binding) = &binding {
            binding.check_context(config)?;
        }
        let file = lane_control::opened_file(
            &path,
            true,
            create
                && binding
                    .as_ref()
                    .is_none_or(|binding| binding.admission_inode.is_none()),
        )?;
        if let Some(binding) = &binding
            && binding.admission_inode.is_some()
        {
            binding.check_admission(&path, &file.metadata()?)?;
        }
        file.lock()
            .context("cannot acquire account admission gate")?;
        let guard = Self(file, path, binding);
        guard.check_acquired(config)?;
        Ok(guard)
    }

    pub(super) fn check_acquired(&self, config: &Config) -> Result<()> {
        lane_control::check_opened_path(&self.1, &self.0)?;
        let current = read_binding(config)?;
        match (&self.2, &current) {
            (None, None) => {}
            (Some(expected), Some(current))
                if expected.same_authority(current)
                    && current.dispatch_sequence >= expected.dispatch_sequence =>
            {
                current.check_context(config)?;
                if current.admission_inode.is_some() {
                    current.check_admission(&self.1, &self.0.metadata()?)?;
                }
            }
            _ => bail!("account admission authority changed while acquiring the gate"),
        }
        Ok(())
    }

    pub(super) fn validated_binding(&self) -> Result<Binding> {
        let current = read_account_binding(&self.1.with_extension("binding"))?
            .context("independent account binding missing")?;
        current.check_admission(&self.1, &self.0.metadata()?)?;
        let writer = self.1.with_extension("writer");
        current.check_writer(&writer, &fs::symlink_metadata(&writer)?)?;
        if read_private_bytes(&writer, 64)?.as_deref() != Some(WRITER_MARKER) {
            bail!("permanent writer marker missing; explicit stopped adoption required");
        }
        if let Some(expected) = &self.2 {
            // Only an explicit stopped publication may fill previously absent fields.
            // Every recorded identity remains fixed, including the held gate itself.
            if current.location != expected.location
                || current.identity != expected.identity
                || current.database_id != expected.database_id
                || current.dispatch_sequence < expected.dispatch_sequence
                || expected
                    .writer_inode
                    .is_some_and(|inode| current.writer_inode != Some(inode))
                || expected
                    .admission_inode
                    .is_some_and(|inode| current.admission_inode != Some(inode))
            {
                bail!("accepted account admission authority changed");
            }
        }
        Ok(current)
    }

    pub(super) fn validate(&self, config: &Config) -> Result<()> {
        if self.1 != lock_path(config, "admission")? {
            bail!("account admission guard belongs to another account");
        }
        self.validated_binding()?.check_context(config)
    }
}
impl Drop for AccountAdmissionGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

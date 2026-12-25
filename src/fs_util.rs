//! Shared bounded, symlink-safe regular-file and atomic-write primitives.
use aws_lc_rs::digest::{Context as AwsSha256Context, SHA256 as AWS_SHA256};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::ops::Deref;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

/// Fixed 32-byte SHA-256 digest backed by `aws-lc-rs`, with lowercase hex formatting
/// and slice deref so callers share one unified cryptographic backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sha256Digest([u8; 32]);

impl Deref for Sha256Digest {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8]> for Sha256Digest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Sha256Digest> for [u8; 32] {
    fn from(digest: Sha256Digest) -> Self {
        digest.0
    }
}

impl fmt::LowerHex for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Incremental SHA-256 hasher unified on `aws-lc-rs::digest::SHA256`.
#[derive(Clone)]
pub struct Sha256(AwsSha256Context);

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self(AwsSha256Context::new(&AWS_SHA256))
    }

    pub fn update(&mut self, data: impl AsRef<[u8]>) {
        self.0.update(data.as_ref());
    }

    pub fn finalize(self) -> Sha256Digest {
        let out = self.0.finish();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(out.as_ref());
        Sha256Digest(bytes)
    }

    pub fn digest(data: impl AsRef<[u8]>) -> Sha256Digest {
        let out = aws_lc_rs::digest::digest(&AWS_SHA256, data.as_ref());
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(out.as_ref());
        Sha256Digest(bytes)
    }
}

/// Lowercase hexadecimal SHA-256 digest of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// True iff `value` is exactly `length` lowercase ASCII hexadecimal digits (`0-9`, `a-f`).
pub(crate) fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Current wall-clock time as non-negative Unix seconds, clamped to `i64::MAX`.
pub(crate) fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(i64::MAX as u64) as i64
}

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Best-effort volatile scrub of sensitive bytes in memory via `zeroize`.
pub(crate) fn wipe_bytes(bytes: &mut [u8]) {
    bytes.zeroize();
}

/// Owned sensitive byte buffer that scrubs its storage on drop via `zeroize`.
pub struct ScrubBytes(pub Vec<u8>);

impl ScrubBytes {
    pub fn with_capacity(capacity: usize) -> Self {
        Self(Vec::with_capacity(capacity))
    }
}

impl std::ops::Deref for ScrubBytes {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ScrubBytes {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl AsRef<[u8]> for ScrubBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ScrubBytes {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RegularReadError {
    NotFound,
    UnsafeFile,
    ReservedTarget,
    TooLarge,
    Io,
}

/// Derive the optional strict companion origin-fallback policy path (`<config>.origins.toml`).
pub fn origins_companion_path(config_path: &Path) -> PathBuf {
    let mut name = config_path.as_os_str().to_os_string();
    name.push(".origins.toml");
    PathBuf::from(name)
}

/// Reserved configuration, credential, and durable-state boundaries checked
/// both by path/parent identity and against an opened file descriptor's inode.
pub(crate) struct ReservedContext<'a> {
    pub(crate) config_path: &'a Path,
    pub(crate) credential_file: &'a Path,
    pub(crate) state_dir: &'a Path,
}

fn map_open_error(error: io::Error) -> RegularReadError {
    if error.kind() == io::ErrorKind::NotFound {
        return RegularReadError::NotFound;
    }
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ELOOP) {
        return RegularReadError::UnsafeFile;
    }
    if error.kind() == io::ErrorKind::InvalidInput {
        return RegularReadError::UnsafeFile;
    }
    RegularReadError::Io
}

fn bounded_read_capacity(
    metadata: &fs::Metadata,
    max_bytes: usize,
) -> Result<usize, RegularReadError> {
    let len = usize::try_from(metadata.len()).map_err(|_| RegularReadError::TooLarge)?;
    if len > max_bytes {
        return Err(RegularReadError::TooLarge);
    }
    Ok(len.saturating_add(1))
}

fn read_bounded_file(
    file: File,
    metadata: &fs::Metadata,
    max_bytes: usize,
) -> Result<Vec<u8>, RegularReadError> {
    let mut bytes = Vec::with_capacity(bounded_read_capacity(metadata, max_bytes)?);
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| RegularReadError::Io)?;
    if bytes.len() > max_bytes {
        wipe_bytes(&mut bytes);
        return Err(RegularReadError::TooLarge);
    }
    Ok(bytes)
}

/// Open and read a regular file without following a final symlink or blocking on FIFOs.
/// Verifies ownership, single hardlink, regular file type, optional 0600 privacy, and size bound.
pub fn read_bounded_regular(
    path: &Path,
    max_bytes: usize,
    require_private: bool,
) -> Result<Vec<u8>, RegularReadError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => validate_regular_metadata(&metadata, require_private)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(RegularReadError::NotFound);
        }
        Err(_) => return Err(RegularReadError::Io),
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(map_open_error)?;
    let metadata = file.metadata().map_err(|_| RegularReadError::Io)?;
    validate_regular_metadata(&metadata, require_private)?;
    read_bounded_file(file, &metadata, max_bytes)
}

/// Open a regular file through a pinned parent directory descriptor (`openat` +
/// `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` on Unix) and verify the **opened descriptor's**
/// `(dev, ino)` against `reserved` BEFORE reading any bytes, closing TOCTOU races on
/// writable intermediate directories.
pub(crate) fn read_bounded_regular_checked(
    path: &Path,
    max_bytes: usize,
    require_private: bool,
    reserved: &ReservedContext<'_>,
) -> Result<Vec<u8>, RegularReadError> {
    if is_reserved_target(
        reserved.config_path,
        reserved.credential_file,
        reserved.state_dir,
        path,
    ) {
        return Err(RegularReadError::ReservedTarget);
    }
    #[cfg(unix)]
    let file = {
        use std::os::fd::AsFd;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = path.file_name().ok_or(RegularReadError::UnsafeFile)?;
        let dir_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(parent)
            .map_err(map_open_error)?;
        let dir_meta = dir_file.metadata().map_err(|_| RegularReadError::Io)?;
        let dir_id = (dir_meta.dev(), dir_meta.ino());
        if dir_fd_is_reserved_system_namespace(dir_file.as_fd(), name) {
            return Err(RegularReadError::ReservedTarget);
        }
        let resolved_state = canonicalize_existing_prefix(reserved.state_dir)
            .ok_or(RegularReadError::ReservedTarget)?;
        if let Some(state_id) = reserved_state_identity(reserved.state_dir, &resolved_state)
            && dir_fd_is_inside_state(dir_file.as_fd(), dir_id, state_id).unwrap_or(true)
        {
            return Err(RegularReadError::ReservedTarget);
        }
        crate::os::files::openat_nofollow_rdonly(&dir_file, name, true).map_err(map_open_error)?
    };
    #[cfg(not(unix))]
    let file = {
        let mut options = OpenOptions::new();
        options.read(true);
        options.open(path).map_err(map_open_error)?
    };

    let metadata = file.metadata().map_err(|_| RegularReadError::Io)?;
    validate_regular_metadata(&metadata, require_private)?;
    #[cfg(unix)]
    if opened_fd_is_reserved(&metadata, reserved) {
        return Err(RegularReadError::ReservedTarget);
    }
    read_bounded_file(file, &metadata, max_bytes)
}

pub(crate) fn read_bounded_regular_scrubbed(
    path: &Path,
    max_bytes: usize,
    require_private: bool,
) -> Result<ScrubBytes, RegularReadError> {
    if is_reserved_system_namespace(path) {
        return Err(RegularReadError::ReservedTarget);
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) => validate_regular_metadata(&metadata, require_private)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(RegularReadError::NotFound);
        }
        Err(_) => return Err(RegularReadError::Io),
    }
    #[cfg(unix)]
    let file = {
        use std::os::fd::AsFd;
        use std::os::unix::fs::OpenOptionsExt;

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = path.file_name().ok_or(RegularReadError::UnsafeFile)?;
        let dir_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(parent)
            .map_err(map_open_error)?;
        if dir_fd_is_reserved_system_namespace(dir_file.as_fd(), name) {
            return Err(RegularReadError::ReservedTarget);
        }
        crate::os::files::openat_nofollow_rdonly(&dir_file, name, true).map_err(map_open_error)?
    };
    #[cfg(not(unix))]
    let file = {
        let mut options = OpenOptions::new();
        options.read(true);
        options.open(path).map_err(map_open_error)?
    };
    let metadata = file.metadata().map_err(|_| RegularReadError::Io)?;
    validate_regular_metadata(&metadata, require_private)?;
    #[cfg(unix)]
    if opened_fd_is_reserved_system_namespace(&metadata) {
        return Err(RegularReadError::ReservedTarget);
    }
    let capacity = bounded_read_capacity(&metadata, max_bytes)?;
    read_scrubbed(file, max_bytes, capacity, &mut [0; 256])
}

fn read_scrubbed(
    reader: impl Read,
    max_bytes: usize,
    capacity: usize,
    chunk: &mut [u8; 256],
) -> Result<ScrubBytes, RegularReadError> {
    let mut buf = ScrubBytes::with_capacity(capacity);
    let mut limited = reader.take((max_bytes as u64).saturating_add(1));
    loop {
        let n = match limited.read(chunk) {
            Ok(0) => return Ok(buf),
            Ok(n) => n,
            Err(_) => {
                wipe_bytes(chunk);
                return Err(RegularReadError::Io);
            }
        };
        if n > max_bytes - buf.0.len() {
            wipe_bytes(&mut chunk[..n]);
            return Err(RegularReadError::TooLarge);
        }
        let needed = buf.0.len() + n;
        if needed > buf.0.capacity() {
            let mut grown = ScrubBytes::with_capacity(needed.saturating_mul(2).min(max_bytes));
            grown.0.extend_from_slice(&buf);
            buf = grown;
        }
        buf.0.extend_from_slice(&chunk[..n]);
        wipe_bytes(&mut chunk[..n]);
    }
}

/// Read a bounded, non-private shared regular file (such as a system-installed
/// read-only network profile that may be root-owned or symlinked, e.g. in `/etc` or Nix).
/// Still uses `O_NONBLOCK | O_CLOEXEC`, verifies regular file type, and enforces `max_bytes`.
pub(crate) fn read_bounded_shared(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, RegularReadError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(map_open_error)?;
    let metadata = file.metadata().map_err(|_| RegularReadError::Io)?;
    if !metadata.is_file() {
        return Err(RegularReadError::UnsafeFile);
    }
    read_bounded_file(file, &metadata, max_bytes)
}

pub(crate) fn validate_regular_metadata(
    metadata: &fs::Metadata,
    require_private: bool,
) -> Result<(), RegularReadError> {
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(RegularReadError::UnsafeFile);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != crate::os::account::euid()
            || metadata.nlink() != 1
            || (require_private && metadata.mode() & 0o077 != 0)
        {
            return Err(RegularReadError::UnsafeFile);
        }
    }
    Ok(())
}

pub(crate) fn sync_directory(path: &Path) -> io::Result<()> {
    let dir = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC);
    }
    options.open(dir)?.sync_all()
}

#[cfg(any(test, not(unix)))]
struct TempGuard(PathBuf);
#[cfg(any(test, not(unix)))]
impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Atomically write a private 0600 file with fsync and parent-directory fsync.
#[cfg(any(test, not(unix)))]
pub(crate) fn atomic_write(path: &Path, bytes: &[u8], prefix: &str) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (guard, mut file) = loop {
        let serial = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let name = parent.join(format!(".{prefix}-{}-{serial}.tmp", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        match options.open(&name) {
            Ok(file) => break (TempGuard(name), file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    };
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&guard.0, path)?;
    sync_directory(parent)?;
    Ok(())
}

/// Atomically write a private 0600 file inside an already-pinned parent directory
/// descriptor (`openat` + `renameat` + `fsync` on Unix) so publication cannot race
/// intermediate directory renames.
#[cfg(unix)]
pub(crate) fn atomic_write_in_dir(
    dir_file: &File,
    file_name: &std::ffi::OsStr,
    bytes: &[u8],
    prefix: &str,
) -> io::Result<()> {
    use std::os::fd::AsFd;

    if dir_fd_is_reserved_system_namespace(dir_file.as_fd(), file_name) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "reserved system namespace",
        ));
    }
    atomic_write_authorized_system_in_dir(dir_file, file_name, bytes, prefix)
}

/// Authorized atomic writer for reserved control records owned by internal subsystems
/// (such as `~/.local/share/agmi-profiles/.active-target.json` and `.switch-state.json`).
#[cfg(unix)]
pub(crate) fn atomic_write_authorized_system_in_dir(
    dir_file: &File,
    file_name: &std::ffi::OsStr,
    bytes: &[u8],
    prefix: &str,
) -> io::Result<()> {
    use std::ffi::OsStr;
    let (tmp_name, mut file) = loop {
        let serial = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{prefix}-{}-{serial}.tmp", std::process::id());
        match crate::os::files::openat_create_new(dir_file, OsStr::new(&tmp_name), 0o600, false) {
            Ok(file) => break (tmp_name, file),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    };
    struct UnlinkAt<'a> {
        dir: &'a File,
        name: &'a str,
        armed: bool,
    }
    impl Drop for UnlinkAt<'_> {
        fn drop(&mut self) {
            if self.armed {
                let _ = crate::os::files::unlink_in_dir(self.dir, OsStr::new(self.name), false);
            }
        }
    }
    let mut guard = UnlinkAt {
        dir: dir_file,
        name: &tmp_name,
        armed: true,
    };
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    crate::os::files::rename_in_dir(dir_file, OsStr::new(&tmp_name), file_name)?;
    guard.armed = false;
    dir_file.sync_all()?;
    Ok(())
}

/// Live handle to a newly published private file, retaining its open descriptor so the
/// kernel cannot recycle its `(dev, ino)` across subsequent operations in the same batch.
#[cfg(unix)]
pub(crate) struct PublishedFile {
    file: File,
    identity: (u64, u64),
}

#[cfg(unix)]
impl PublishedFile {
    /// Query the live kernel `(dev, ino)` directly from the retained open descriptor and
    /// confirm it still matches creation identity.
    pub(crate) fn live_identity(&self) -> io::Result<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        let meta = self.file.metadata()?;
        let live = (meta.dev(), meta.ino());
        if live != self.identity {
            return Err(io::Error::other("retained published file identity changed"));
        }
        Ok(live)
    }
}

/// Typed outcome of `atomic_write_new_in_dir`, distinguishing failure before/during atomic
/// rename (`NotCreated` — destination entry was NOT created) from a post-rename parent
/// directory `fsync` error (`DirSyncFailed` — file IS installed, durability unconfirmed).
#[cfg(unix)]
pub(crate) enum AtomicWriteNewError {
    NotCreated(io::Error),
    DirSyncFailed {
        published: PublishedFile,
        source: io::Error,
    },
}

#[cfg(unix)]
impl std::fmt::Display for AtomicWriteNewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotCreated(err) => write!(f, "{err}"),
            Self::DirSyncFailed { source, .. } => {
                write!(
                    f,
                    "file installed but parent directory sync failed: {source}"
                )
            }
        }
    }
}

/// Atomically publish a new private 0600 file inside an already-pinned parent
/// directory descriptor WITHOUT replacing any existing entry and WITHOUT creating
/// a `nlink == 2` hardlink crash window (`renameat2(RENAME_NOREPLACE)` on Linux,
/// `renameatx_np(RENAME_EXCL)` on macOS). Retains and returns the created file
/// descriptor (`PublishedFile`) so callers can verify exact kernel object identity
/// without any unlink+inode-reuse window.
#[cfg(unix)]
pub(crate) fn atomic_write_new_in_dir(
    dir_file: &File,
    file_name: &std::ffi::OsStr,
    bytes: &[u8],
    prefix: &str,
) -> Result<PublishedFile, AtomicWriteNewError> {
    use std::ffi::OsStr;
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;

    if dir_fd_is_reserved_system_namespace(dir_file.as_fd(), file_name) {
        return Err(AtomicWriteNewError::NotCreated(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "reserved system namespace",
        )));
    }
    let (tmp_name, mut file) = loop {
        let serial = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{prefix}-{}-{serial}.tmp", std::process::id());
        match crate::os::files::openat_create_new(dir_file, OsStr::new(&tmp_name), 0o600, false) {
            Ok(file) => break (tmp_name, file),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(AtomicWriteNewError::NotCreated(err)),
        }
    };
    struct UnlinkAt<'a> {
        dir: &'a File,
        name: &'a str,
        armed: bool,
    }
    impl Drop for UnlinkAt<'_> {
        fn drop(&mut self) {
            if self.armed {
                let _ = crate::os::files::unlink_in_dir(self.dir, OsStr::new(self.name), false);
            }
        }
    }
    let mut guard = UnlinkAt {
        dir: dir_file,
        name: &tmp_name,
        armed: true,
    };
    file.write_all(bytes)
        .map_err(AtomicWriteNewError::NotCreated)?;
    file.sync_all().map_err(AtomicWriteNewError::NotCreated)?;
    let created_meta = file.metadata().map_err(AtomicWriteNewError::NotCreated)?;
    let created_identity = (created_meta.dev(), created_meta.ino());
    crate::os::files::rename_noreplace_in_dir(dir_file, OsStr::new(&tmp_name), file_name)
        .map_err(AtomicWriteNewError::NotCreated)?;
    guard.armed = false;
    let published = PublishedFile {
        file,
        identity: created_identity,
    };
    if let Err(source) = dir_file.sync_all() {
        return Err(AtomicWriteNewError::DirSyncFailed { published, source });
    }
    Ok(published)
}

/// Atomically publish a new private 0600 file WITHOUT replacing any existing file.
/// Fails with `ErrorKind::AlreadyExists` if `path` already exists (including symlinks).
#[cfg(any(test, not(unix)))]
pub(crate) fn atomic_write_new(path: &Path, bytes: &[u8], prefix: &str) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing filename"))?;
        let dir_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(parent)?;
        atomic_write_new_in_dir(&dir_file, file_name, bytes, prefix).map_err(|err| match err {
            AtomicWriteNewError::NotCreated(e) => e,
            AtomicWriteNewError::DirSyncFailed { source, .. } => source,
        })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let (guard, mut file) = loop {
            let serial = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let name = parent.join(format!(".{prefix}-{}-{serial}.tmp", std::process::id()));
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            match options.open(&name) {
                Ok(file) => break (TempGuard(name), file),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        };
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::hard_link(&guard.0, path)?;
        drop(guard);
        sync_directory(parent)?;
        Ok(())
    }
}

#[cfg(unix)]
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).ok().map(|meta| (meta.dev(), meta.ino()))
}

#[cfg(unix)]
fn reserved_state_identity(state_dir: &Path, resolved: &Path) -> Option<(u64, u64)> {
    file_identity(state_dir).or_else(|| file_identity(resolved))
}

#[cfg(unix)]
fn path_ancestors_match_id(path: &Path, resolved: &Path, state_id: (u64, u64)) -> bool {
    for base in [path, resolved] {
        for ancestor in base.ancestors() {
            if ancestor.as_os_str().is_empty() {
                break;
            }
            if file_identity(ancestor) == Some(state_id) {
                return true;
            }
        }
    }
    false
}

/// Walk parent directory descriptors via `openat(cur_fd, "..")` up to filesystem root
/// without re-resolving pathnames. Returns `Ok(true)` if `dir_fd` equals `state_id`
/// or has `state_id` as any ancestor directory.
#[cfg(unix)]
fn dir_fd_is_inside_state(
    dir_fd: std::os::fd::BorrowedFd<'_>,
    dir_id: (u64, u64),
    state_id: (u64, u64),
) -> io::Result<bool> {
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;
    if dir_id == state_id {
        return Ok(true);
    }
    let mut cur_id = dir_id;
    let mut owned: Option<File> = None;
    for _ in 0..256 {
        let cur = owned.as_ref().map_or(dir_fd, File::as_fd);
        let next_file = crate::os::files::openat_parent_dir(cur)?;
        let meta = next_file.metadata()?;
        let next_id = (meta.dev(), meta.ino());
        if next_id == state_id {
            return Ok(true);
        }
        if next_id == cur_id {
            return Ok(false);
        }
        cur_id = next_id;
        owned = Some(next_file);
    }
    drop(owned);
    Ok(true)
}

fn is_registration_artifact_name(name: &std::ffi::OsStr) -> bool {
    let lower = name.to_string_lossy().to_ascii_lowercase();
    lower == "registration.json"
        || (lower.starts_with("registration-")
            && (lower.ends_with(".capture.json")
                || lower.ends_with(".intent.json")
                || lower.ends_with(".pending-capture")))
}

#[cfg(unix)]
fn config_dir_registration_ids(config_path: &Path, resolved: &Path) -> Vec<(u64, u64)> {
    let Some(parent) = resolved
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| config_path.parent().filter(|p| !p.as_os_str().is_empty()))
    else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut ids = Vec::new();
    for entry in entries.flatten() {
        if is_registration_artifact_name(&entry.file_name())
            && let Some(id) = file_identity(&entry.path())
        {
            ids.push(id);
        }
    }
    ids
}

#[cfg(unix)]
fn target_is_registration_artifact(resolved_config: &Path, resolved_target: &Path) -> bool {
    let Some(name) = resolved_target.file_name() else {
        return false;
    };
    if !is_registration_artifact_name(name) {
        return false;
    }
    let cfg_parent = resolved_config
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tgt_parent = resolved_target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match (file_identity(cfg_parent), file_identity(tgt_parent)) {
        (Some(a), Some(b)) => a == b,
        _ => cfg_parent == tgt_parent,
    }
}

fn is_installer_temp_name(name: &std::ffi::OsStr) -> bool {
    let lower = name.to_string_lossy().to_ascii_lowercase();
    lower.starts_with(".agmi-link.")
        || lower.starts_with(".agmi-owned-")
        || lower.starts_with(".stage.")
}

fn is_profile_control_name(name: &std::ffi::OsStr) -> bool {
    let lower = name.to_string_lossy().to_ascii_lowercase();
    lower.starts_with('.')
        && (lower.starts_with(".active-target.json")
            || lower.starts_with(".switch-state.json")
            || lower.starts_with(".profile-switch.json")
            || lower.starts_with(".switch.lock")
            || lower.starts_with(".namespace.lock")
            || lower.starts_with(".staging-"))
}

fn reserved_system_roots() -> Option<Vec<PathBuf>> {
    #[cfg(unix)]
    let home = crate::store::account_home().ok()?;
    #[cfg(not(unix))]
    let home = dirs::home_dir()?;
    Some(vec![
        home.join(".agmi-account-locks"),
        home.join(".local/share/agmi/releases"),
    ])
}

type SiblingNamePredicate = fn(&std::ffi::OsStr) -> bool;

fn reserved_sibling_rules() -> Option<Vec<(PathBuf, SiblingNamePredicate)>> {
    #[cfg(unix)]
    let home = crate::store::account_home().ok()?;
    #[cfg(not(unix))]
    let home = dirs::home_dir()?;
    let mut rules: Vec<(PathBuf, SiblingNamePredicate)> = vec![
        (home.join(".local/bin"), is_installer_temp_name),
        (home.join(".config/systemd/user"), is_installer_temp_name),
        (
            home.join(".local/share/agmi-profiles"),
            is_profile_control_name,
        ),
    ];
    if let Some(env_home) = dirs::home_dir()
        && env_home != home
    {
        rules.push((
            env_home.join(".local/share/agmi-profiles"),
            is_profile_control_name,
        ));
    }
    Some(rules)
}

#[cfg(unix)]
fn directory_contains_id(dir: &Path, opened_id: (u64, u64)) -> bool {
    file_identity(dir) == Some(opened_id)
        || directory_contains_matching_id(dir, opened_id, |_| true)
}

#[cfg(unix)]
fn directory_contains_matching_id(
    dir: &Path,
    opened_id: (u64, u64),
    predicate: fn(&std::ffi::OsStr) -> bool,
) -> bool {
    use std::os::unix::fs::DirEntryExt;
    let Ok(entries) = fs::read_dir(dir) else {
        return true;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return true;
        };
        if entry.ino() == opened_id.1
            && predicate(&entry.file_name())
            && file_identity(&entry.path()).is_none_or(|id| id == opened_id)
        {
            return true;
        }
    }
    false
}

#[cfg(unix)]
pub(crate) fn dir_fd_is_reserved_system_namespace(
    dir_fd: std::os::fd::BorrowedFd<'_>,
    file_name: &std::ffi::OsStr,
) -> bool {
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;

    let Ok(dir_id) = crate::os::files::fstat_identity(dir_fd) else {
        return true;
    };
    let Some(roots) = reserved_system_roots() else {
        return true;
    };
    let Some(sibling_rules) = reserved_sibling_rules() else {
        return true;
    };
    let mut root_ids = Vec::with_capacity(roots.len());
    for root in &roots {
        let Some(resolved_root) = canonicalize_existing_prefix(root) else {
            return true;
        };
        if let Some(rid) = file_identity(root).or_else(|| file_identity(&resolved_root)) {
            if dir_id == rid {
                return true;
            }
            root_ids.push(rid);
        }
        if let (Some(root_parent), Some(root_name)) =
            (resolved_root.parent(), resolved_root.file_name())
            && file_identity(root_parent) == Some(dir_id)
            && file_name
                .to_string_lossy()
                .eq_ignore_ascii_case(&root_name.to_string_lossy())
        {
            return true;
        }
    }
    let mut sib_ids = Vec::with_capacity(sibling_rules.len());
    for (parent_dir, predicate) in &sibling_rules {
        let Some(resolved_dir) = canonicalize_existing_prefix(parent_dir) else {
            return true;
        };
        if let Some(sib_id) = file_identity(parent_dir).or_else(|| file_identity(&resolved_dir)) {
            if dir_id == sib_id && predicate(file_name) {
                return true;
            }
            sib_ids.push((resolved_dir, sib_id, *predicate));
        }
    }
    if root_ids.is_empty() && sib_ids.is_empty() {
        return false;
    }
    let mut cur_id = dir_id;
    let mut owned: Option<File> = None;
    for _ in 0..256 {
        let cur = owned.as_ref().map_or(dir_fd, File::as_fd);
        let Ok(next_file) = crate::os::files::openat_parent_dir(cur) else {
            return true;
        };
        let Ok(meta) = next_file.metadata() else {
            return true;
        };
        let next_id = (meta.dev(), meta.ino());
        if root_ids.contains(&next_id) {
            return true;
        }
        for (resolved_dir, sib_id, predicate) in &sib_ids {
            if next_id == *sib_id
                && directory_contains_matching_id(resolved_dir, cur_id, *predicate)
            {
                return true;
            }
        }
        if next_id == cur_id {
            return false;
        }
        cur_id = next_id;
        owned = Some(next_file);
    }
    drop(owned);
    true
}

#[cfg(unix)]
pub(crate) fn opened_fd_is_reserved_system_namespace(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    let opened_id = (metadata.dev(), metadata.ino());
    let Some(roots) = reserved_system_roots() else {
        return true;
    };
    let hardlinked = !metadata.is_dir() && metadata.nlink() > 1;
    for root in &roots {
        let Some(resolved_root) = canonicalize_existing_prefix(root) else {
            return true;
        };
        let root_id = file_identity(root).or_else(|| file_identity(&resolved_root));
        if root_id == Some(opened_id) {
            return true;
        }
        if hardlinked
            && root_id.is_some_and(|(dev, _)| dev == metadata.dev())
            && directory_contains_id(&resolved_root, opened_id)
        {
            return true;
        }
    }
    if !hardlinked {
        return false;
    }
    let Some(sibling_rules) = reserved_sibling_rules() else {
        return true;
    };
    for (parent_dir, predicate) in &sibling_rules {
        let Some(resolved_dir) = canonicalize_existing_prefix(parent_dir) else {
            return true;
        };
        let dir_id = file_identity(parent_dir).or_else(|| file_identity(&resolved_dir));
        if dir_id.is_some_and(|(dev, _)| dev == metadata.dev())
            && directory_contains_matching_id(&resolved_dir, opened_id, *predicate)
        {
            return true;
        }
    }
    false
}

fn path_targets_reserved_sibling(
    target: &Path,
    resolved_target: &Path,
    parent_dir: &Path,
    predicate: SiblingNamePredicate,
) -> bool {
    let Some(resolved_dir) = canonicalize_existing_prefix(parent_dir) else {
        return true;
    };
    if let Ok(rel) = resolved_target.strip_prefix(&resolved_dir)
        && let Some(Component::Normal(first)) = rel.components().next()
        && predicate(first)
    {
        return true;
    }
    #[cfg(unix)]
    {
        if let Some(dir_id) = file_identity(parent_dir).or_else(|| file_identity(&resolved_dir)) {
            for base in [target, resolved_target] {
                for ancestor in base.ancestors() {
                    if let (Some(parent), Some(name)) = (ancestor.parent(), ancestor.file_name())
                        && predicate(name)
                        && file_identity(parent) == Some(dir_id)
                    {
                        return true;
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = target;
    false
}

pub fn is_reserved_system_namespace(target: &Path) -> bool {
    let Some(roots) = reserved_system_roots() else {
        return true;
    };
    let Some(sibling_rules) = reserved_sibling_rules() else {
        return true;
    };
    let Some(resolved_target) = canonicalize_existing_prefix(target) else {
        return true;
    };
    for root in &roots {
        let Some(resolved_root) = canonicalize_existing_prefix(root) else {
            return true;
        };
        if resolved_target == resolved_root || resolved_target.starts_with(&resolved_root) {
            return true;
        }
        #[cfg(unix)]
        {
            if same_parent_case_insensitive_name(&resolved_target, &resolved_root) {
                return true;
            }
            let root_id = file_identity(root).or_else(|| file_identity(&resolved_root));
            if let Some(rid) = root_id
                && path_ancestors_match_id(target, &resolved_target, rid)
            {
                return true;
            }
        }
    }
    for (parent_dir, predicate) in &sibling_rules {
        if path_targets_reserved_sibling(target, &resolved_target, parent_dir, *predicate) {
            return true;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let existing_metas = [
            fs::metadata(target).ok(),
            fs::metadata(&resolved_target).ok(),
            fs::symlink_metadata(target).ok(),
        ];
        let mut checked = [(0u64, 0u64); 3];
        let mut checked_len = 0usize;
        for meta in existing_metas.into_iter().flatten() {
            let tid = (meta.dev(), meta.ino());
            if checked[..checked_len].contains(&tid) {
                continue;
            }
            checked[checked_len] = tid;
            checked_len += 1;
            if opened_fd_is_reserved_system_namespace(&meta) {
                return true;
            }
        }
    }
    false
}

#[cfg(unix)]
fn opened_fd_is_reserved(metadata: &fs::Metadata, reserved: &ReservedContext<'_>) -> bool {
    use std::os::unix::fs::MetadataExt;
    let opened_id = (metadata.dev(), metadata.ino());
    let Some(resolved_config) = canonicalize_existing_prefix(reserved.config_path) else {
        return true;
    };
    let config_id = file_identity(reserved.config_path).or_else(|| file_identity(&resolved_config));
    if config_id == Some(opened_id) {
        return true;
    }
    let companion = origins_companion_path(reserved.config_path);
    let Some(resolved_companion) = canonicalize_existing_prefix(&companion) else {
        return true;
    };
    let companion_id = file_identity(&companion).or_else(|| file_identity(&resolved_companion));
    if companion_id == Some(opened_id) {
        return true;
    }
    if !reserved.credential_file.as_os_str().is_empty() {
        let Some(resolved_cred) = canonicalize_existing_prefix(reserved.credential_file) else {
            return true;
        };
        let cred_id =
            file_identity(reserved.credential_file).or_else(|| file_identity(&resolved_cred));
        if cred_id == Some(opened_id) {
            return true;
        }
    }
    let Some(resolved_state) = canonicalize_existing_prefix(reserved.state_dir) else {
        return true;
    };
    if reserved_state_identity(reserved.state_dir, &resolved_state) == Some(opened_id) {
        return true;
    }
    if config_dir_registration_ids(reserved.config_path, &resolved_config).contains(&opened_id) {
        return true;
    }
    opened_fd_is_reserved_system_namespace(metadata)
}

#[cfg(unix)]
fn same_parent_case_insensitive_name(a: &Path, b: &Path) -> bool {
    let (Some(name_a), Some(name_b)) = (a.file_name(), b.file_name()) else {
        return false;
    };
    if !name_a
        .to_string_lossy()
        .eq_ignore_ascii_case(&name_b.to_string_lossy())
    {
        return false;
    }
    let parent_a = a
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_b = b
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match (file_identity(parent_a), file_identity(parent_b)) {
        (Some(id_a), Some(id_b)) => id_a == id_b,
        _ => parent_a == parent_b,
    }
}

/// Shared reserved-target policy for guidance, rubric, and simulation output paths.
/// Rejects `config_path`, `credential_file`, and anything inside `state_dir` using BOTH
/// canonical path comparison AND OS file/directory identity (`dev`, `ino`), protecting
/// against symlinks, hardlinks, and case-insensitive volumes (including absent names).
pub(crate) fn is_reserved_target(
    config_path: &Path,
    credential_file: &Path,
    state_dir: &Path,
    target: &Path,
) -> bool {
    let Some(resolved_target) = canonicalize_existing_prefix(target) else {
        return true;
    };
    let Some(resolved_config) = canonicalize_existing_prefix(config_path) else {
        return true;
    };
    let companion = origins_companion_path(config_path);
    let Some(resolved_companion) = canonicalize_existing_prefix(&companion) else {
        return true;
    };
    let Some(resolved_state) = canonicalize_existing_prefix(state_dir) else {
        return true;
    };
    let resolved_cred = if credential_file.as_os_str().is_empty() {
        None
    } else {
        let Some(path) = canonicalize_existing_prefix(credential_file) else {
            return true;
        };
        Some(fs::canonicalize(credential_file).unwrap_or(path))
    };
    if resolved_target == resolved_config
        || resolved_target == resolved_companion
        || resolved_cred.as_ref() == Some(&resolved_target)
        || resolved_target.starts_with(&resolved_state)
    {
        return true;
    }
    #[cfg(unix)]
    {
        let config_id = file_identity(config_path).or_else(|| file_identity(&resolved_config));
        let companion_id = file_identity(&companion).or_else(|| file_identity(&resolved_companion));
        let cred_id = (!credential_file.as_os_str().is_empty()).then(|| {
            file_identity(credential_file)
                .or_else(|| resolved_cred.as_deref().and_then(file_identity))
        });
        let cred_id = cred_id.flatten();
        let state_id = reserved_state_identity(state_dir, &resolved_state);

        let target_ids = [
            file_identity(target),
            file_identity(&resolved_target),
            fs::symlink_metadata(target).ok().map(|meta| {
                use std::os::unix::fs::MetadataExt;
                (meta.dev(), meta.ino())
            }),
        ];
        let reg_ids = config_dir_registration_ids(config_path, &resolved_config);
        for tid in target_ids.into_iter().flatten() {
            if config_id == Some(tid)
                || companion_id == Some(tid)
                || cred_id == Some(tid)
                || state_id == Some(tid)
                || reg_ids.contains(&tid)
            {
                return true;
            }
        }
        // Reserve absent config/credential/registration names relative to their actual parent
        // directory so case-insensitive aliases cannot occupy a missing protected path.
        if same_parent_case_insensitive_name(&resolved_target, &resolved_config)
            || same_parent_case_insensitive_name(&resolved_target, &resolved_companion)
            || resolved_cred
                .as_deref()
                .is_some_and(|cred| same_parent_case_insensitive_name(&resolved_target, cred))
            || target_is_registration_artifact(&resolved_config, &resolved_target)
        {
            return true;
        }
        // Walk ancestors of both raw and resolved target paths so non-existent children
        // under case-folded or hardlinked aliases of `state_dir` are also rejected.
        if let Some(sid) = state_id
            && path_ancestors_match_id(target, &resolved_target, sid)
        {
            return true;
        }
    }
    is_reserved_system_namespace(target)
}

/// Companion-specific reserved-target policy for `<config>.origins.toml`.
/// Excludes the companion's own reservation (unlike `is_reserved_target`), while
/// rejecting reserved system namespaces, symlinks, `config_path`, `credential_file`,
/// `state_dir` (and any descendant), registration evidence, and all configured
/// guidance/rubric files via canonical paths, case-insensitive same-parent checks,
/// and OS `(dev, ino)` identity.
pub(crate) fn is_companion_target_reserved(
    config_path: &Path,
    credential_file: &Path,
    state_dir: &Path,
    guidance_paths: &[&Path],
    companion_path: &Path,
) -> bool {
    if is_reserved_system_namespace(companion_path) {
        return true;
    }
    if let Ok(meta) = fs::symlink_metadata(companion_path)
        && meta.file_type().is_symlink()
    {
        return true;
    }
    let Some(resolved_companion) = canonicalize_existing_prefix(companion_path) else {
        return true;
    };
    let Some(resolved_config) = canonicalize_existing_prefix(config_path) else {
        return true;
    };
    let Some(resolved_state) = canonicalize_existing_prefix(state_dir) else {
        return true;
    };
    if resolved_companion == resolved_config || resolved_companion.starts_with(&resolved_state) {
        return true;
    }
    let resolved_cred = if credential_file.as_os_str().is_empty() {
        None
    } else {
        let Some(path) = canonicalize_existing_prefix(credential_file) else {
            return true;
        };
        if path == resolved_companion {
            return true;
        }
        Some(fs::canonicalize(credential_file).unwrap_or(path))
    };
    if resolved_cred.as_ref() == Some(&resolved_companion) {
        return true;
    }
    let mut resolved_guidance = Vec::with_capacity(guidance_paths.len());
    for path in guidance_paths {
        let Some(prefix) = canonicalize_existing_prefix(path) else {
            return true;
        };
        if prefix == resolved_companion {
            return true;
        }
        let resolved = fs::canonicalize(path).unwrap_or(prefix);
        if resolved == resolved_companion {
            return true;
        }
        resolved_guidance.push(resolved);
    }
    if let Some(name) = resolved_companion.file_name()
        && is_registration_artifact_name(name)
        && resolved_companion.parent() == resolved_config.parent()
    {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let symlink_id = |path: &Path| {
            fs::symlink_metadata(path)
                .ok()
                .map(|meta| (meta.dev(), meta.ino()))
        };
        let companion_ids = [
            symlink_id(companion_path),
            file_identity(companion_path),
            file_identity(&resolved_companion),
        ];
        let config_ids = [
            symlink_id(config_path),
            file_identity(config_path),
            file_identity(&resolved_config),
        ];
        let cred_ids = if credential_file.as_os_str().is_empty() {
            [None, None, None]
        } else {
            [
                symlink_id(credential_file),
                file_identity(credential_file),
                resolved_cred.as_deref().and_then(file_identity),
            ]
        };
        let state_id = reserved_state_identity(state_dir, &resolved_state);
        let reg_ids = config_dir_registration_ids(config_path, &resolved_config);
        let mut guidance_ids = Vec::with_capacity(guidance_paths.len() * 3);
        for (raw, resolved) in guidance_paths.iter().zip(&resolved_guidance) {
            guidance_ids.extend(
                [symlink_id(raw), file_identity(raw), file_identity(resolved)]
                    .into_iter()
                    .flatten(),
            );
        }
        for cid in companion_ids.into_iter().flatten() {
            if config_ids.into_iter().flatten().any(|id| id == cid)
                || cred_ids.into_iter().flatten().any(|id| id == cid)
                || state_id == Some(cid)
                || reg_ids.contains(&cid)
                || guidance_ids.contains(&cid)
            {
                return true;
            }
        }
        if same_parent_case_insensitive_name(&resolved_companion, &resolved_config)
            || resolved_cred
                .as_deref()
                .is_some_and(|cred| same_parent_case_insensitive_name(&resolved_companion, cred))
            || resolved_guidance
                .iter()
                .any(|path| same_parent_case_insensitive_name(&resolved_companion, path))
            || target_is_registration_artifact(&resolved_config, &resolved_companion)
        {
            return true;
        }
        if let Some(sid) = state_id
            && path_ancestors_match_id(companion_path, &resolved_companion, sid)
        {
            return true;
        }
    }
    false
}

/// Resolve symlinks component-by-component before collapsing `..` (including missing tails),
/// anchoring relative paths to `current_dir()`. Prevents `/dir/symlink/../file` bypasses of
/// path-overlap checks and resolves platform aliases like macOS `/var` -> `/private/var`.
pub fn canonicalize_existing_prefix(path: &Path) -> Option<PathBuf> {
    fn walk(path: &Path, resolved: &mut PathBuf, links: &mut usize) -> Option<()> {
        for component in path.components() {
            match component {
                Component::RootDir => *resolved = PathBuf::from("/"),
                Component::CurDir => {}
                Component::ParentDir => {
                    resolved.pop();
                }
                Component::Normal(name) => {
                    resolved.push(name);
                    match fs::symlink_metadata(&resolved) {
                        Ok(metadata) if metadata.file_type().is_symlink() => {
                            if *links >= 40 {
                                return None;
                            }
                            *links += 1;
                            let target = fs::read_link(&resolved).ok()?;
                            resolved.pop();
                            walk(&target, resolved, links)?;
                        }
                        Ok(_) => {}
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                        Err(_) => return None,
                    }
                }
                Component::Prefix(prefix) => resolved.push(prefix.as_os_str()),
            }
        }
        Some(())
    }
    let mut resolved = PathBuf::new();
    let mut links = 0;
    if !path.is_absolute() {
        walk(&std::env::current_dir().ok()?, &mut resolved, &mut links)?;
    }
    walk(path, &mut resolved, &mut links)?;
    Some(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    #[test]
    fn read_bounded_regular_enforces_bounds_and_classifies_errors() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.txt");
        assert_eq!(
            read_bounded_regular(&missing, 64, false).unwrap_err(),
            RegularReadError::NotFound
        );

        let file = dir.path().join("regular.txt");
        fs::write(&file, b"hello").unwrap();
        assert_eq!(read_bounded_regular(&file, 64, false).unwrap(), b"hello");
        assert_eq!(
            read_bounded_regular(&file, usize::MAX, false).unwrap(),
            b"hello"
        );
        assert_eq!(
            read_bounded_regular(&file, 4, false).unwrap_err(),
            RegularReadError::TooLarge
        );

        #[cfg(unix)]
        {
            fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                read_bounded_regular(&file, 64, true).unwrap_err(),
                RegularReadError::UnsafeFile
            );
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(read_bounded_regular(&file, 64, true).unwrap(), b"hello");

            let link = dir.path().join("link.txt");
            symlink(&file, &link).unwrap();
            assert_eq!(
                read_bounded_regular(&link, 64, false).unwrap_err(),
                RegularReadError::UnsafeFile
            );
            // Shared profiles intentionally allow symlinks while enforcing bounds.
            assert_eq!(read_bounded_shared(&link, 64).unwrap(), b"hello");
            assert_eq!(
                read_bounded_shared(&link, 4).unwrap_err(),
                RegularReadError::TooLarge
            );

            let hard = dir.path().join("hard.txt");
            fs::hard_link(&file, &hard).unwrap();
            assert_eq!(
                read_bounded_regular(&file, 64, false).unwrap_err(),
                RegularReadError::UnsafeFile
            );
            fs::remove_file(&hard).unwrap();

            // Unreadable regular file (mode 0000) must report Io, not UnsafeFile.
            let unreadable = dir.path().join("unreadable.txt");
            fs::write(&unreadable, b"secret").unwrap();
            fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
            if crate::os::account::euid() != 0 {
                assert_eq!(
                    read_bounded_regular(&unreadable, 64, false).unwrap_err(),
                    RegularReadError::Io
                );
            }
            fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn sync_directory_requires_a_directory_and_follows_directory_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        let file_link = dir.path().join("file-link");
        let dir_link = dir.path().join("dir-link");
        fs::write(&file, b"data").unwrap();
        symlink(&file, &file_link).unwrap();
        symlink(dir.path(), &dir_link).unwrap();
        for path in [&file, &file_link] {
            assert_eq!(
                sync_directory(path).unwrap_err().raw_os_error(),
                Some(libc::ENOTDIR)
            );
        }
        sync_directory(&dir_link).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_loop_fails_closed_for_reserved_targets() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..41 {
            symlink(
                format!("link-{}", (i + 1) % 41),
                dir.path().join(format!("link-{i}")),
            )
            .unwrap();
        }
        let target = dir.path().join("link-0/report");
        let config = dir.path().join("config.toml");
        let cred = dir.path().join("credential");
        let state = dir.path().join("state");
        let companion = origins_companion_path(&config);
        assert_eq!(canonicalize_existing_prefix(&target), None);
        assert!(is_reserved_system_namespace(&target));
        assert!(is_reserved_target(&config, &cred, &state, &target));
        let report = dir.path().join("report");
        assert!(is_reserved_target(&config, &target, &state, &report));
        assert!(is_companion_target_reserved(
            &config,
            &cred,
            &state,
            &[&target],
            &companion
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_directory_fails_closed_for_hardlink_identity() {
        if crate::os::account::euid() == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let protected = dir.path().join("protected");
        fs::create_dir(&protected).unwrap();
        let file = dir.path().join("alias");
        fs::write(&file, b"data").unwrap();
        let id = file_identity(&file).unwrap();
        assert!(!directory_contains_id(&protected, id));
        fs::hard_link(&file, protected.join(".stage.test")).unwrap();
        fs::set_permissions(&protected, fs::Permissions::from_mode(0o100)).unwrap();
        let contained = directory_contains_id(&protected, id);
        let matching = directory_contains_matching_id(&protected, id, is_installer_temp_name);
        fs::set_permissions(&protected, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(contained);
        assert!(matching);
    }

    #[test]
    fn scrubbed_reads_wipe_scratch_on_io_error_and_growth() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        let write_only = File::create(&path).unwrap();
        let mut chunk = [0x5a; 256];
        assert!(matches!(
            read_scrubbed(write_only, 512, 1, &mut chunk),
            Err(RegularReadError::Io)
        ));
        assert_eq!(chunk, [0; 256]);
        let data = [0xa5; 300];
        let bytes = read_scrubbed(&data[..], data.len(), 1, &mut chunk).unwrap();
        assert_eq!(bytes.as_ref(), data);
        assert_eq!(chunk, [0; 256]);
        assert!(matches!(
            read_scrubbed(&data[..], data.len() - 1, 1, &mut chunk),
            Err(RegularReadError::TooLarge)
        ));
        assert_eq!(chunk, [0; 256]);
        fs::write(&path, data).unwrap();
        let bytes = read_bounded_regular_scrubbed(&path, usize::MAX, false).unwrap();
        assert_eq!(bytes.as_ref(), data);
    }

    #[test]
    fn canonicalize_existing_prefix_resolves_symlinks_before_parent_dir() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let sub = state.join("sub");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&outside).unwrap();
        #[cfg(unix)]
        {
            let link = outside.join("link");
            symlink(&sub, &link).unwrap();
            let resolved = canonicalize_existing_prefix(&link.join("../secret.md")).unwrap();
            let canon_state = fs::canonicalize(&state).unwrap();
            assert_eq!(resolved, canon_state.join("secret.md"));
            assert!(resolved.starts_with(&canon_state));
        }
    }

    #[test]
    fn atomic_write_sets_private_mode_and_wipe_clears_buffer() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("saved.toml");
        atomic_write(&target, b"key = 1\n", "test").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"key = 1\n");
        #[cfg(unix)]
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o600);

        let mut buf = b"pk_secret_value".to_vec();
        wipe_bytes(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));
    }

    #[test]
    fn atomic_write_new_never_replaces_and_reserved_target_matches_inode_identity() {
        let dir = tempfile::tempdir().unwrap();
        let report = dir.path().join("report.json");
        atomic_write_new(&report, b"first", "test").unwrap();
        assert_eq!(fs::read(&report).unwrap(), b"first");
        let err = atomic_write_new(&report, b"second", "test").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&report).unwrap(), b"first");

        let config = dir.path().join("config.toml");
        let cred = dir.path().join("credential.txt");
        let state = dir.path().join("state");
        fs::write(&config, "").unwrap();
        fs::write(&cred, "pk_secret").unwrap();
        fs::create_dir_all(&state).unwrap();

        assert!(is_reserved_target(&config, &cred, &state, &cred));
        assert!(is_reserved_target(
            &config,
            &cred,
            &state,
            &state.join("nested/file.json")
        ));
        #[cfg(unix)]
        {
            // Hardlink alias to credential has a different path string but identical (dev, ino).
            let hard = dir.path().join("innocent-looking.md");
            fs::hard_link(&cred, &hard).unwrap();
            assert!(is_reserved_target(&config, &cred, &state, &hard));

            // On case-insensitive volumes (e.g. macOS APFS), differently-cased aliases share
            // the same (dev, ino) and must also be rejected for both files and state_dir children.
            let upper_cred = dir.path().join("CREDENTIAL.TXT");
            if fs::metadata(&upper_cred).is_ok() {
                assert!(is_reserved_target(&config, &cred, &state, &upper_cred));
            }
            let upper_state = dir.path().join("STATE");
            if fs::metadata(&upper_state).is_ok() {
                assert!(is_reserved_target(
                    &config,
                    &cred,
                    &state,
                    &upper_state.join("future-report.json")
                ));
            }
            // Low #2: Absent credential name is reserved relative to its parent directory
            // even under a different casing on case-insensitive volumes.
            let absent_cred = dir.path().join("absent_key.txt");
            let absent_upper = dir.path().join("ABSENT_KEY.TXT");
            assert!(is_reserved_target(
                &config,
                &absent_cred,
                &state,
                &absent_upper
            ));

            // High #1: Checked open-fd reader refuses reserved credential before reading bytes.
            let ctx = ReservedContext {
                config_path: &config,
                credential_file: &cred,
                state_dir: &state,
            };
            assert_eq!(
                read_bounded_regular_checked(&cred, 4096, false, &ctx),
                Err(RegularReadError::ReservedTarget)
            );
            assert_eq!(
                read_bounded_regular_checked(&hard, 4096, false, &ctx),
                Err(RegularReadError::ReservedTarget)
            );
            // High #4: Registration recovery capture beside config.toml is reserved before read.
            let capture = dir.path().join("registration-000001.capture.json");
            fs::write(&capture, r#"{"api_key":"pk_recovery_secret"}"#).unwrap();
            assert!(is_reserved_target(&config, &cred, &state, &capture));
            assert_eq!(
                read_bounded_regular_checked(&capture, 4096, false, &ctx),
                Err(RegularReadError::ReservedTarget)
            );
            let pending_capture = dir.path().join("registration-000001.pending-capture");
            assert!(is_reserved_target(&config, &cred, &state, &pending_capture));
            fs::write(&pending_capture, r#"{"api_key":"pk_pending_secret"}"#).unwrap();
            assert!(is_reserved_target(&config, &cred, &state, &pending_capture));
            assert_eq!(
                read_bounded_regular_checked(&pending_capture, 4096, false, &ctx),
                Err(RegularReadError::ReservedTarget)
            );
            let pending_hard = dir.path().join("innocent-pending-alias.json");
            fs::hard_link(&pending_capture, &pending_hard).unwrap();
            assert!(is_reserved_target(&config, &cred, &state, &pending_hard));
            assert_eq!(
                read_bounded_regular_checked(&pending_hard, 4096, false, &ctx),
                Err(RegularReadError::ReservedTarget)
            );
            if let Ok(home) = crate::store::account_home() {
                let admission = home.join(".agmi-account-locks").join("deadbeef.admission");
                assert!(is_reserved_system_namespace(&admission));
                assert!(is_reserved_target(&config, &cred, &state, &admission));
                let staged_cfg = home
                    .join(".local/share/agmi/releases")
                    .join(".stage.42.1")
                    .join("config.toml");
                assert!(is_reserved_system_namespace(&staged_cfg));
                assert!(is_reserved_target(&config, &cred, &state, &staged_cfg));
                for sibling in [
                    home.join(".local/bin/.agmi-link.1.1"),
                    home.join(".local/bin/.agmi-owned-0123456789abcdef0123456789abcdef"),
                    home.join(".local/bin/.stage.42.1"),
                    home.join(".local/bin/.stage.42.1/config.toml"),
                    home.join(".config/systemd/user/.agmi-link.1.1"),
                    home.join(".config/systemd/user/.agmi-owned-0123456789abcdef0123456789abcdef"),
                    home.join(".config/systemd/user/.stage.42.1"),
                ] {
                    assert!(is_reserved_system_namespace(&sibling));
                    assert!(is_reserved_target(&config, &cred, &state, &sibling));
                }
                assert!(!is_reserved_system_namespace(
                    &home.join(".local/bin/custom-user-config.toml")
                ));
                assert!(!is_reserved_system_namespace(
                    &home.join(".config/systemd/user/custom-user.service")
                ));
            }
        }
    }

    #[test]
    fn shared_digest_hex_and_clock_helpers_behave_as_expected() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert!(is_lower_hex("0123456789abcdef", 16));
        assert!(!is_lower_hex("0123456789ABCDEF", 16));
        assert!(!is_lower_hex("0123456789abcdef", 15));
        assert!(!is_lower_hex("0123456789abcdeg", 16));
        assert!(now_unix_seconds() > 0);
    }
}

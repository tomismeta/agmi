#![allow(unsafe_code)]

#[cfg(unix)]
use std::ffi::{CString, OsStr};
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, RawFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::path::Path;

#[cfg(unix)]
fn c_os(value: &OsStr) -> io::Result<CString> {
    CString::new(value.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in path"))
}

#[cfg(unix)]
pub(crate) fn open_dir_nofollow(path: &Path) -> io::Result<File> {
    let cpath = c_os(path.as_os_str())?;
    // SAFETY: `cpath` is a valid NUL-terminated path and no mode argument is required without `O_CREAT`.
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd >= 0` is a freshly opened owned file descriptor from `libc::open`.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(crate) fn openat_dir_nofollow(dir: &File, name: &OsStr) -> io::Result<File> {
    let cname = c_os(name)?;
    // SAFETY: `dir` is an open directory fd and `cname` is a NUL-terminated entry name; `O_CREAT` is unset.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd >= 0` is a freshly opened owned file descriptor from `libc::openat`.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(crate) fn openat_nofollow_rdonly(dir: &File, name: &OsStr, nonblock: bool) -> io::Result<File> {
    let cname = c_os(name)?;
    let mut flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if nonblock {
        flags |= libc::O_NONBLOCK;
    }
    // SAFETY: `dir` is an open directory fd and `cname` is a NUL-terminated entry name; `O_CREAT` is unset.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), cname.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd >= 0` is a freshly opened owned file descriptor from `libc::openat`.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(crate) fn openat_create_new(
    dir: &File,
    name: &OsStr,
    mode: u32,
    read_write: bool,
) -> io::Result<File> {
    let cname = c_os(name)?;
    let access = if read_write {
        libc::O_RDWR
    } else {
        libc::O_WRONLY
    };
    let flags = access | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `dir` is an open directory fd, `cname` is NUL-terminated, and variadic mode is passed as `c_uint`.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), cname.as_ptr(), flags, mode as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd >= 0` is a freshly created owned file descriptor from `libc::openat`.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(crate) fn openat_parent_dir(dir_fd: BorrowedFd<'_>) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    let parent_flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let parent_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    // SAFETY: `dir_fd` is a valid borrowed directory fd and `c".."` is a static NUL-terminated C string.
    let fd = unsafe { libc::openat(dir_fd.as_raw_fd(), c"..".as_ptr(), parent_flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd >= 0` is a freshly opened owned file descriptor from `libc::openat`.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(crate) fn mkdirat_mode(dir: &File, name: &OsStr, mode: u32) -> io::Result<()> {
    let cname = c_os(name)?;
    // SAFETY: `dir` is an open directory fd and `cname` is a valid NUL-terminated entry name.
    let rc = unsafe { libc::mkdirat(dir.as_raw_fd(), cname.as_ptr(), mode as libc::mode_t) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn unlink_in_dir(dir: &File, name: &OsStr, remove_dir: bool) -> io::Result<()> {
    let cname = c_os(name)?;
    let flags = if remove_dir { libc::AT_REMOVEDIR } else { 0 };
    // SAFETY: `dir` is an open directory fd and `cname` is a valid NUL-terminated entry name.
    let rc = unsafe { libc::unlinkat(dir.as_raw_fd(), cname.as_ptr(), flags) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn rename_in_dir(dir: &File, from: &OsStr, to: &OsStr) -> io::Result<()> {
    let cfrom = c_os(from)?;
    let cto = c_os(to)?;
    let fd = dir.as_raw_fd();
    // SAFETY: `fd` is an open directory fd and both `cfrom` and `cto` are valid NUL-terminated strings.
    let rc = unsafe { libc::renameat(fd, cfrom.as_ptr(), fd, cto.as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn rename_noreplace_in_dir(dir: &File, from: &OsStr, to: &OsStr) -> io::Result<()> {
    let cfrom = c_os(from)?;
    let cto = c_os(to)?;
    let fd = dir.as_raw_fd();
    #[cfg(target_os = "linux")]
    // SAFETY: `fd` is an open directory fd and `cfrom`/`cto` are NUL-terminated; matches `renameat2` ABI.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            fd,
            cfrom.as_ptr(),
            fd,
            cto.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(target_os = "macos")]
    // SAFETY: `fd` is an open directory fd and `cfrom`/`cto` are NUL-terminated entry names.
    let rc = unsafe {
        libc::renameatx_np(fd, cfrom.as_ptr(), fd, cto.as_ptr(), libc::RENAME_EXCL) as libc::c_long
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (fd, cfrom, cto);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "atomic noreplace rename unsupported",
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Ok(())
}

#[cfg(unix)]
fn stat_dev_u64(dev: libc::dev_t) -> u64 {
    #[cfg(target_os = "linux")]
    {
        dev
    }
    #[cfg(not(target_os = "linux"))]
    {
        dev as u64
    }
}

#[cfg(unix)]
pub(crate) fn fstat_identity(fd: BorrowedFd<'_>) -> io::Result<(u64, u64)> {
    let mut stat_buf = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fd` is a valid borrowed descriptor and `stat_buf` is a writable `libc::stat` out-pointer.
    if unsafe { libc::fstat(fd.as_raw_fd(), stat_buf.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstat` succeeded, so `stat_buf` is fully initialized.
    let stat = unsafe { stat_buf.assume_init() };
    Ok((stat_dev_u64(stat.st_dev), stat.st_ino))
}

#[cfg(unix)]
pub(crate) fn fstatat_identity_nofollow(dir: &File, name: &OsStr) -> io::Result<(u64, u64)> {
    let cname = c_os(name)?;
    let mut stat_buf = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir` is an open directory fd, `cname` is NUL-terminated, and `stat_buf` is a valid out-pointer.
    if unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            cname.as_ptr(),
            stat_buf.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatat` succeeded, so `stat_buf` is fully initialized.
    let stat = unsafe { stat_buf.assume_init() };
    Ok((stat_dev_u64(stat.st_dev), stat.st_ino))
}

#[cfg(unix)]
pub(crate) fn try_lock_exclusive(file: &File) -> io::Result<bool> {
    // SAFETY: `file` is an open descriptor owned by the caller for the call duration.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if err.kind() == io::ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(err)
    }
}

#[cfg(unix)]
pub(crate) fn try_lock_shared(file: &File) -> io::Result<bool> {
    // SAFETY: `file` is an open descriptor owned by the caller for the call duration.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if err.kind() == io::ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(err)
    }
}

#[cfg(unix)]
pub(crate) fn lock_exclusive_blocking(file: &File) -> io::Result<()> {
    loop {
        // SAFETY: `file` is an open descriptor owned by the caller for the call duration.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(unix)]
pub(crate) fn openat_rdwr_nofollow(
    dir: &File,
    name: &OsStr,
    create_mode: Option<u32>,
) -> io::Result<File> {
    let cname = c_os(name)?;
    let mut flags = libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mode = if let Some(m) = create_mode {
        flags |= libc::O_CREAT;
        m as libc::c_uint
    } else {
        0
    };
    // SAFETY: `dir` is an open directory fd, `cname` is NUL-terminated, and mode is passed as `c_uint`.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), cname.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd >= 0` is a freshly opened owned file descriptor from `libc::openat`.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(crate) fn fchmod_fd(file: &File, mode: u32) -> io::Result<()> {
    // SAFETY: `file` is an open descriptor owned by the caller.
    if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn rename_noreplace_across_dirs(
    from_dir: &File,
    from: &OsStr,
    to_dir: &File,
    to: &OsStr,
) -> io::Result<()> {
    let cfrom = c_os(from)?;
    let cto = c_os(to)?;
    let ffd = from_dir.as_raw_fd();
    let tfd = to_dir.as_raw_fd();
    #[cfg(target_os = "linux")]
    // SAFETY: `ffd`/`tfd` are open directory fds and `cfrom`/`cto` are NUL-terminated; matches `renameat2` ABI.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            ffd,
            cfrom.as_ptr(),
            tfd,
            cto.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(target_os = "macos")]
    // SAFETY: `ffd`/`tfd` are open directory fds and `cfrom`/`cto` are NUL-terminated entry names.
    let rc = unsafe {
        libc::renameatx_np(ffd, cfrom.as_ptr(), tfd, cto.as_ptr(), libc::RENAME_EXCL)
            as libc::c_long
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let rc: libc::c_long = {
        let _ = (ffd, tfd);
        -1
    };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    let fallback = matches!(
        err.raw_os_error(),
        Some(libc::EINVAL | libc::ENOSYS | libc::ENOTSUP)
    );
    if !fallback {
        return Err(err);
    }
    // SAFETY: `ffd`/`tfd` are open directory fds and `cfrom`/`cto` are NUL-terminated entry names.
    if unsafe { libc::linkat(ffd, cfrom.as_ptr(), tfd, cto.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    finish_link_rename_fallback(from_dir, &cfrom, File::sync_all)
}

#[cfg(unix)]
#[derive(Debug)]
struct LinkedRenameError {
    source_unlink: Option<io::Error>,
    source_sync: Option<io::Error>,
}

#[cfg(unix)]
impl std::fmt::Display for LinkedRenameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("target linked")?;
        if let Some(err) = &self.source_unlink {
            write!(
                f,
                "; source_unlink failed, temporary name may remain: {err}"
            )?;
        }
        if let Some(err) = &self.source_sync {
            write!(f, "; source directory sync failed: {err}")?;
        }
        Ok(())
    }
}

#[cfg(unix)]
impl std::error::Error for LinkedRenameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source_unlink
            .as_ref()
            .or(self.source_sync.as_ref())
            .map(|err| err as &dyn std::error::Error)
    }
}

#[cfg(unix)]
pub(crate) fn rename_target_linked(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|e| e.is::<LinkedRenameError>())
}

#[cfg(unix)]
fn finish_link_rename_fallback(
    from_dir: &File,
    from: &std::ffi::CStr,
    sync: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<()> {
    // SAFETY: `from_dir` is an open directory fd and `from` is a valid NUL-terminated CStr.
    let unlink_rc = unsafe { libc::unlinkat(from_dir.as_raw_fd(), from.as_ptr(), 0) };
    let source_unlink = (unlink_rc != 0).then(io::Error::last_os_error);
    let source_sync = sync(from_dir).err();
    if source_unlink.is_some() || source_sync.is_some() {
        return Err(io::Error::other(LinkedRenameError {
            source_unlink,
            source_sync,
        }));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn is_local_persistent_fs(dir: &File) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        let mut st = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: `dir` is an open directory fd and `st` is a valid writable `statfs` out-pointer.
        if unsafe { libc::fstatfs(dir.as_raw_fd(), st.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fstatfs` returned 0, so `st` is initialized.
        let f_type = unsafe { st.assume_init().f_type } as u64;
        // Local persistent filesystems allowlist (ext2/3/4, xfs, btrfs, f2fs, zfs, overlayfs).
        Ok(matches!(
            f_type,
            0xEF53 | 0x5846_5342 | 0x9123_683E | 0xF2F5_2010 | 0x2FC1_2FC1 | 0x794C_7630
        ))
    }
    #[cfg(target_os = "macos")]
    {
        let mut st = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: `dir` is an open directory fd and `st` is a valid writable `statfs` out-pointer.
        if unsafe { libc::fstatfs(dir.as_raw_fd(), st.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fstatfs` returned 0, so `st` is initialized.
        let st = unsafe { st.assume_init() };
        let name_bytes: Vec<u8> = st
            .f_fstypename
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8)
            .collect();
        Ok(matches!(name_bytes.as_slice(), b"apfs" | b"hfs"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = dir;
        Ok(false)
    }
}

#[cfg(unix)]
pub(crate) fn dup_cloexec(fd: RawFd, min_fd: i32) -> io::Result<File> {
    // SAFETY: `F_DUPFD_CLOEXEC` duplicates an open fd (or returns -1/EBADF without UB) with integer `min_fd`.
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, min_fd) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `dup >= 0` is a freshly duplicated owned file descriptor from `fcntl`.
    Ok(unsafe { File::from_raw_fd(dup) })
}

#[cfg(unix)]
pub(crate) fn clear_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: `F_SETFD` with 0 is async-signal-safe and clears `FD_CLOEXEC` on an integer fd.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn close_raw_fd(fd: RawFd) {
    // SAFETY: Caller transfers exclusive ownership of the raw fd to be closed once.
    unsafe {
        libc::close(fd);
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn syncfs(file: &File) -> io::Result<()> {
    // SAFETY: `file` is an open descriptor owned by the caller.
    if unsafe { libc::syncfs(file.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(all(unix, test))]
pub(crate) fn mkfifo(path: &Path, mode: u32) -> io::Result<()> {
    let cpath = c_os(path.as_os_str())?;
    // SAFETY: `cpath` is a valid NUL-terminated path for the call duration.
    if unsafe { libc::mkfifo(cpath.as_ptr(), mode as libc::mode_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(all(unix, test))]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::AsFd;

    #[test]
    fn link_rename_fallback_reports_unlink_failure_and_syncs_source() {
        let root = tempfile::tempdir().unwrap();
        let dir = open_dir_nofollow(root.path()).unwrap();
        mkdirat_mode(&dir, OsStr::new("stale"), 0o700).unwrap();
        let mut synced = false;
        let err = finish_link_rename_fallback(&dir, c"stale", |source| {
            assert_eq!(source.as_raw_fd(), dir.as_raw_fd());
            source.sync_all()?;
            synced = true;
            Ok(())
        })
        .unwrap_err();
        assert!(synced);
        assert!(rename_target_linked(&err));
        assert!(err.to_string().contains("source_unlink"));
        assert!(root.path().join("stale").is_dir());
        let collision = io::Error::from_raw_os_error(libc::EEXIST);
        assert!(!rename_target_linked(&collision));
    }

    #[test]
    fn link_rename_fallback_preserves_target_on_source_sync_failure() {
        let root = tempfile::tempdir().unwrap();
        let dir = open_dir_nofollow(root.path()).unwrap();
        let temp = root.path().join("temp");
        let target = root.path().join("published");
        std::fs::write(&temp, b"contents").unwrap();
        std::fs::hard_link(&temp, &target).unwrap();
        let err = finish_link_rename_fallback(&dir, c"temp", |_| {
            assert!(!temp.exists());
            Err(io::Error::from_raw_os_error(libc::EIO))
        })
        .unwrap_err();
        assert!(rename_target_linked(&err));
        assert!(err.to_string().contains("source directory sync"));
        assert_eq!(std::fs::read(target).unwrap(), b"contents");
    }

    #[test]
    fn directory_relative_primitives_and_noreplace_work() {
        let root = tempfile::tempdir().unwrap();
        let dir = open_dir_nofollow(root.path()).unwrap();
        mkdirat_mode(&dir, OsStr::new("sub"), 0o700).unwrap();
        let mut f = openat_create_new(&dir, OsStr::new("a.tmp"), 0o600, false).unwrap();
        f.write_all(b"first").unwrap();
        drop(f);
        rename_noreplace_in_dir(&dir, OsStr::new("a.tmp"), OsStr::new("target")).unwrap();
        let mut f2 = openat_create_new(&dir, OsStr::new("b.tmp"), 0o600, false).unwrap();
        f2.write_all(b"second").unwrap();
        drop(f2);
        let err =
            rename_noreplace_in_dir(&dir, OsStr::new("b.tmp"), OsStr::new("target")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        unlink_in_dir(&dir, OsStr::new("b.tmp"), false).unwrap();
        let id = fstatat_identity_nofollow(&dir, OsStr::new("target")).unwrap();
        let opened = openat_nofollow_rdonly(&dir, OsStr::new("target"), true).unwrap();
        assert_eq!(fstat_identity(opened.as_fd()).unwrap(), id);
        let parent = openat_parent_dir(dir.as_fd()).unwrap();
        assert_ne!(
            fstat_identity(parent.as_fd()).unwrap(),
            fstat_identity(dir.as_fd()).unwrap()
        );
    }
}

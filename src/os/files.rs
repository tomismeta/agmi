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
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
#[allow(dead_code)]
pub(crate) fn open_file_nofollow_rdonly(path: &Path, nonblock: bool) -> io::Result<File> {
    let cpath = c_os(path.as_os_str())?;
    let mut flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if nonblock {
        flags |= libc::O_NONBLOCK;
    }
    let fd = unsafe { libc::open(cpath.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(crate) fn openat_dir_nofollow(dir: &File, name: &OsStr) -> io::Result<File> {
    let cname = c_os(name)?;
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
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(crate) fn openat_nofollow_rdonly(dir: &File, name: &OsStr, nonblock: bool) -> io::Result<File> {
    let cname = c_os(name)?;
    let mut flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if nonblock {
        flags |= libc::O_NONBLOCK;
    }
    let fd = unsafe { libc::openat(dir.as_raw_fd(), cname.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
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
    let fd = unsafe { libc::openat(dir.as_raw_fd(), cname.as_ptr(), flags, mode as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(crate) fn openat_parent_dir(dir_fd: BorrowedFd<'_>) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    let parent_flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let parent_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    let fd = unsafe { libc::openat(dir_fd.as_raw_fd(), c"..".as_ptr(), parent_flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(crate) fn mkdirat_mode(dir: &File, name: &OsStr, mode: u32) -> io::Result<()> {
    let cname = c_os(name)?;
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
pub(crate) fn fstat_identity(fd: BorrowedFd<'_>) -> io::Result<(u64, u64)> {
    let mut stat_buf = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd.as_raw_fd(), stat_buf.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let stat = unsafe { stat_buf.assume_init() };
    Ok((stat.st_dev as u64, stat.st_ino))
}

#[cfg(unix)]
#[allow(dead_code)]
pub(crate) fn fstatat_is_dir_nofollow(dir: &File, name: &OsStr) -> io::Result<bool> {
    let cname = c_os(name)?;
    let mut stat_buf = std::mem::MaybeUninit::<libc::stat>::uninit();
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
    let stat = unsafe { stat_buf.assume_init() };
    Ok((stat.st_mode & libc::S_IFMT) == libc::S_IFDIR)
}

#[cfg(unix)]
pub(crate) fn fstatat_identity_nofollow(dir: &File, name: &OsStr) -> io::Result<(u64, u64)> {
    let cname = c_os(name)?;
    let mut stat_buf = std::mem::MaybeUninit::<libc::stat>::uninit();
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
    let stat = unsafe { stat_buf.assume_init() };
    Ok((stat.st_dev as u64, stat.st_ino))
}

#[cfg(unix)]
pub(crate) fn try_lock_exclusive(file: &File) -> io::Result<bool> {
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
pub(crate) fn dup_cloexec(fd: RawFd, min_fd: i32) -> io::Result<File> {
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, min_fd) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(dup) })
}

#[cfg(unix)]
pub(crate) fn clear_cloexec(fd: RawFd) -> io::Result<()> {
    if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn close_raw_fd(fd: RawFd) {
    unsafe {
        libc::close(fd);
    }
}

#[cfg(unix)]
#[allow(dead_code)]
pub(crate) fn syncfs(file: &File) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if unsafe { libc::syncfs(file.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(target_os = "linux"))]
    let _ = file;
    Ok(())
}

#[cfg(all(unix, test))]
pub(crate) fn mkfifo(path: &Path, mode: u32) -> io::Result<()> {
    let cpath = c_os(path.as_os_str())?;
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
    fn directory_relative_primitives_and_noreplace_work() {
        let root = tempfile::tempdir().unwrap();
        let dir = open_dir_nofollow(root.path()).unwrap();
        mkdirat_mode(&dir, OsStr::new("sub"), 0o700).unwrap();
        assert!(fstatat_is_dir_nofollow(&dir, OsStr::new("sub")).unwrap());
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

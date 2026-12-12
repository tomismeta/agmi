#![allow(unsafe_code)]

use std::io;

pub(crate) fn db_has_moved(conn: &rusqlite::Connection) -> io::Result<bool> {
    let mut moved: std::ffi::c_int = 0;
    let rc = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            conn.handle(),
            c"main".as_ptr(),
            rusqlite::ffi::SQLITE_FCNTL_HAS_MOVED,
            (&mut moved as *mut std::ffi::c_int).cast(),
        )
    };
    if rc == rusqlite::ffi::SQLITE_OK {
        return Ok(moved != 0);
    }
    if rc == rusqlite::ffi::SQLITE_NOTFOUND {
        return Ok(false);
    }
    Err(io::Error::other(format!(
        "cannot verify SQLite journal file continuity (rc={rc})"
    )))
}

#[cfg(test)]
struct WalHookContext {
    cb: Box<dyn Fn() + Send + 'static>,
}

#[cfg(test)]
static WAL_HOOK_REGISTRY: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, usize>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

#[cfg(test)]
unsafe extern "C" fn wal_hook_trampoline(
    context: *mut std::ffi::c_void,
    _: *mut rusqlite::ffi::sqlite3,
    _: *const std::ffi::c_char,
    _: std::ffi::c_int,
) -> std::ffi::c_int {
    if !context.is_null() {
        let ctx = unsafe { &*context.cast::<WalHookContext>() };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (ctx.cb)()));
    }
    rusqlite::ffi::SQLITE_OK
}

#[cfg(test)]
pub(crate) fn install_wal_hook(conn: &rusqlite::Connection, cb: Box<dyn Fn() + Send + 'static>) {
    let handle = unsafe { conn.handle() };
    let key = handle as usize;
    let boxed = Box::into_raw(Box::new(WalHookContext { cb }));
    unsafe {
        rusqlite::ffi::sqlite3_wal_hook(handle, Some(wal_hook_trampoline), boxed.cast());
    }
    let prev = WAL_HOOK_REGISTRY
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, boxed as usize);
    if let Some(old) = prev {
        unsafe {
            drop(Box::from_raw(old as *mut WalHookContext));
        }
    }
}

#[cfg(test)]
pub(crate) fn clear_wal_hook(conn: &rusqlite::Connection) {
    let handle = unsafe { conn.handle() };
    let key = handle as usize;
    unsafe {
        rusqlite::ffi::sqlite3_wal_hook(handle, None, std::ptr::null_mut());
    }
    let prev = WAL_HOOK_REGISTRY
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&key);
    if let Some(old) = prev {
        unsafe {
            drop(Box::from_raw(old as *mut WalHookContext));
        }
    }
}

#[cfg(test)]
struct ProgressContext {
    cb: Box<dyn Fn() -> bool + Send + 'static>,
}

#[cfg(test)]
static PROGRESS_REGISTRY: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, usize>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

#[cfg(test)]
unsafe extern "C" fn progress_trampoline(context: *mut std::ffi::c_void) -> std::ffi::c_int {
    if context.is_null() {
        return 0;
    }
    let ctx = unsafe { &*context.cast::<ProgressContext>() };
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (ctx.cb)())) {
        Ok(true) => 1,
        _ => 0,
    }
}

#[cfg(test)]
pub(crate) fn install_progress_handler(
    conn: &rusqlite::Connection,
    steps: i32,
    cb: Box<dyn Fn() -> bool + Send + 'static>,
) {
    let handle = unsafe { conn.handle() };
    let key = handle as usize;
    let boxed = Box::into_raw(Box::new(ProgressContext { cb }));
    unsafe {
        rusqlite::ffi::sqlite3_progress_handler(
            handle,
            steps,
            Some(progress_trampoline),
            boxed.cast(),
        );
    }
    let prev = PROGRESS_REGISTRY
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, boxed as usize);
    if let Some(old) = prev {
        unsafe {
            drop(Box::from_raw(old as *mut ProgressContext));
        }
    }
}

#[cfg(test)]
pub(crate) fn clear_progress_handler(conn: &rusqlite::Connection) {
    let handle = unsafe { conn.handle() };
    let key = handle as usize;
    unsafe {
        rusqlite::ffi::sqlite3_progress_handler(handle, 0, None, std::ptr::null_mut());
    }
    let prev = PROGRESS_REGISTRY
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&key);
    if let Some(old) = prev {
        unsafe {
            drop(Box::from_raw(old as *mut ProgressContext));
        }
    }
}

#[cfg(test)]
pub(crate) fn count_statements<T>(conn: &rusqlite::Connection, f: impl FnOnce() -> T) -> (T, u64) {
    use std::sync::atomic::{AtomicU64, Ordering};

    unsafe extern "C" fn trace_stmt(
        trace_type: std::ffi::c_uint,
        ctx: *mut std::ffi::c_void,
        _: *mut std::ffi::c_void,
        _: *mut std::ffi::c_void,
    ) -> std::ffi::c_int {
        if trace_type == rusqlite::ffi::SQLITE_TRACE_STMT && !ctx.is_null() {
            let counter = unsafe { &*ctx.cast::<AtomicU64>() };
            counter.fetch_add(1, Ordering::Relaxed);
        }
        0
    }

    struct TraceGuard<'a>(&'a rusqlite::Connection);
    impl Drop for TraceGuard<'_> {
        fn drop(&mut self) {
            unsafe {
                rusqlite::ffi::sqlite3_trace_v2(self.0.handle(), 0, None, std::ptr::null_mut());
            }
        }
    }

    let counter = AtomicU64::new(0);
    let guard = TraceGuard(conn);
    unsafe {
        rusqlite::ffi::sqlite3_trace_v2(
            conn.handle(),
            rusqlite::ffi::SQLITE_TRACE_STMT,
            Some(trace_stmt),
            (&counter as *const AtomicU64).cast_mut().cast(),
        );
    }
    let out = f();
    drop(guard);
    (out, counter.load(Ordering::Relaxed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn sqlite_hooks_and_statement_counter_work_without_freeing_sqlite_default_arg() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.sqlite3");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        assert!(!db_has_moved(&conn).unwrap());

        let wal_hits = Arc::new(AtomicU64::new(0));
        let wal_hits_cb = Arc::clone(&wal_hits);
        install_wal_hook(
            &conn,
            Box::new(move || {
                wal_hits_cb.fetch_add(1, Ordering::Relaxed);
            }),
        );
        conn.execute("CREATE TABLE t (x INTEGER)", []).unwrap();
        conn.execute("INSERT INTO t VALUES (1)", []).unwrap();
        assert!(wal_hits.load(Ordering::Relaxed) >= 1);
        clear_wal_hook(&conn);

        let prog_hits = Arc::new(AtomicU64::new(0));
        let prog_hits_cb = Arc::clone(&prog_hits);
        install_progress_handler(
            &conn,
            1,
            Box::new(move || {
                prog_hits_cb.fetch_add(1, Ordering::Relaxed);
                false
            }),
        );
        let ((), stmts) = count_statements(&conn, || {
            let _: i64 = conn
                .query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
                .unwrap();
        });
        clear_progress_handler(&conn);
        assert!(prog_hits.load(Ordering::Relaxed) >= 1);
        assert_eq!(stmts, 1);
    }
}

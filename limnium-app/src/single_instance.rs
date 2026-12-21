//! Single-instance guard for the desktop app (#164): a second launch of
//! Limnium must not create another window or menu-bar icon. The first
//! instance holds an advisory file lock next to the app prefs
//! (`app.lock`) and listens on a per-user activation socket
//! (`app-show.sock`, Unix only); a second launch forwards a `show`
//! request to the running instance and exits, and the running app's poll
//! loop opens or activates its main window.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

use fs2::FileExt as _;

static SHOW_REQUESTED: AtomicBool = AtomicBool::new(false);
static GUARD: OnceLock<Guard> = OnceLock::new();

struct Guard {
    _lock: File,
}

/// Directory holding app-local state (the prefs file's parent).
fn prefs_dir() -> PathBuf {
    crate::prefs::prefs_path()
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// Path of the single-instance lock file (next to `app-settings.json`).
#[must_use]
pub fn lock_path() -> PathBuf {
    prefs_dir().join("app.lock")
}

/// Path of the activation socket (Unix only).
#[cfg(unix)]
#[must_use]
pub fn activation_socket_path() -> PathBuf {
    prefs_dir().join("app-show.sock")
}

/// Acquire an exclusive advisory lock on `path`. `Err` when another
/// process (or another open handle in this one) already holds it.
fn try_lock_file(path: &Path) -> Result<File, String> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(|error| format!("open {}: {error}", path.display()))?;
    file.try_lock_exclusive().map_err(|error| {
        format!(
            "{} is locked by another Limnium instance ({error})",
            path.display()
        )
    })?;
    Ok(file)
}

/// Claim the single-instance lock. Call once at startup: `Ok(())` when
/// this is the only Limnium instance (the lock is held for the lifetime
/// of the process and released by the OS on exit); `Err` when another
/// instance is already running — call [`request_show`] and exit.
pub fn claim() -> Result<(), String> {
    let dir = prefs_dir();
    std::fs::create_dir_all(&dir).map_err(|error| format!("create {}: {error}", dir.display()))?;
    let guard = try_lock_file(&lock_path())?;
    // OnceLock::set only fails if claim() is called twice in-process;
    // the second caller already holds nothing extra, so keep the first
    // guard alive and report success.
    let _ = GUARD.set(Guard { _lock: guard });
    #[cfg(unix)]
    let _ = start_listener_at(&activation_socket_path());
    Ok(())
}

/// Ask a running instance to show its main window (second launch).
pub fn request_show() {
    #[cfg(unix)]
    {
        let _ = request_show_at(&activation_socket_path());
    }
}

/// Take the pending show request, if any (polled by the app).
#[must_use]
pub fn take_show_request() -> bool {
    SHOW_REQUESTED.swap(false, Ordering::SeqCst)
}

/// Bind the activation listener at `path` and serve `show` requests on
/// a background thread. Returns `false` when the socket cannot be bound
/// (the app still runs; a second launch just exits with the lock error).
#[cfg(unix)]
pub fn start_listener_at(path: &Path) -> bool {
    use std::io::{Read as _, Write as _};
    let _ = std::fs::remove_file(path);
    let Ok(listener) = std::os::unix::net::UnixListener::bind(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = [0u8; 16];
            let _ = stream.read(&mut buf);
            SHOW_REQUESTED.store(true, Ordering::SeqCst);
            let _ = stream.write_all(b"ok\n");
        }
    });
    true
}

/// Send a `show` request to the listener at `path`.
#[cfg(unix)]
pub fn request_show_at(path: &Path) -> bool {
    use std::io::Write as _;
    let Ok(mut stream) = std::os::unix::net::UnixStream::connect(path) else {
        return false;
    };
    if stream.write_all(b"show\n").is_err() {
        return false;
    }
    let _ = stream.flush();
    let mut reply = [0u8; 8];
    let _ = std::io::Read::read(&mut stream, &mut reply);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-single-instance-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn lock_file_is_exclusive() {
        let dir = temp_dir("lock");
        let path = dir.join("app.lock");
        let first = try_lock_file(&path).expect("first lock");
        let second = try_lock_file(&path);
        assert!(
            second.is_err(),
            "second claim must fail while the first holds the lock"
        );
        drop(first);
        let again = try_lock_file(&path);
        assert!(again.is_ok(), "lock is released when dropped");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lock_and_socket_paths_live_next_to_prefs() {
        let path = lock_path();
        assert_eq!(
            path.file_name().and_then(|name| name.to_str()),
            Some("app.lock")
        );
        #[cfg(unix)]
        assert_eq!(
            activation_socket_path()
                .file_name()
                .and_then(|name| name.to_str()),
            Some("app-show.sock")
        );
    }

    #[cfg(unix)]
    #[test]
    fn activation_socket_sets_and_drains_show_request() {
        let dir = temp_dir("socket");
        let socket = dir.join("app-show.sock");
        let _ = take_show_request();
        assert!(start_listener_at(&socket), "listener binds");
        assert!(request_show_at(&socket), "request connects");
        let mut seen = false;
        for _ in 0..200 {
            if take_show_request() {
                seen = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(seen, "listener recorded the show request");
        assert!(!take_show_request(), "request is consumed exactly once");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

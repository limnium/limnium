//! Linux native notifications (freedesktop.org Desktop Notifications).
//!
//! Calls `org.freedesktop.Notifications.Notify` on the D-Bus session bus
//! through the same pure-Rust `zbus` crate the `StatusNotifierItem` tray
//! uses (MIT; already in Cargo.lock through gpui's Linux dependency tree).
//! A background `limnium-notify` thread owns one session-bus connection:
//! startup probes for a notification server (`NameHasOwner`), and each
//! post sends one `Notify` call with no actions, a `desktop-entry` hint,
//! an urgency hint derived from the alert level, and a deterministic
//! `replaces_id` derived from the alert identifier so a repeated alert
//! replaces its earlier bubble instead of stacking.
//!
//! Without a session bus or a notification daemon the runtime reports
//! `Unavailable` and every post is an `Err`; the app keeps alerts in its
//! in-app history and opt-in webhooks. The pure model helpers below are
//! compiled and unit-tested on every platform; the D-Bus service is
//! `cfg(target_os = "linux")`.

use crate::notify::NotifyLevel;

/// Application name sent to the notification server.
pub const APP_NAME: &str = "Limnium";
/// Icon name passed as `app_icon`. The AppImage/desktop packaging installs
/// `limnium.png` in the icon theme; daemons substitute a generic icon
/// when it is not installed.
pub const APP_ICON: &str = "limnium";
/// `desktop-entry` hint value (matches the `.desktop` file basename).
pub const DESKTOP_ENTRY: &str = "limnium";
/// Well-known D-Bus service name of the notification server.
pub const NOTIFICATIONS_SERVICE: &str = "org.freedesktop.Notifications";
/// Object path of the notification server.
pub const NOTIFICATIONS_PATH: &str = "/org/freedesktop/Notifications";
/// Interface name of the notification server.
pub const NOTIFICATIONS_INTERFACE: &str = "org.freedesktop.Notifications";
/// Default expire timeout in milliseconds (`Notify` argument `i`).
pub const DEFAULT_EXPIRE_TIMEOUT_MS: i32 = 10_000;

/// One pure `Notify` request ready to serialize into a D-Bus method call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotifyCall {
    /// `app_name` argument.
    pub app_name: &'static str,
    /// `replaces_id` argument (0 means "new notification").
    pub replaces_id: u32,
    /// `app_icon` argument (icon name or path).
    pub app_icon: &'static str,
    /// `summary` argument (notification title).
    pub summary: String,
    /// `body` argument.
    pub body: String,
    /// `urgency` hint (`0` low, `1` normal, `2` critical).
    pub urgency: u8,
    /// `expire_timeout` argument in milliseconds.
    pub timeout_ms: i32,
    /// `desktop-entry` hint value.
    pub desktop_entry: &'static str,
}

/// Deterministic, non-zero `replaces_id` derived from a notification
/// identifier via FNV-1a 32-bit. The same identifier always maps to the
/// same id so the notification server replaces the previous bubble.
#[must_use]
pub fn replaces_id_for(identifier: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in identifier.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    if hash == 0 {
        1
    } else {
        hash
    }
}

/// Freedesktop urgency hint: `0` low, `1` normal, `2` critical.
#[must_use]
pub const fn urgency_for(level: NotifyLevel) -> u8 {
    match level {
        NotifyLevel::Info => 0,
        NotifyLevel::Warning => 1,
        NotifyLevel::Error => 2,
    }
}

/// Build the pure `Notify` request for one alert notification.
#[must_use]
pub fn notify_call(title: &str, body: &str, identifier: &str, level: NotifyLevel) -> NotifyCall {
    NotifyCall {
        app_name: APP_NAME,
        replaces_id: replaces_id_for(identifier),
        app_icon: APP_ICON,
        summary: title.to_string(),
        body: body.to_string(),
        urgency: urgency_for(level),
        timeout_ms: DEFAULT_EXPIRE_TIMEOUT_MS,
        desktop_entry: DESKTOP_ENTRY,
    }
}

#[cfg(target_os = "linux")]
pub(crate) use service::{start, LinuxNotifyRuntime, StartResult};

#[cfg(target_os = "linux")]
mod service {
    #![allow(clippy::needless_pass_by_value)]

    use std::collections::BTreeMap;
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::time::Duration;

    use zbus::blocking::Connection;
    use zbus::zvariant::{OwnedValue, Value};

    use super::{
        notify_call, NotifyCall, NOTIFICATIONS_INTERFACE, NOTIFICATIONS_PATH, NOTIFICATIONS_SERVICE,
    };
    use crate::notify::NotifyLevel;

    /// How long startup waits for the `limnium-notify` thread's probe.
    const READY_TIMEOUT: Duration = Duration::from_secs(2);
    /// Bound on waiting for the notification server's reply to `Notify`.
    const POST_TIMEOUT: Duration = Duration::from_secs(2);

    enum Command {
        Post {
            call: NotifyCall,
            reply: Sender<Result<(), String>>,
        },
    }

    enum StartError {
        Unavailable,
        Failed(String),
    }

    /// Handle to the background freedesktop notification service thread.
    pub(crate) struct LinuxNotifyRuntime {
        tx: Sender<Command>,
    }

    /// Outcome of probing for a usable notification server.
    pub(crate) enum StartResult {
        /// A session bus and an `org.freedesktop.Notifications` server exist.
        Active(LinuxNotifyRuntime),
        /// No D-Bus session bus or no notification server on it.
        Unavailable,
        /// A session bus exists but the probe failed.
        Failed(String),
    }

    impl LinuxNotifyRuntime {
        pub(crate) fn post(
            &self,
            title: &str,
            body: &str,
            identifier: &str,
            level: NotifyLevel,
        ) -> Result<(), String> {
            let call = notify_call(title, body, identifier, level);
            let (reply_tx, reply_rx) = mpsc::channel();
            self.tx
                .send(Command::Post {
                    call,
                    reply: reply_tx,
                })
                .map_err(|_| "notification service thread is not running".to_string())?;
            match reply_rx.recv_timeout(POST_TIMEOUT) {
                Ok(result) => result,
                Err(_) => Err("notification server did not reply in time".to_string()),
            }
        }
    }

    pub(crate) fn start() -> StartResult {
        let (tx, rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("limnium-notify".to_string())
            .spawn(move || service_main(&rx, &ready_tx));
        if let Err(error) = spawned {
            return StartResult::Failed(format!("cannot start notification thread: {error}"));
        }
        match ready_rx.recv_timeout(READY_TIMEOUT) {
            Ok(Ok(())) => StartResult::Active(LinuxNotifyRuntime { tx }),
            Ok(Err(StartError::Unavailable)) => StartResult::Unavailable,
            Ok(Err(StartError::Failed(message))) => StartResult::Failed(message),
            Err(_) => {
                StartResult::Failed("notification service did not report readiness".to_string())
            }
        }
    }

    fn service_main(rx: &Receiver<Command>, ready: &Sender<Result<(), StartError>>) {
        let Ok(connection) = Connection::session() else {
            let _ = ready.send(Err(StartError::Unavailable));
            return;
        };
        match server_available(&connection) {
            Ok(true) => {}
            Ok(false) => {
                let _ = ready.send(Err(StartError::Unavailable));
                return;
            }
            Err(error) => {
                let _ = ready.send(Err(StartError::Failed(format!(
                    "cannot query {NOTIFICATIONS_SERVICE}: {error}"
                ))));
                return;
            }
        }
        let _ = ready.send(Ok(()));
        while let Ok(Command::Post { call, reply }) = rx.recv() {
            let _ = reply.send(send_notify(&connection, &call));
        }
    }

    fn server_available(connection: &Connection) -> Result<bool, String> {
        let reply = connection
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "NameHasOwner",
                &(NOTIFICATIONS_SERVICE,),
            )
            .map_err(|error| error.to_string())?;
        reply
            .body()
            .deserialize::<bool>()
            .map_err(|error| error.to_string())
    }

    fn send_notify(connection: &Connection, call: &NotifyCall) -> Result<(), String> {
        let actions: Vec<&str> = Vec::new();
        let mut hints: BTreeMap<String, OwnedValue> = BTreeMap::new();
        hints.insert("urgency".to_string(), OwnedValue::from(call.urgency));
        hints.insert(
            "desktop-entry".to_string(),
            OwnedValue::try_from(Value::from(call.desktop_entry))
                .unwrap_or_else(|_| OwnedValue::from(false)),
        );
        let body = (
            call.app_name,
            call.replaces_id,
            call.app_icon,
            call.summary.as_str(),
            call.body.as_str(),
            actions,
            hints,
            call.timeout_ms,
        );
        let reply = connection
            .call_method(
                Some(NOTIFICATIONS_SERVICE),
                NOTIFICATIONS_PATH,
                Some(NOTIFICATIONS_INTERFACE),
                "Notify",
                &body,
            )
            .map_err(|error| format!("notification server refused the call: {error}"))?;
        // The server assigns its own id; we keep using our deterministic
        // replaces_id so repeated alerts replace the same bubble.
        let _id = reply.body().deserialize::<u32>().unwrap_or(0);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_id_is_deterministic_and_nonzero() {
        let id = replaces_id_for("limnium.alert.100:snapshot_failure:abc");
        assert_ne!(id, 0, "replaces_id zero means a brand-new notification");
        assert_eq!(
            id,
            replaces_id_for("limnium.alert.100:snapshot_failure:abc")
        );
        assert_ne!(
            id,
            replaces_id_for("limnium.alert.101:snapshot_failure:abc"),
            "different alerts get different ids"
        );
        assert_ne!(replaces_id_for(""), 0, "empty identifier stays nonzero");
    }

    #[test]
    fn urgency_maps_levels_monotonically() {
        assert_eq!(urgency_for(NotifyLevel::Info), 0);
        assert_eq!(urgency_for(NotifyLevel::Warning), 1);
        assert_eq!(urgency_for(NotifyLevel::Error), 2);
    }

    #[test]
    fn notify_call_populates_freedesktop_fields() {
        let call = notify_call(
            "Snapshot failed",
            "tag docs: timeout",
            "limnium.alert.7:snapshot_failure:feedface",
            NotifyLevel::Error,
        );
        assert_eq!(call.app_name, "Limnium");
        assert_eq!(call.app_icon, "limnium");
        assert_eq!(call.desktop_entry, "limnium");
        assert_eq!(call.summary, "Snapshot failed");
        assert_eq!(call.body, "tag docs: timeout");
        assert_eq!(call.urgency, 2);
        assert_eq!(call.timeout_ms, DEFAULT_EXPIRE_TIMEOUT_MS);
        assert_eq!(
            call.replaces_id,
            replaces_id_for("limnium.alert.7:snapshot_failure:feedface")
        );
    }
}

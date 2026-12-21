//! Linux `StatusNotifierItem` (SNI) system tray backend (#137).
//!
//! The pinned GPUI 0.2.2 exposes no tray API and its Linux backend ignores
//! menus, so the Linux tray is implemented directly against the session
//! D-Bus: a small `org.kde.StatusNotifierItem` service plus a
//! `com.canonical.dbusmenu` menu, built with pure-Rust `zbus` and served
//! from a background thread. It is active only when a session bus and a
//! `StatusNotifierItem` host (KDE Plasma, XFCE panel, GNOME `AppIndicator`
//! extension, waybar, ...) are present; otherwise the app keeps its in-app
//! status bar and `limnium schedule --pause` / `--resume` with a graceful
//! no-op.
//!
//! The macOS menu-bar extra lives in [`crate::statusbar`] (`dlopen` shim);
//! both backends share [`crate::statusbar::display_for`] and
//! [`crate::statusbar::StatusAction`], so the title, status line, tooltip,
//! progress line, and Open / Back Up Now / Pause-Resume actions are
//! identical. The pure model helpers below are compiled and tested on every
//! platform; the D-Bus service is `cfg(target_os = "linux")`.

use crate::statusbar::{
    StatusAction, StatusDisplay, FLAG_AT_RISK, FLAG_BACKING_UP, FLAG_OFFLINE, FLAG_PAUSED,
};

/// D-Bus well-known service name prefix for the tray item.
pub const SNI_SERVICE_NAME_PREFIX: &str = "org.kde.StatusNotifierItem";
/// D-Bus object path of the `StatusNotifierItem` interface.
pub const SNI_OBJECT_PATH: &str = "/StatusNotifierItem";
/// `StatusNotifierItem` interface name.
pub const SNI_INTERFACE: &str = "org.kde.StatusNotifierItem";
/// D-Bus object path of the `DBusMenu` interface.
pub const MENU_OBJECT_PATH: &str = "/MenuBar";
/// `DBusMenu` interface name.
pub const DBUSMENU_INTERFACE: &str = "com.canonical.dbusmenu";
/// `StatusNotifierWatcher` service registered by tray hosts.
pub const WATCHER_SERVICE: &str = "org.kde.StatusNotifierWatcher";
/// `StatusNotifierWatcher` object path.
pub const WATCHER_PATH: &str = "/StatusNotifierWatcher";
/// `StatusNotifierWatcher` interface.
pub const WATCHER_INTERFACE: &str = "org.kde.StatusNotifierWatcher";

/// Tray item id reported to the host.
pub const ITEM_ID: &str = "limnium";

/// Default icon name (Freedesktop icon theme); hosts substitute a missing
/// icon.
pub const ICON_NAME: &str = "drive-harddisk";
/// Icon name while the vault is at risk.
pub const ICON_NAME_AT_RISK: &str = "dialog-warning";
/// Icon name while limniumd is unreachable.
pub const ICON_NAME_OFFLINE: &str = "network-offline";

/// Menu item ids (stable across updates; `DBusMenu` `Event` references them).
pub const MENU_ID_ROOT: i32 = 0;
/// Disabled status line (mirrors the macOS menu).
pub const MENU_ID_STATUS: i32 = 1;
/// `Open Limnium`.
pub const MENU_ID_OPEN: i32 = 2;
/// `Back Up Now`.
pub const MENU_ID_BACKUP_NOW: i32 = 3;
/// `Pause` / `Resume` scheduled snapshots.
pub const MENU_ID_TOGGLE_PAUSE: i32 = 4;
/// Separator line.
pub const MENU_ID_SEPARATOR: i32 = 5;
/// Disabled progress line (visible while a snapshot is running).
pub const MENU_ID_PROGRESS: i32 = 6;
/// `Pause for 1 hour` (#159).
pub const MENU_ID_PAUSE_ONE_HOUR: i32 = 7;
/// `Pause until tomorrow` (#159).
pub const MENU_ID_PAUSE_UNTIL_TOMORROW: i32 = 8;
/// Separator before the Quit item.
pub const MENU_ID_SEPARATOR_QUIT: i32 = 9;
/// `Quit Limnium` (#159).
pub const MENU_ID_QUIT: i32 = 10;

/// Label for the `Open Limnium` item.
pub const LABEL_OPEN: &str = "Open Limnium";
/// Label for the `Back Up Now` item.
pub const LABEL_BACKUP_NOW: &str = "Back Up Now";
/// Label for the pause toggle when scheduled snapshots run.
pub const LABEL_PAUSE: &str = "Pause";
/// Label for the pause toggle when scheduled snapshots are paused.
pub const LABEL_RESUME: &str = "Resume";
/// Label for the timed one-hour pause item.
pub const LABEL_PAUSE_ONE_HOUR: &str = "Pause for 1 hour";
/// Label for the timed pause-until-tomorrow item.
pub const LABEL_PAUSE_UNTIL_TOMORROW: &str = "Pause until tomorrow";
/// Label for the Quit item.
pub const LABEL_QUIT: &str = "Quit Limnium";

/// Kind of one menu entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuEntryKind {
    /// Normal menu item (possibly disabled, possibly clickable).
    Standard,
    /// Separator line.
    Separator,
}

/// One entry of the tray menu, derived from a [`StatusDisplay`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuEntry {
    pub id: i32,
    pub label: String,
    pub enabled: bool,
    pub visible: bool,
    pub kind: MenuEntryKind,
}

/// One `DBusMenu` layout property value (pure model, no D-Bus types).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MenuPropertyValue {
    /// String property (`label`, `type`, `children-display`).
    Str(String),
    /// Boolean property (`enabled`, `visible`).
    Bool(bool),
}

/// Pure `DBusMenu` layout node `(id, properties, children)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutNode {
    pub id: i32,
    pub properties: Vec<(String, MenuPropertyValue)>,
    pub children: Vec<LayoutNode>,
}

impl LayoutNode {
    /// Look up one property by its `DBusMenu` name.
    #[must_use]
    pub fn property(&self, name: &str) -> Option<&MenuPropertyValue> {
        self.properties
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    }
}

/// `StatusNotifierItem` `Status` property derived from the state flags:
/// offline or at-risk draws attention, healthy/busy stays active.
#[must_use]
pub fn sni_status(flags: i32) -> &'static str {
    if flags & (FLAG_OFFLINE | FLAG_AT_RISK) != 0 {
        "NeedsAttention"
    } else {
        "Active"
    }
}

/// `StatusNotifierItem` `IconName` derived from the state flags.
#[must_use]
pub fn icon_name(flags: i32) -> &'static str {
    if flags & FLAG_OFFLINE != 0 {
        ICON_NAME_OFFLINE
    } else if flags & FLAG_AT_RISK != 0 {
        ICON_NAME_AT_RISK
    } else {
        ICON_NAME
    }
}

/// Status line shown as the disabled first menu entry; falls back to the
/// title when the status line is empty.
#[must_use]
pub fn status_line_or_title(display: &StatusDisplay) -> String {
    if display.status_line.is_empty() {
        display.title.clone()
    } else {
        display.status_line.clone()
    }
}

/// First line of the SNI tooltip.
#[must_use]
pub fn tooltip_title(display: &StatusDisplay) -> String {
    display.title.clone()
}

/// Description line of the SNI tooltip; falls back to the status line.
#[must_use]
pub fn tooltip_description(display: &StatusDisplay) -> String {
    if display.tooltip.is_empty() {
        status_line_or_title(display)
    } else {
        display.tooltip.clone()
    }
}

/// Pause toggle label (`Resume` while paused, `Pause` otherwise).
#[must_use]
pub fn pause_label(flags: i32) -> &'static str {
    if flags & FLAG_PAUSED != 0 {
        LABEL_RESUME
    } else {
        LABEL_PAUSE
    }
}

/// Progress line visibility: only while a snapshot is running and there
/// is progress text to show (mirrors the macOS shim).
#[must_use]
pub fn progress_visible(display: &StatusDisplay) -> bool {
    display.flags & FLAG_BACKING_UP != 0 && !display.progress_line.is_empty()
}

/// Menu entries for `display`, in menu order.
#[must_use]
pub fn menu_entries(display: &StatusDisplay) -> Vec<MenuEntry> {
    vec![
        MenuEntry {
            id: MENU_ID_STATUS,
            label: status_line_or_title(display),
            enabled: false,
            visible: true,
            kind: MenuEntryKind::Standard,
        },
        MenuEntry {
            id: MENU_ID_OPEN,
            label: LABEL_OPEN.to_string(),
            enabled: true,
            visible: true,
            kind: MenuEntryKind::Standard,
        },
        MenuEntry {
            id: MENU_ID_BACKUP_NOW,
            label: LABEL_BACKUP_NOW.to_string(),
            enabled: true,
            visible: true,
            kind: MenuEntryKind::Standard,
        },
        MenuEntry {
            id: MENU_ID_TOGGLE_PAUSE,
            label: pause_label(display.flags).to_string(),
            enabled: true,
            visible: true,
            kind: MenuEntryKind::Standard,
        },
        MenuEntry {
            id: MENU_ID_PAUSE_ONE_HOUR,
            label: LABEL_PAUSE_ONE_HOUR.to_string(),
            enabled: true,
            visible: true,
            kind: MenuEntryKind::Standard,
        },
        MenuEntry {
            id: MENU_ID_PAUSE_UNTIL_TOMORROW,
            label: LABEL_PAUSE_UNTIL_TOMORROW.to_string(),
            enabled: true,
            visible: true,
            kind: MenuEntryKind::Standard,
        },
        MenuEntry {
            id: MENU_ID_SEPARATOR,
            label: String::new(),
            enabled: false,
            visible: true,
            kind: MenuEntryKind::Separator,
        },
        MenuEntry {
            id: MENU_ID_PROGRESS,
            label: display.progress_line.clone(),
            enabled: false,
            visible: progress_visible(display),
            kind: MenuEntryKind::Standard,
        },
        MenuEntry {
            id: MENU_ID_SEPARATOR_QUIT,
            label: String::new(),
            enabled: false,
            visible: true,
            kind: MenuEntryKind::Separator,
        },
        MenuEntry {
            id: MENU_ID_QUIT,
            label: LABEL_QUIT.to_string(),
            enabled: true,
            visible: true,
            kind: MenuEntryKind::Standard,
        },
    ]
}

/// Action dispatched by clicking the menu item with `id`, if any.
#[must_use]
pub fn action_for_menu_id(id: i32) -> Option<StatusAction> {
    match id {
        MENU_ID_OPEN => Some(StatusAction::Open),
        MENU_ID_BACKUP_NOW => Some(StatusAction::BackupNow),
        MENU_ID_TOGGLE_PAUSE => Some(StatusAction::TogglePause),
        MENU_ID_PAUSE_ONE_HOUR => Some(StatusAction::PauseOneHour),
        MENU_ID_PAUSE_UNTIL_TOMORROW => Some(StatusAction::PauseUntilTomorrow),
        MENU_ID_QUIT => Some(StatusAction::Quit),
        _ => None,
    }
}

/// Full `DBusMenu` layout tree for `display` (root id
/// [`MENU_ID_ROOT`] with `children-display: submenu`).
#[must_use]
pub fn layout_root(display: &StatusDisplay) -> LayoutNode {
    let children = menu_entries(display).iter().map(layout_entry).collect();
    LayoutNode {
        id: MENU_ID_ROOT,
        properties: vec![(
            "children-display".to_string(),
            MenuPropertyValue::Str("submenu".to_string()),
        )],
        children,
    }
}

fn layout_entry(entry: &MenuEntry) -> LayoutNode {
    let properties = match &entry.kind {
        MenuEntryKind::Separator => vec![
            (
                "type".to_string(),
                MenuPropertyValue::Str("separator".to_string()),
            ),
            (
                "visible".to_string(),
                MenuPropertyValue::Bool(entry.visible),
            ),
        ],
        MenuEntryKind::Standard => vec![
            (
                "label".to_string(),
                MenuPropertyValue::Str(entry.label.clone()),
            ),
            (
                "enabled".to_string(),
                MenuPropertyValue::Bool(entry.enabled),
            ),
            (
                "visible".to_string(),
                MenuPropertyValue::Bool(entry.visible),
            ),
            (
                "type".to_string(),
                MenuPropertyValue::Str("standard".to_string()),
            ),
        ],
    };
    LayoutNode {
        id: entry.id,
        properties,
        children: Vec::new(),
    }
}

/// Find a layout node by id anywhere in the tree.
#[must_use]
pub fn layout_node(root: &LayoutNode, id: i32) -> Option<&LayoutNode> {
    if root.id == id {
        return Some(root);
    }
    root.children
        .iter()
        .find_map(|child| layout_node(child, id))
}

/// All layout nodes in deterministic pre-order (root first).
#[must_use]
pub fn layout_nodes(root: &LayoutNode) -> Vec<&LayoutNode> {
    let mut nodes = Vec::new();
    collect_layout_nodes(root, &mut nodes);
    nodes
}

fn collect_layout_nodes<'a>(node: &'a LayoutNode, nodes: &mut Vec<&'a LayoutNode>) {
    nodes.push(node);
    for child in &node.children {
        collect_layout_nodes(child, nodes);
    }
}

#[cfg(target_os = "linux")]
pub(crate) use service::{start, SniRuntime, StartResult};

#[cfg(target_os = "linux")]
mod service {
    // zbus's `#[interface]` and property-change generators require `&self`
    // receivers, owned argument types, and original parameter names; allow
    // the pedantic lints those signatures would otherwise trip.
    #![allow(
        clippy::needless_pass_by_value,
        clippy::type_complexity,
        clippy::unused_self,
        clippy::used_underscore_binding
    )]

    use std::collections::{HashMap, VecDeque};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use zbus::blocking::Connection;
    use zbus::object_server::SignalEmitter;
    use zbus::zvariant::{ObjectPath, OwnedValue, Structure, Value};
    use zbus::{fdo, interface};

    use crate::statusbar::{StatusAction, StatusDisplay};

    use super::{
        action_for_menu_id, icon_name, layout_node, layout_nodes, layout_root, sni_status,
        tooltip_description, tooltip_title, LayoutNode, MenuPropertyValue, ITEM_ID, MENU_ID_ROOT,
        MENU_OBJECT_PATH, SNI_OBJECT_PATH, SNI_SERVICE_NAME_PREFIX, WATCHER_INTERFACE,
        WATCHER_PATH, WATCHER_SERVICE,
    };

    type IconPixmap = (i32, i32, Vec<u8>);
    type ToolTip = (String, Vec<IconPixmap>, String, String);
    type MenuLayout = (i32, HashMap<String, OwnedValue>, Vec<OwnedValue>);

    /// Bound on queued tray actions (a burst keeps the queue bounded while
    /// preserving click order, like the macOS shim).
    const MAX_QUEUED_ACTIONS: usize = 32;
    /// How long startup waits for the tray thread's bus probe.
    const READY_TIMEOUT: Duration = Duration::from_secs(2);

    struct Shared {
        display: Mutex<StatusDisplay>,
        actions: Mutex<VecDeque<StatusAction>>,
        revision: AtomicU32,
    }

    impl Shared {
        fn new() -> Self {
            Self {
                display: Mutex::new(default_display()),
                actions: Mutex::new(VecDeque::new()),
                revision: AtomicU32::new(1),
            }
        }

        fn display(&self) -> StatusDisplay {
            self.display
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        fn set_display(&self, next: StatusDisplay) -> bool {
            let mut current = self.display.lock().unwrap_or_else(PoisonError::into_inner);
            if *current == next {
                return false;
            }
            *current = next;
            self.revision.fetch_add(1, Ordering::Relaxed);
            true
        }

        fn revision(&self) -> u32 {
            self.revision.load(Ordering::Relaxed)
        }

        fn push_action(&self, action: StatusAction) {
            let mut actions = self.actions.lock().unwrap_or_else(PoisonError::into_inner);
            if actions.len() < MAX_QUEUED_ACTIONS {
                actions.push_back(action);
            }
        }

        fn take_action(&self) -> Option<StatusAction> {
            self.actions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front()
        }

        fn clear_actions(&self) {
            self.actions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
        }
    }

    fn default_display() -> StatusDisplay {
        StatusDisplay {
            title: "Limnium".to_string(),
            status_line: String::new(),
            progress_line: String::new(),
            tooltip: "Limnium".to_string(),
            flags: 0,
        }
    }

    fn owned_value(value: &MenuPropertyValue) -> OwnedValue {
        match value {
            MenuPropertyValue::Str(text) => OwnedValue::try_from(Value::from(text.as_str()))
                .unwrap_or_else(|_| OwnedValue::from(false)),
            MenuPropertyValue::Bool(flag) => OwnedValue::from(*flag),
        }
    }

    fn property_map(node: &LayoutNode, filter: &[String]) -> HashMap<String, OwnedValue> {
        let mut properties = HashMap::new();
        for (name, value) in &node.properties {
            if filter.is_empty() || filter.iter().any(|wanted| wanted == name) {
                properties.insert(name.clone(), owned_value(value));
            }
        }
        properties
    }

    fn layout_tuple(node: &LayoutNode, recursion_depth: i32, filter: &[String]) -> MenuLayout {
        let children = if recursion_depth == 0 {
            Vec::new()
        } else {
            let next_depth = if recursion_depth < 0 {
                recursion_depth
            } else {
                recursion_depth - 1
            };
            node.children
                .iter()
                .map(|child| layout_variant(child, next_depth, filter))
                .collect()
        };
        (node.id, property_map(node, filter), children)
    }

    fn layout_variant(node: &LayoutNode, recursion_depth: i32, filter: &[String]) -> OwnedValue {
        let tuple = layout_tuple(node, recursion_depth, filter);
        OwnedValue::try_from(Structure::from(tuple)).unwrap_or_else(|_| OwnedValue::from(node.id))
    }

    struct StatusNotifierItem {
        shared: Arc<Shared>,
    }

    #[interface(name = "org.kde.StatusNotifierItem")]
    impl StatusNotifierItem {
        #[zbus(property)]
        fn category(&self) -> &'static str {
            "ApplicationStatus"
        }

        #[zbus(property)]
        fn id(&self) -> &'static str {
            ITEM_ID
        }

        #[zbus(property)]
        fn title(&self) -> String {
            self.shared.display().title
        }

        #[zbus(property)]
        fn status(&self) -> &'static str {
            sni_status(self.shared.display().flags)
        }

        #[zbus(property)]
        fn window_id(&self) -> i32 {
            0
        }

        #[zbus(property)]
        fn icon_name(&self) -> &'static str {
            icon_name(self.shared.display().flags)
        }

        #[zbus(property)]
        fn icon_pixmap(&self) -> Vec<IconPixmap> {
            Vec::new()
        }

        #[zbus(property)]
        fn overlay_icon_name(&self) -> &'static str {
            ""
        }

        #[zbus(property)]
        fn overlay_icon_pixmap(&self) -> Vec<IconPixmap> {
            Vec::new()
        }

        #[zbus(property)]
        fn attention_icon_name(&self) -> &'static str {
            ""
        }

        #[zbus(property)]
        fn attention_icon_pixmap(&self) -> Vec<IconPixmap> {
            Vec::new()
        }

        #[zbus(property)]
        fn attention_movie_name(&self) -> &'static str {
            ""
        }

        #[zbus(property)]
        fn tool_tip(&self) -> ToolTip {
            let display = self.shared.display();
            (
                icon_name(display.flags).to_string(),
                Vec::new(),
                tooltip_title(&display),
                tooltip_description(&display),
            )
        }

        #[zbus(property)]
        fn item_is_menu(&self) -> bool {
            false
        }

        #[zbus(property)]
        fn menu(&self) -> ObjectPath<'static> {
            ObjectPath::from_static_str_unchecked(MENU_OBJECT_PATH)
        }

        fn activate(&self, _x: i32, _y: i32) {
            self.shared.push_action(StatusAction::Open);
        }

        fn secondary_activate(&self, _x: i32, _y: i32) {}

        fn context_menu(&self, _x: i32, _y: i32) {}

        fn scroll(&self, _delta: i32, _orientation: &str) {}

        #[zbus(signal)]
        async fn new_title(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

        #[zbus(signal)]
        async fn new_icon(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

        #[zbus(signal)]
        async fn new_attention_icon(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

        #[zbus(signal)]
        async fn new_overlay_icon(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

        #[zbus(signal)]
        async fn new_tool_tip(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

        #[zbus(signal)]
        async fn new_status(emitter: &SignalEmitter<'_>, status: &str) -> zbus::Result<()>;
    }

    struct Menu {
        shared: Arc<Shared>,
    }

    #[interface(name = "com.canonical.dbusmenu")]
    impl Menu {
        #[zbus(property)]
        fn version(&self) -> u32 {
            3
        }

        #[zbus(property)]
        fn status(&self) -> &'static str {
            "normal"
        }

        #[zbus(property)]
        fn text_direction(&self) -> &'static str {
            "ltr"
        }

        fn get_layout(
            &self,
            parent_id: i32,
            recursion_depth: i32,
            property_names: Vec<String>,
        ) -> (u32, MenuLayout) {
            let revision = self.shared.revision();
            let display = self.shared.display();
            let root = layout_root(&display);
            if parent_id == MENU_ID_ROOT {
                return (
                    revision,
                    layout_tuple(&root, recursion_depth, &property_names),
                );
            }
            match layout_node(&root, parent_id) {
                Some(node) => (revision, layout_tuple(node, 0, &property_names)),
                None => (revision, (parent_id, HashMap::new(), Vec::new())),
            }
        }

        fn get_group_properties(
            &self,
            ids: Vec<i32>,
            property_names: Vec<String>,
        ) -> Vec<(i32, HashMap<String, OwnedValue>)> {
            let display = self.shared.display();
            let root = layout_root(&display);
            let mut properties = Vec::new();
            if ids.is_empty() {
                for node in layout_nodes(&root) {
                    properties.push((node.id, property_map(node, &property_names)));
                }
            } else {
                for id in ids {
                    if let Some(node) = layout_node(&root, id) {
                        properties.push((id, property_map(node, &property_names)));
                    }
                }
            }
            properties
        }

        fn get_property(&self, id: i32, property_name: String) -> Result<OwnedValue, fdo::Error> {
            let display = self.shared.display();
            let root = layout_root(&display);
            let node = layout_node(&root, id)
                .ok_or_else(|| fdo::Error::InvalidArgs(format!("unknown DBusMenu item id {id}")))?;
            let (_, value) = node
                .properties
                .iter()
                .find(|(name, _)| *name == property_name)
                .ok_or_else(|| fdo::Error::UnknownProperty(property_name.clone()))?;
            Ok(owned_value(value))
        }

        fn event(&self, id: i32, event_id: &str, _data: OwnedValue, _timestamp: u32) {
            if event_id == "clicked" {
                if let Some(action) = action_for_menu_id(id) {
                    self.shared.push_action(action);
                }
            }
        }

        fn event_group(&self, events: Vec<(i32, String, OwnedValue, u32)>) -> Vec<i32> {
            for (id, event_id, data, timestamp) in events {
                self.event(id, &event_id, data, timestamp);
            }
            Vec::new()
        }

        fn about_to_show(&self, _id: i32) -> bool {
            false
        }

        fn about_to_show_group(&self, _ids: Vec<i32>) -> (Vec<i32>, Vec<i32>) {
            (Vec::new(), Vec::new())
        }

        #[zbus(signal)]
        async fn layout_updated(
            emitter: &SignalEmitter<'_>,
            revision: u32,
            parent: i32,
        ) -> zbus::Result<()>;
    }

    enum Command {
        Enable(bool, Sender<Result<(), String>>),
        Update(StatusDisplay, Sender<Result<(), String>>),
    }

    /// Handle to the background `StatusNotifierItem` service thread.
    pub struct SniRuntime {
        tx: Sender<Command>,
        shared: Arc<Shared>,
    }

    /// Outcome of probing for a usable `StatusNotifierItem` host.
    pub enum StartResult {
        /// A session bus and `StatusNotifierItem` watcher were found; the
        /// service thread is running.
        Active(SniRuntime),
        /// No D-Bus session bus (headless / non-desktop session).
        Unavailable,
        /// A session bus exists but the tray host or service failed.
        Failed(String),
    }

    impl SniRuntime {
        /// Create or destroy the tray item (idempotent).
        pub(crate) fn enable(&self, enabled: bool) -> Result<(), String> {
            self.call(|reply| Command::Enable(enabled, reply))
        }

        /// Push one display to the tray item's properties and menu.
        pub(crate) fn update(&self, display: &StatusDisplay) -> Result<(), String> {
            let display = display.clone();
            self.call(move |reply| Command::Update(display, reply))
        }

        /// Pop the next queued tray action, if any.
        pub(crate) fn take_action(&self) -> Option<StatusAction> {
            self.shared.take_action()
        }

        fn call(
            &self,
            build: impl FnOnce(Sender<Result<(), String>>) -> Command,
        ) -> Result<(), String> {
            let (reply_tx, reply_rx) = mpsc::channel();
            self.tx
                .send(build(reply_tx))
                .map_err(|_| "tray service thread is not running".to_string())?;
            reply_rx
                .recv()
                .map_err(|_| "tray service thread stopped without replying".to_string())?
        }
    }

    enum StartError {
        Unavailable,
        Failed(String),
    }

    /// Probe the session bus for a `StatusNotifierItem` watcher and, when
    /// found, start the background service thread.
    pub(crate) fn start() -> StartResult {
        let shared = Arc::new(Shared::new());
        let (tx, rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let thread_shared = Arc::clone(&shared);
        let spawned = std::thread::Builder::new()
            .name("limnium-tray".to_string())
            .spawn(move || service_main(thread_shared, &rx, &ready_tx));
        if let Err(error) = spawned {
            return StartResult::Failed(format!("cannot start tray thread: {error}"));
        }
        match ready_rx.recv_timeout(READY_TIMEOUT) {
            Ok(Ok(())) => StartResult::Active(SniRuntime { tx, shared }),
            Ok(Err(StartError::Unavailable)) => StartResult::Unavailable,
            Ok(Err(StartError::Failed(message))) => StartResult::Failed(message),
            Err(_) => StartResult::Failed("tray service did not report readiness".to_string()),
        }
    }

    struct TrayService {
        shared: Arc<Shared>,
        connection: Option<Connection>,
        service_name: String,
        registered: bool,
    }

    fn service_main(
        shared: Arc<Shared>,
        rx: &Receiver<Command>,
        ready: &Sender<Result<(), StartError>>,
    ) {
        let Ok(connection) = Connection::session() else {
            let _ = ready.send(Err(StartError::Unavailable));
            return;
        };
        match watcher_available(&connection) {
            Ok(true) => {}
            Ok(false) => {
                let _ = ready.send(Err(StartError::Failed(format!(
                    "no StatusNotifierItem host ({WATCHER_SERVICE}) is running on the session bus"
                ))));
                return;
            }
            Err(error) => {
                let _ = ready.send(Err(StartError::Failed(format!(
                    "cannot query {WATCHER_SERVICE}: {error}"
                ))));
                return;
            }
        }
        let mut service = TrayService {
            shared,
            connection: Some(connection),
            service_name: format!("{SNI_SERVICE_NAME_PREFIX}-{}-1", std::process::id()),
            registered: false,
        };
        let _ = ready.send(Ok(()));
        while let Ok(command) = rx.recv() {
            match command {
                Command::Enable(enabled, reply) => {
                    let result = if enabled {
                        service.enable()
                    } else {
                        service.disable();
                        Ok(())
                    };
                    let _ = reply.send(result);
                }
                Command::Update(display, reply) => {
                    let changed = service.shared.set_display(display);
                    let result = if changed && service.registered {
                        service.notify_changed()
                    } else {
                        Ok(())
                    };
                    let _ = reply.send(result);
                }
            }
        }
    }

    fn watcher_available(connection: &Connection) -> Result<bool, String> {
        let reply = connection
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "NameHasOwner",
                &(WATCHER_SERVICE,),
            )
            .map_err(|error| error.to_string())?;
        reply
            .body()
            .deserialize::<bool>()
            .map_err(|error| error.to_string())
    }

    fn emit(result: zbus::Result<()>, signal: &str) -> Result<(), String> {
        result.map_err(|error| format!("tray {signal} signal failed: {error}"))
    }

    impl TrayService {
        fn enable(&mut self) -> Result<(), String> {
            if self.registered {
                return Ok(());
            }
            if self.connection.is_none() {
                let connection = Connection::session()
                    .map_err(|error| format!("cannot connect to the D-Bus session bus: {error}"))?;
                self.connection = Some(connection);
            }
            let Some(connection) = self.connection.as_ref() else {
                return Err("tray connection is unavailable".to_string());
            };
            let object_server = connection.object_server();
            object_server
                .at(
                    SNI_OBJECT_PATH,
                    StatusNotifierItem {
                        shared: Arc::clone(&self.shared),
                    },
                )
                .map_err(|error| format!("cannot export {SNI_OBJECT_PATH}: {error}"))?;
            object_server
                .at(
                    MENU_OBJECT_PATH,
                    Menu {
                        shared: Arc::clone(&self.shared),
                    },
                )
                .map_err(|error| format!("cannot export {MENU_OBJECT_PATH}: {error}"))?;
            connection
                .request_name(self.service_name.as_str())
                .map_err(|error| format!("cannot acquire {}: {error}", self.service_name))?;
            connection
                .call_method(
                    Some(WATCHER_SERVICE),
                    WATCHER_PATH,
                    Some(WATCHER_INTERFACE),
                    "RegisterStatusNotifierItem",
                    &(self.service_name.as_str(),),
                )
                .map_err(|error| format!("cannot register with {WATCHER_SERVICE}: {error}"))?;
            self.registered = true;
            self.notify_changed()
        }

        fn disable(&mut self) {
            self.registered = false;
            self.shared.clear_actions();
            // Dropping the connection closes the session-bus socket: the
            // well-known name is released and the watcher sees the item
            // disappear.
            self.connection = None;
        }

        fn notify_changed(&self) -> Result<(), String> {
            let Some(connection) = &self.connection else {
                return Ok(());
            };
            let object_server = connection.object_server();
            let sni_ref = object_server
                .interface::<_, StatusNotifierItem>(SNI_OBJECT_PATH)
                .map_err(|error| format!("StatusNotifierItem interface unavailable: {error}"))?;
            let menu_ref = object_server
                .interface::<_, Menu>(MENU_OBJECT_PATH)
                .map_err(|error| format!("DBusMenu interface unavailable: {error}"))?;

            let display = self.shared.display();
            let sni_emitter = sni_ref.signal_emitter();
            {
                let iface = sni_ref.get();
                emit(
                    zbus::block_on(iface.title_changed(sni_emitter)),
                    "PropertiesChanged(Title)",
                )?;
                emit(
                    zbus::block_on(iface.status_changed(sni_emitter)),
                    "PropertiesChanged(Status)",
                )?;
                emit(
                    zbus::block_on(iface.icon_name_changed(sni_emitter)),
                    "PropertiesChanged(IconName)",
                )?;
                emit(
                    zbus::block_on(iface.tool_tip_changed(sni_emitter)),
                    "PropertiesChanged(ToolTip)",
                )?;
            }
            emit(
                zbus::block_on(StatusNotifierItemSignals::new_title(sni_emitter)),
                "NewTitle",
            )?;
            emit(
                zbus::block_on(StatusNotifierItemSignals::new_icon(sni_emitter)),
                "NewIcon",
            )?;
            emit(
                zbus::block_on(StatusNotifierItemSignals::new_tool_tip(sni_emitter)),
                "NewToolTip",
            )?;
            emit(
                zbus::block_on(StatusNotifierItemSignals::new_status(
                    sni_emitter,
                    sni_status(display.flags),
                )),
                "NewStatus",
            )?;

            let revision = self.shared.revision();
            emit(
                zbus::block_on(MenuSignals::layout_updated(
                    menu_ref.signal_emitter(),
                    revision,
                    MENU_ID_ROOT,
                )),
                "LayoutUpdated",
            )?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statusbar::{FLAG_AT_RISK, FLAG_BACKING_UP, FLAG_OFFLINE, FLAG_PAUSED};

    fn display(flags: i32) -> StatusDisplay {
        StatusDisplay {
            title: "Limnium".to_string(),
            status_line: "Protected · last snapshot 4 m ago".to_string(),
            progress_line: String::new(),
            tooltip: "Limnium — Protected".to_string(),
            flags,
        }
    }

    #[test]
    fn sni_status_and_icon_map_state_flags() {
        assert_eq!(sni_status(0), "Active");
        assert_eq!(sni_status(FLAG_OFFLINE), "NeedsAttention");
        assert_eq!(sni_status(FLAG_AT_RISK), "NeedsAttention");
        assert_eq!(icon_name(0), ICON_NAME);
        assert_eq!(icon_name(FLAG_AT_RISK), ICON_NAME_AT_RISK);
        assert_eq!(icon_name(FLAG_OFFLINE), ICON_NAME_OFFLINE);
    }

    #[test]
    fn tooltip_and_status_line_helpers_fallback_to_title() {
        let mut status = display(0);
        assert_eq!(tooltip_title(&status), "Limnium");
        assert_eq!(tooltip_description(&status), "Limnium — Protected");
        status.status_line.clear();
        status.tooltip.clear();
        assert_eq!(status_line_or_title(&status), "Limnium");
        assert_eq!(tooltip_description(&status), "Limnium");
    }

    #[test]
    fn menu_entries_mirror_macos_labels_and_actions() {
        let display = display(0);
        let entries = menu_entries(&display);
        let ids: Vec<i32> = entries.iter().map(|entry| entry.id).collect();
        assert_eq!(
            ids,
            vec![
                MENU_ID_STATUS,
                MENU_ID_OPEN,
                MENU_ID_BACKUP_NOW,
                MENU_ID_TOGGLE_PAUSE,
                MENU_ID_PAUSE_ONE_HOUR,
                MENU_ID_PAUSE_UNTIL_TOMORROW,
                MENU_ID_SEPARATOR,
                MENU_ID_PROGRESS,
                MENU_ID_SEPARATOR_QUIT,
                MENU_ID_QUIT
            ],
            "menu order is deterministic"
        );
        assert_eq!(entries[0].label, "Protected · last snapshot 4 m ago");
        assert!(!entries[0].enabled, "status line is disabled");
        assert_eq!(entries[1].label, "Open Limnium");
        assert_eq!(entries[2].label, "Back Up Now");
        assert_eq!(entries[3].label, "Pause");
        assert_eq!(entries[4].label, LABEL_PAUSE_ONE_HOUR);
        assert_eq!(entries[5].label, LABEL_PAUSE_UNTIL_TOMORROW);
        assert_eq!(entries[6].kind, MenuEntryKind::Separator);
        assert!(!entries[7].visible, "progress hidden while idle");
        assert_eq!(entries[8].kind, MenuEntryKind::Separator);
        assert_eq!(entries[9].label, LABEL_QUIT);
        assert_eq!(action_for_menu_id(MENU_ID_OPEN), Some(StatusAction::Open));
        assert_eq!(
            action_for_menu_id(MENU_ID_BACKUP_NOW),
            Some(StatusAction::BackupNow)
        );
        assert_eq!(
            action_for_menu_id(MENU_ID_TOGGLE_PAUSE),
            Some(StatusAction::TogglePause)
        );
        assert_eq!(
            action_for_menu_id(MENU_ID_PAUSE_ONE_HOUR),
            Some(StatusAction::PauseOneHour)
        );
        assert_eq!(
            action_for_menu_id(MENU_ID_PAUSE_UNTIL_TOMORROW),
            Some(StatusAction::PauseUntilTomorrow)
        );
        assert_eq!(action_for_menu_id(MENU_ID_QUIT), Some(StatusAction::Quit));
        assert_eq!(action_for_menu_id(MENU_ID_STATUS), None);
        assert_eq!(action_for_menu_id(MENU_ID_SEPARATOR), None);
        assert_eq!(action_for_menu_id(MENU_ID_SEPARATOR_QUIT), None);
        assert_eq!(action_for_menu_id(MENU_ID_PROGRESS), None);
        assert_eq!(action_for_menu_id(99), None);
    }

    #[test]
    fn paused_and_progress_states_update_menu_entries() {
        let mut status = display(FLAG_PAUSED | FLAG_BACKING_UP);
        status.progress_line = "Backing up · 4 / 10 files".to_string();
        let entries = menu_entries(&status);
        assert_eq!(entries[3].label, "Resume", "paused flips pause label");
        assert!(entries[7].visible, "progress visible while backing up");
        assert_eq!(entries[7].label, "Backing up · 4 / 10 files");
        assert!(progress_visible(&status), "backing up with progress text");

        status.progress_line.clear();
        assert!(
            !progress_visible(&status),
            "backing up without progress text stays hidden"
        );
        status.flags = 0;
        status.progress_line = "Backing up · 4 / 10 files".to_string();
        assert!(
            !progress_visible(&status),
            "progress text without the backing-up flag stays hidden"
        );
    }

    #[test]
    fn layout_tree_is_deterministic_and_findable() {
        let status = display(0);
        let root = layout_root(&status);
        assert_eq!(root.id, MENU_ID_ROOT);
        assert_eq!(
            root.property("children-display"),
            Some(&MenuPropertyValue::Str("submenu".to_string()))
        );
        assert_eq!(root.children.len(), 10, "ten top-level menu entries");
        let open = layout_node(&root, MENU_ID_OPEN).expect("open node");
        assert_eq!(
            open.property("label"),
            Some(&MenuPropertyValue::Str("Open Limnium".to_string()))
        );
        assert_eq!(
            open.property("enabled"),
            Some(&MenuPropertyValue::Bool(true))
        );
        let separator = layout_node(&root, MENU_ID_SEPARATOR).expect("separator node");
        assert_eq!(
            separator.property("type"),
            Some(&MenuPropertyValue::Str("separator".to_string()))
        );
        assert_eq!(
            layout_nodes(&root).len(),
            11,
            "root plus ten entries in pre-order"
        );
        assert!(layout_node(&root, 99).is_none(), "unknown id not found");
    }
}

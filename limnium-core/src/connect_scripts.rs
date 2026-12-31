//! NBD and iSCSI client connection scripts for read-only snapshot
//! exports (#305).
//!
//! `limnium export nbd-scripts --snapshot N --listen unix:/path --out
//! DIR` writes deterministic shell scripts that connect the local host to
//! an exported `limnium export nbd` device (`/dev/nbd0`), mount it
//! read-only, and optionally bridge it to an iSCSI target with
//! `targetcli` or log in from another host with `iscsiadm`.
//!
//! Generated scripts never embed bearer tokens. When the NBD server
//! requires a token, a pure-Python stdlib relay (`nbd_auth_proxy.py`)
//! reads `LIMNIUM_NBD_TOKEN` from the environment and sends the
//! `Bearer <token>` preamble to the server before relaying bytes over a
//! temporary Unix socket for `nbd-client`.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::nbd::{NbdListen, NBD_DEFAULT_EXPORT_NAME};

/// Format tag in reports.
pub const NBD_SCRIPTS_FORMAT: &str = "nbd-connect-scripts";
/// Environment variable read by the auth proxy.
pub const NBD_TOKEN_ENV: &str = "LIMNIUM_NBD_TOKEN";

/// Connection parameters for script generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NbdConnectConfig {
    /// Listener address of `limnium export nbd`: `host:port` or `unix:/path`.
    pub listen: String,
    /// NBD export name (default `limnium`).
    #[serde(default = "default_export_name")]
    pub export_name: String,
    /// Whether the server requires a bearer token preamble.
    #[serde(default)]
    pub auth_required: bool,
    /// Snapshot sequence number (script metadata only).
    #[serde(default)]
    pub snapshot: u64,
}

fn default_export_name() -> String {
    NBD_DEFAULT_EXPORT_NAME.to_string()
}

impl Default for NbdConnectConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:10809".to_string(),
            export_name: NBD_DEFAULT_EXPORT_NAME.to_string(),
            auth_required: false,
            snapshot: 0,
        }
    }
}

/// One generated script or documentation file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptFile {
    pub name: String,
    pub executable: bool,
    pub contents: String,
}

/// Outcome of writing a connection-script bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptBundleReport {
    pub format: String,
    pub snapshot: u64,
    pub listen: String,
    pub export_name: String,
    pub auth_required: bool,
    pub out: String,
    pub files: Vec<String>,
    pub total_bytes: u64,
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn validate_export_name(name: &str) -> Result<()> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !valid {
        return Err(VaultError::InvalidInput(format!(
            "NBD export name must be 1-64 characters of [A-Za-z0-9._-]: `{name}`"
        )));
    }
    Ok(())
}

#[allow(clippy::uninlined_format_args)]
fn auth_proxy_script() -> String {
    format!(
        r#"#!/usr/bin/env python3
"""Pure-stdlib NBD auth relay for Limnium (#305).

Connects to a Limnium NBD export, sends `Bearer <token>\n` from the
environment variable named by --token-env, then relays bytes between
a local Unix socket (or TCP port) and the upstream server. The token is
never written to disk or printed.
"""
import argparse
import os
import socket
import sys
import threading


def parse_args():
    parser = argparse.ArgumentParser(description="Limnium NBD auth relay")
    parser.add_argument("--listen-unix", help="local Unix socket path")
    parser.add_argument("--connect-unix", help="upstream Unix socket path")
    parser.add_argument("--connect-host", help="upstream TCP host")
    parser.add_argument("--connect-port", type=int, help="upstream TCP port")
    parser.add_argument("--token-env", default="{token_env}")
    return parser.parse_args()


def connect_upstream(args):
    if args.connect_unix:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.connect(args.connect_unix)
        return sock
    if not args.connect_host or not args.connect_port:
        sys.exit("proxy needs --connect-unix or --connect-host/--connect-port")
    sock = socket.create_connection((args.connect_host, args.connect_port), timeout=30)
    return sock


def pump(source, target, stop):
    try:
        while not stop.is_set():
            data = source.recv(65536)
            if not data:
                break
            target.sendall(data)
    except OSError:
        pass
    finally:
        stop.set()
        for sock in (source, target):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def relay(client, upstream):
    stop = threading.Event()
    first = threading.Thread(target=pump, args=(client, upstream, stop), daemon=True)
    second = threading.Thread(target=pump, args=(upstream, client, stop), daemon=True)
    first.start()
    second.start()
    first.join()
    second.join()
    client.close()
    upstream.close()


def main():
    args = parse_args()
    token = os.environ.get(args.token_env)
    if not token:
        sys.exit("missing token: set the environment variable configured by --token-env")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    if os.path.exists(args.listen_unix):
        os.unlink(args.listen_unix)
    server.bind(args.listen_unix)
    server.listen(1)
    try:
        client, _ = server.accept()
        upstream = connect_upstream(args)
        upstream.sendall(("Bearer " + token + "\n").encode("utf-8"))
        relay(client, upstream)
    finally:
        server.close()
        try:
            os.unlink(args.listen_unix)
        except OSError:
            pass


if __name__ == "__main__":
    main()
"#,
        token_env = NBD_TOKEN_ENV
    )
}

#[allow(clippy::format_push_string)]
fn linux_script(config: &NbdConnectConfig, listen: &NbdListen) -> String {
    let export = shell_quote(&config.export_name);
    let mut script = String::new();
    script.push_str("#!/bin/sh\n");
    script.push_str(&format!(
        "# Limnium read-only NBD client (#305) — snapshot {}\n",
        config.snapshot
    ));
    script.push_str("set -eu\n");
    script.push_str("DEV=\"${LIMNIUM_NBD_DEV:-/dev/nbd0}\"\n");
    script.push_str("MOUNT=\"${LIMNIUM_MOUNT:-/mnt/limnium}\"\n");
    script.push_str(&format!("EXPORT={export}\n"));
    script.push_str("sudo modprobe nbd max_part=8\n");
    if config.auth_required {
        script.push_str(&format!(
            ": \"${{{NBD_TOKEN_ENV}:?set {NBD_TOKEN_ENV} to the NBD bearer token}}\"\n"
        ));
        script.push_str("PROXY_DIR=\"$(mktemp -d)\"\n");
        script.push_str("PROXY_SOCK=\"$PROXY_DIR/nbd.sock\"\n");
        script.push_str("trap 'rm -rf \"$PROXY_DIR\"' EXIT INT TERM\n");
        script.push_str("SCRIPT_DIR=\"$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\"\n");
        match listen {
            NbdListen::Tcp(addr) => {
                let (host, port) = split_host_port(addr);
                script.push_str(&format!(
                    "python3 \"$SCRIPT_DIR/nbd_auth_proxy.py\" --listen-unix \"$PROXY_SOCK\" --connect-host {} --connect-port {} --token-env {NBD_TOKEN_ENV} &\n",
                    shell_quote(&host),
                    port
                ));
            }
            NbdListen::Unix(path) => {
                script.push_str(&format!(
                    "python3 \"$SCRIPT_DIR/nbd_auth_proxy.py\" --listen-unix \"$PROXY_SOCK\" --connect-unix {} --token-env {NBD_TOKEN_ENV} &\n",
                    shell_quote(&path.to_string_lossy())
                ));
            }
        }
        script.push_str("PROXY_PID=$!\n");
        script.push_str("i=0\nwhile [ ! -S \"$PROXY_SOCK\" ] && [ \"$i\" -lt 100 ]; do i=$((i+1)); sleep 0.05; done\n");
        script.push_str("sudo nbd-client -unix \"$PROXY_SOCK\" \"$DEV\" -N \"$EXPORT\"\n");
        script.push_str("kill \"$PROXY_PID\" 2>/dev/null || true\n");
    } else {
        match listen {
            NbdListen::Tcp(addr) => {
                let (host, port) = split_host_port(addr);
                script.push_str(&format!(
                    "sudo nbd-client {} {} \"$DEV\" -N \"$EXPORT\"\n",
                    shell_quote(&host),
                    port
                ));
            }
            NbdListen::Unix(path) => {
                script.push_str(&format!(
                    "sudo nbd-client -unix {} \"$DEV\" -N \"$EXPORT\"\n",
                    shell_quote(&path.to_string_lossy())
                ));
            }
        }
    }
    script.push_str("sudo partprobe \"$DEV\" 2>/dev/null || true\n");
    script.push_str("echo \"connected $DEV (read-only snapshot); mount with:\"\n");
    script.push_str("echo \"  sudo mount -o ro ${DEV}p1 $MOUNT\"\n");
    script
}

fn split_host_port(addr: &str) -> (String, u16) {
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((host, port)) = rest.split_once("]:") {
            return (format!("[{host}]"), port.parse().unwrap_or(10809));
        }
    }
    match addr.rsplit_once(':') {
        Some((host, port)) => (host.to_string(), port.parse().unwrap_or(10809)),
        None => (addr.to_string(), 10809),
    }
}

fn iscsi_gateway_script(config: &NbdConnectConfig) -> String {
    format!(
        r#"#!/bin/sh
# Limnium iSCSI gateway over the NBD-backed snapshot device (#305, snapshot {seq}).
# Exposes /dev/nbd0 (created by nbd-linux.sh) as an iSCSI LUN with
# targetcli. Read-only at the Limnium layer; enable CHAP authentication
# before exposing the portal beyond loopback.
set -eu
DEV="${{LIMNIUM_NBD_DEV:-/dev/nbd0}}"
IQN="${{LIMNIUM_ISCSI_IQN:-iqn.2026-12.com.limnium:restore-{seq}}}"
BACKSTORE="${{IQN##*:}}-lun"
command -v targetcli >/dev/null 2>&1 || {{ echo "targetcli is required (install targetcli-fb)" >&2; exit 1; }}
sudo targetcli /backstores/block create name="$BACKSTORE" dev="$DEV"
sudo targetcli /iscsi create "$IQN"
sudo targetcli "/iscsi/$IQN/tpg1/luns" create "/backstores/block/$BACKSTORE"
sudo targetcli "/iscsi/$IQN/tpg1/portals" create 0.0.0.0 3260
sudo targetcli "/iscsi/$IQN/tpg1" set attribute generate_node_acls=1
echo "iSCSI target $IQN ready on <host>:3260 (LUN backed by $DEV)"
"#,
        seq = config.snapshot
    )
}

fn iscsi_client_script(config: &NbdConnectConfig) -> String {
    format!(
        r#"#!/bin/sh
# Limnium iSCSI client (#305, snapshot {seq}).
# Set LIMNIUM_ISCSI_PORTAL (host:port, e.g. 10.0.0.5:3260) and optionally
# LIMNIUM_ISCSI_IQN, then run this script to discover, log in, and list
# the session block device.
set -eu
PORTAL="${{LIMNIUM_ISCSI_PORTAL:?set LIMNIUM_ISCSI_PORTAL to the iSCSI portal host:port}}"
IQN="${{LIMNIUM_ISCSI_IQN:-iqn.2026-12.com.limnium:restore-{seq}}}"
sudo iscsiadm -m discovery -t sendtargets -p "$PORTAL"
sudo iscsiadm -m node -T "$IQN" -p "$PORTAL" --login
sudo iscsiadm -m session -P 3
echo "logged in to $IQN on $PORTAL (find the LUN under /dev/disk/by-path/ip-$PORTAL-iscsi-$IQN-lun-0)"
"#,
        seq = config.snapshot
    )
}

fn readme(config: &NbdConnectConfig) -> String {
    format!(
        "# Limnium NBD/iSCSI connection scripts\n\n\
         Snapshot: {snapshot}  \n\
         NBD listener: `{listen}`  \n\
         Export name: `{export}`  \n\
         Auth token required: {auth}\n\n\
         ## Linux NBD\n\n\
         ```sh\n\
         export LIMNIUM_NBD_TOKEN=...   # only when auth is required\n\
         sh nbd-linux.sh\n\
         sudo mount -o ro /dev/nbd0p1 /mnt/limnium\n\
         ```\n\n\
         The device is read-only at the Limnium server (`limnium export nbd`).\n\
         When auth is required, `nbd_auth_proxy.py` (Python 3 stdlib only)\n\
         sends the bearer preamble from `$LIMNIUM_NBD_TOKEN` and relays bytes\n\
         over a temporary Unix socket; the token is never written to disk.\n\n\
         ## iSCSI bridge\n\n\
         ```sh\n\
         sh nbd-linux.sh\n\
         sh iscsi-gateway.sh    # Linux target with targetcli -> <host>:3260\n\
         # on the initiator:\n\
         LIMNIUM_ISCSI_PORTAL=host:3260 sh iscsi-client.sh\n\
         ```\n\n\
         Enable CHAP authentication in targetcli before exposing the portal on\n\
         an untrusted network. No credentials are embedded in these scripts.\n",
        snapshot = config.snapshot,
        listen = config.listen,
        export = config.export_name,
        auth = if config.auth_required { "yes" } else { "no" },
    )
}

/// Build the script bundle deterministically (no filesystem writes).
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for invalid listen addresses or
/// export names.
pub fn nbd_client_scripts(config: &NbdConnectConfig) -> Result<Vec<ScriptFile>> {
    let listen = NbdListen::parse(&config.listen)?;
    validate_export_name(&config.export_name)?;
    let mut files = vec![
        ScriptFile {
            name: "nbd-linux.sh".to_string(),
            executable: true,
            contents: linux_script(config, &listen),
        },
        ScriptFile {
            name: "iscsi-gateway.sh".to_string(),
            executable: true,
            contents: iscsi_gateway_script(config),
        },
        ScriptFile {
            name: "iscsi-client.sh".to_string(),
            executable: true,
            contents: iscsi_client_script(config),
        },
        ScriptFile {
            name: "README.md".to_string(),
            executable: false,
            contents: readme(config),
        },
    ];
    if config.auth_required {
        files.push(ScriptFile {
            name: "nbd_auth_proxy.py".to_string(),
            executable: true,
            contents: auth_proxy_script(),
        });
    }
    Ok(files)
}

/// Write the script bundle to `out` (directory). Existing non-empty
/// directories require `overwrite`.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for invalid configuration or an
/// existing non-empty directory without `overwrite`, or propagates I/O
/// errors.
pub fn write_nbd_client_scripts(
    out: &Path,
    config: &NbdConnectConfig,
    overwrite: bool,
) -> Result<ScriptBundleReport> {
    if out.exists() && !overwrite {
        let non_empty = out.is_file()
            || std::fs::read_dir(out).map_or(true, |mut entries| entries.next().is_some());
        if non_empty {
            return Err(VaultError::InvalidInput(format!(
                "{} already exists and is not empty; pass --overwrite to replace it",
                out.display()
            )));
        }
    }
    if out.exists() && out.is_file() {
        std::fs::remove_file(out)?;
    }
    std::fs::create_dir_all(out)?;
    let files = nbd_client_scripts(config)?;
    let mut names = Vec::new();
    let mut total_bytes = 0u64;
    for file in &files {
        let path = out.join(&file.name);
        std::fs::write(&path, file.contents.as_bytes())?;
        #[cfg(unix)]
        if file.executable {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
        }
        total_bytes = total_bytes.saturating_add(file.contents.len() as u64);
        names.push(file.name.clone());
    }
    Ok(ScriptBundleReport {
        format: NBD_SCRIPTS_FORMAT.to_string(),
        snapshot: config.snapshot,
        listen: config.listen.clone(),
        export_name: config.export_name.clone(),
        auth_required: config.auth_required,
        out: out.to_string_lossy().to_string(),
        files: names,
        total_bytes,
    })
}

/// Deterministic map of generated script names to contents (CLI/JSON).
///
/// # Errors
///
/// Same as [`nbd_client_scripts`].
pub fn nbd_client_scripts_map(config: &NbdConnectConfig) -> Result<BTreeMap<String, String>> {
    Ok(nbd_client_scripts(config)?
        .into_iter()
        .map(|file| (file.name, file.contents))
        .collect())
}

//! Read-only NBD export CLI (#252): `limnium export nbd`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Output, Stdio};
use std::time::Duration;

use serde_json::Value;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-nbd-cli-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn kill(mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn run(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run_json(args: &[&str], vault: &Path) -> Value {
    let out = run(args, vault);
    assert!(
        out.status.success(),
        "`limnium {}` failed ({}):\nstdout: {}\nstderr: {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "`limnium {}` did not print JSON ({error}): {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

const MARKER: &str = "hello from limnium nbd cli\n";

fn fixture(work: &Path) -> PathBuf {
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(src.join("docs")).expect("src tree");
    std::fs::write(src.join("docs/hello.txt"), MARKER.as_bytes()).expect("write marker");
    let mut payload = Vec::with_capacity(120 * 1024);
    let mut state: u32 = 0x51ED_270B;
    for _ in 0..120 * 1024 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        payload.push((state >> 24) as u8);
    }
    std::fs::write(src.join("blob.bin"), &payload).expect("write blob");
    run_json(&["init", "--json"], &vault);
    let entry = run_json(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "nbd",
            "--json",
        ],
        &vault,
    );
    assert_eq!(entry["seq"].as_u64(), Some(1));
    vault
}

fn start_nbd(
    args: &[&str],
    vault: &Path,
    envs: &[(&str, &str)],
) -> (ChildGuard, BufReader<ChildStdout>, Value) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_limnium"));
    command
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in envs {
        command.env(key, value);
    }
    let mut child = command.spawn().expect("spawn limnium export nbd");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let read = reader.read_line(&mut line).expect("read info line");
    if read == 0 {
        let status = child.wait().ok();
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        panic!("limnium export nbd exited before printing info ({status:?}): {stderr}");
    }
    let info: Value = serde_json::from_str(line.trim()).unwrap_or_else(|error| {
        panic!("info line is not JSON ({error}): {line:?}");
    });
    (ChildGuard(Some(child)), reader, info)
}

fn connect(addr: &str) -> TcpStream {
    let addr: SocketAddr = addr.parse().expect("socket addr");
    let stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    stream
}

fn read_greeting(stream: &mut impl Read) {
    let mut greeting = [0u8; 18];
    stream.read_exact(&mut greeting).expect("greeting");
    assert_eq!(&greeting[..8], b"NBDMAGIC");
    assert_eq!(&greeting[8..16], b"IHAVEOPT");
}

fn send_client_flags(stream: &mut impl Write, flags: u32) {
    stream.write_all(&flags.to_be_bytes()).expect("flags");
    stream.flush().expect("flush");
}

fn send_opt(stream: &mut impl Write, option: u32, payload: &[u8]) {
    stream.write_all(b"IHAVEOPT").expect("opt magic");
    stream.write_all(&option.to_be_bytes()).expect("opt");
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .expect("opt len");
    stream.write_all(payload).expect("opt payload");
    stream.flush().expect("flush");
}

/// Classic fixed-newstyle handshake using `NBD_OPT_EXPORT_NAME`.
fn export_name_handshake(stream: &mut (impl Read + Write), name: &str) -> (u64, u16) {
    read_greeting(stream);
    send_client_flags(stream, 1); // NBD_FLAG_C_FIXED_NEWSTYLE (no NO_ZEROES)
    send_opt(stream, 1, name.as_bytes());
    let mut reply = [0u8; 10 + 124];
    stream.read_exact(&mut reply).expect("export name reply");
    let size = u64::from_be_bytes(reply[0..8].try_into().unwrap());
    let flags = u16::from_be_bytes(reply[8..10].try_into().unwrap());
    assert!(reply[10..].iter().all(|byte| *byte == 0));
    (size, flags)
}

fn send_request(stream: &mut impl Write, command: u16, handle: u64, offset: u64, length: u32) {
    let mut request = [0u8; 28];
    request[0..4].copy_from_slice(&0x2560_9513u32.to_be_bytes());
    request[6..8].copy_from_slice(&command.to_be_bytes());
    request[8..16].copy_from_slice(&handle.to_be_bytes());
    request[16..24].copy_from_slice(&offset.to_be_bytes());
    request[24..28].copy_from_slice(&length.to_be_bytes());
    stream.write_all(&request).expect("request");
    stream.flush().expect("flush");
}

fn read_simple_reply(stream: &mut impl Read) -> (u32, u64) {
    let mut header = [0u8; 16];
    stream.read_exact(&mut header).expect("reply");
    assert_eq!(
        u32::from_be_bytes(header[0..4].try_into().unwrap()),
        0x6744_6698
    );
    (
        u32::from_be_bytes(header[4..8].try_into().unwrap()),
        u64::from_be_bytes(header[8..16].try_into().unwrap()),
    )
}

fn simple_read(stream: &mut (impl Read + Write), offset: u64, length: u32) -> Result<Vec<u8>, u32> {
    send_request(stream, 0, 1, offset, length);
    let (error, handle) = read_simple_reply(stream);
    assert_eq!(handle, 1);
    if error != 0 {
        return Err(error);
    }
    let mut data = vec![0u8; length as usize];
    stream.read_exact(&mut data).expect("data");
    Ok(data)
}

#[test]
fn nbd_export_cli_serves_snapshot_and_refuses_writes() {
    let work = workdir("cli");
    let _guard = Guard(work.clone());
    let vault = fixture(&work);
    let (guard, _stdout, info) = start_nbd(
        &[
            "export",
            "nbd",
            "--snapshot",
            "1",
            "--listen",
            "127.0.0.1:0",
            "--json",
        ],
        &vault,
        &[],
    );
    assert_eq!(info["snapshot"].as_u64(), Some(1));
    assert_eq!(info["export_name"].as_str(), Some("limnium"));
    assert_eq!(info["partition_offset"].as_u64(), Some(1024 * 1024));
    assert_eq!(info["files"].as_u64(), Some(2));
    assert_eq!(info["read_only"].as_bool(), Some(true));
    assert_eq!(info["auth_required"].as_bool(), Some(false));
    assert_eq!(info["dry_run"].as_bool(), Some(false));
    assert!(info["projected_cost"]["total_usd"].is_number());
    let listen = info["listen"].as_str().expect("listen").to_string();
    let size = info["size"].as_u64().expect("size");
    assert!(size >= 4 * 1024 * 1024);

    let mut stream = connect(&listen);
    let (served_size, flags) = export_name_handshake(&mut stream, "limnium");
    assert_eq!(served_size, size);
    assert_ne!(flags & 2, 0, "READ_ONLY flag advertised");
    assert_ne!(flags & 4, 0, "SEND_FLUSH flag advertised");

    let head = simple_read(&mut stream, 0, 1024).expect("read GPT head");
    assert_eq!(&head[510..512], &[0x55, 0xAA]);
    assert_eq!(&head[512..520], b"EFI PART");
    let superblock =
        simple_read(&mut stream, 1024 * 1024 + 1024, 4).expect("read EROFS superblock");
    assert_eq!(&superblock, &[0xE2, 0xE1, 0xF5, 0xE0]);

    // Out-of-range reads return EINVAL, writes return EPERM.
    assert_eq!(simple_read(&mut stream, size, 512), Err(22));
    send_request(&mut stream, 1, 2, 0, 4);
    stream.write_all(&[0xAA; 4]).expect("write payload");
    stream.flush().expect("flush");
    let (error, handle) = read_simple_reply(&mut stream);
    assert_eq!(error, 1, "writes refused with EPERM");
    assert_eq!(handle, 2);
    assert_eq!(
        simple_read(&mut stream, 0, 1024).expect("read after write"),
        head
    );

    // The exported partition carries the snapshot file bytes.
    let partition = 1024usize * 1024;
    let mut found = false;
    let mut offset = partition as u64;
    while offset < size {
        let chunk = (size - offset).min(256 * 1024) as u32;
        let part = simple_read(&mut stream, offset, chunk).expect("read image");
        if part
            .windows(MARKER.len())
            .any(|window| window == MARKER.as_bytes())
        {
            found = true;
            break;
        }
        offset += u64::from(chunk);
    }
    assert!(found, "restored marker missing from NBD image");
    drop(stream);
    guard.kill();
}

#[test]
fn nbd_export_cli_requires_bearer_token_when_configured() {
    let work = workdir("auth");
    let _guard = Guard(work.clone());
    let vault = fixture(&work);
    let (guard, _stdout, info) = start_nbd(
        &[
            "export",
            "nbd",
            "--snapshot",
            "1",
            "--listen",
            "127.0.0.1:0",
            "--auth-token-ref",
            "env:LIMNIUM_TEST_NBD_TOKEN",
            "--json",
        ],
        &vault,
        &[("LIMNIUM_TEST_NBD_TOKEN", "cli-secret-token")],
    );
    assert_eq!(info["auth_required"].as_bool(), Some(true));
    assert!(!info.to_string().contains("cli-secret-token"));
    let listen = info["listen"].as_str().expect("listen").to_string();

    // Wrong token: disconnected before any handshake bytes.
    let mut stream = connect(&listen);
    stream
        .write_all(b"Bearer wrong-token\n")
        .expect("wrong preamble");
    stream.flush().expect("flush");
    let mut greeting = [0u8; 18];
    match stream.read(&mut greeting) {
        Ok(0) => {}
        Ok(read) => panic!("unauthorized client received {read} handshake bytes"),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            ) => {}
        Err(error) => panic!("unexpected read error after rejection: {error}"),
    }
    drop(stream);

    // Correct token: handshake succeeds and serves the image.
    let mut stream = connect(&listen);
    stream
        .write_all(b"Bearer cli-secret-token\n")
        .expect("preamble");
    stream.flush().expect("flush");
    let (size, flags) = export_name_handshake(&mut stream, "");
    assert!(size >= 4 * 1024 * 1024);
    assert_ne!(flags & 2, 0);
    let head = simple_read(&mut stream, 0, 512).expect("read");
    assert_eq!(&head[510..512], &[0x55, 0xAA]);
    drop(stream);
    guard.kill();
}

#[test]
fn nbd_export_cli_rejects_bad_arguments_cleanly() {
    let work = workdir("bad");
    let _guard = Guard(work.clone());
    let vault = fixture(&work);

    let bad_snapshot = run(
        &[
            "export",
            "nbd",
            "--snapshot",
            "999",
            "--listen",
            "127.0.0.1:0",
            "--json",
        ],
        &vault,
    );
    assert!(!bad_snapshot.status.success());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&bad_snapshot.stdout),
        String::from_utf8_lossy(&bad_snapshot.stderr)
    );
    assert!(text.contains("999") || text.contains("not found"), "{text}");

    let bad_listen = run(
        &[
            "export",
            "nbd",
            "--snapshot",
            "1",
            "--listen",
            "unix:",
            "--json",
        ],
        &vault,
    );
    assert!(!bad_listen.status.success());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&bad_listen.stdout),
        String::from_utf8_lossy(&bad_listen.stderr)
    );
    assert!(text.contains("unix"), "{text}");

    // Raw secrets are refused; only credential references are accepted.
    let raw_ref = run(
        &[
            "export",
            "nbd",
            "--snapshot",
            "1",
            "--listen",
            "127.0.0.1:0",
            "--auth-token-ref",
            "not-a-credential-ref",
            "--json",
        ],
        &vault,
    );
    assert!(!raw_ref.status.success());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&raw_ref.stdout),
        String::from_utf8_lossy(&raw_ref.stderr)
    );
    assert!(text.contains("credential reference"), "{text}");
}

#[cfg(unix)]
#[test]
fn nbd_export_cli_serves_over_a_unix_socket() {
    use std::os::unix::net::UnixStream;

    let work = workdir("unix");
    let _guard = Guard(work.clone());
    let vault = fixture(&work);
    let socket = work.join("nbd.sock");
    let listen = format!("unix:{}", socket.display());
    let (guard, _stdout, info) = start_nbd(
        &[
            "export",
            "nbd",
            "--snapshot",
            "1",
            "--listen",
            &listen,
            "--json",
        ],
        &vault,
        &[],
    );
    assert_eq!(
        info["listen"].as_str(),
        Some(listen.as_str()),
        "bound listen address reported"
    );
    let mut stream = UnixStream::connect(&socket).expect("connect unix");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let (size, flags) = export_name_handshake(&mut stream, "limnium");
    assert!(size >= 4 * 1024 * 1024);
    assert_ne!(flags & 2, 0);
    let head = simple_read(&mut stream, 0, 512).expect("read");
    assert_eq!(&head[510..512], &[0x55, 0xAA]);
    drop(stream);
    guard.kill();
}

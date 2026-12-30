//! Local compatibility shim for the `xattr` 0.2.3 API.
//!
//! `xattr` 0.2.3 (the version gpui 0.2.2's `zed-async-tar` depends on)
//! references `libc::ENOATTR` in its Linux `sys` module, which libc
//! removed in 0.2.190. limnifs-core 0.4.9 raises the workspace's libc
//! requirement to `>= 0.2.192`, so the unpatched 0.2.3 crate no longer
//! builds for Linux (`cargo clippy -p limnium-app`, app-linux.yml).
//!
//! The workspace's `[patch.crates-io]` points `xattr` 0.2.3 at this
//! crate, which re-exports the already-present `xattr` 1.x API
//! (`get`/`set`/`remove`/`list`, `FileExt`, `XAttrs`,
//! `UnsupportedPlatformError`, `SUPPORTED_PLATFORM`). The 0.2 and 1.x
//! surfaces match for every function `zed-async-tar` calls (`set`).
//! Remove this shim once gpui moves off `xattr` 0.2.

pub use xattr_latest::*;

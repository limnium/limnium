//! Limnium core — vault logic (consolidate, serve, agent, prune,
//! retention) built on the `limnifs-*` engine from crates.io.
//!
//! Pre-implementation: the vault design is specified in the roadmap
//! issues (limnium/limnium#16 incremental engine, #17 flat snapshot
//! model); vault modules land here as each issue is designed.

/// Human-facing version string for the `limnium` and `limniumd` bins.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_matches_manifest() {
        assert_eq!(version(), env!("CARGO_PKG_VERSION"));
    }

    /// The engine links and its cursor primitives behave — the
    /// foundation every vault module builds on.
    #[test]
    fn engine_cursor_round_trips() {
        let bytes = [0xEF, 0xBE, 0x01, 0x00, 0x02];
        let mut cursor = limnifs_core::cursor::ManifestCursor::at_start(&bytes, 0)
            .expect("cursor within bounds");
        assert_eq!(cursor.read_u8().expect("1 byte available"), 0xEF);
        assert_eq!(
            cursor.read_u32_le().expect("4 bytes available"),
            0x0200_01BE
        );
        assert_eq!(cursor.remaining().len(), 0);
    }
}

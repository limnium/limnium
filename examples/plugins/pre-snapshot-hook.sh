#!/bin/sh
# Example pre-snapshot command hook (#196 hook SDK, extended by #305).
#
# Configure in daemon.json under a source's `hooks`:
#   "hooks": {
#     "pre": ["./examples/plugins/pre-snapshot-hook.sh"],
#     "post": ["./examples/plugins/post-snapshot-hook.sh"],
#     "hook_timeout_secs": 120,
#     "on_pre_failure": "abort"
#   }
#
# Environment provided by the daemon:
#   LIMNIUM_HOOK_PHASE=pre|post|post_on_failure
#   LIMNIUM_SOURCE=<source path>
#   LIMNIUM_SNAPSHOT_SEQ=<sequence or empty>
#
# Flush or quiesce an application here. Output is captured, redacted,
# and truncated by the daemon; exit non-zero to signal failure.
set -eu
echo "quiescing ${LIMNIUM_SOURCE:-unknown} (phase ${LIMNIUM_HOOK_PHASE:-pre})"
# Example: stop/start a container or run a database checkpoint:
#   docker exec mydb psql -U postgres -c "CHECKPOINT;"

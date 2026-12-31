"""Limnium Python SDK — thin, dependency-free wrapper over the
`limnium` CLI JSON interface (#305).

The CLI is the stable local API: every command supports `--json` and
writes a single JSON document to stdout. Byte-exact file reads use
`limnium cat` (raw bytes, no JSON).

Example::

    from limnium import Limnium

    with Limnium(vault="/var/lib/limnium/vault") as client:
        client.init()
        backup = client.backup("/home/alice", tag="nightly")
        snapshots = client.snapshots()
        data = client.cat(backup["seq"], "notes.txt")
        client.restore(backup["seq"], "/tmp/restored", overwrite=True)
"""

import json
import os
import subprocess

__all__ = ["Limnium", "LimniumError", "__version__"]
__version__ = "0.1.0"


class LimniumError(RuntimeError):
    """Raised when a `limnium` command exits non-zero."""

    def __init__(self, message, returncode=None, stderr=None):
        super().__init__(message)
        self.returncode = returncode
        self.stderr = stderr


class Limnium:
    """Client for a Limnium vault through the `limnium` CLI."""

    def __init__(self, vault=None, binary=None, env=None, timeout=300):
        self.vault = vault or os.environ.get("LIMNIUM_VAULT")
        self.binary = binary or os.environ.get("LIMNIUM_BIN", "limnium")
        self.env = dict(os.environ)
        if env:
            self.env.update(env)
        if self.vault:
            self.env["LIMNIUM_VAULT"] = str(self.vault)
        self.timeout = timeout

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def _command(self, args, json_output=True):
        command = [self.binary]
        if self.vault:
            command += ["--vault", str(self.vault)]
        if json_output:
            command.append("--json")
        command += [str(arg) for arg in args]
        return command

    def run_raw(self, *args):
        """Run a command and return raw stdout bytes."""
        process = subprocess.run(
            self._command(args, json_output=False),
            capture_output=True,
            env=self.env,
            timeout=self.timeout,
            check=False,
        )
        if process.returncode != 0:
            stderr = process.stderr.decode("utf-8", errors="replace").strip()
            raise LimniumError(
                "limnium %s failed (exit %d): %s"
                % (" ".join(str(a) for a in args), process.returncode, stderr),
                returncode=process.returncode,
                stderr=stderr,
            )
        return process.stdout

    def run(self, *args):
        """Run a JSON command and return the parsed result."""
        process = subprocess.run(
            self._command(args, json_output=True),
            capture_output=True,
            env=self.env,
            timeout=self.timeout,
            check=False,
        )
        stdout = process.stdout.decode("utf-8", errors="replace")
        stderr = process.stderr.decode("utf-8", errors="replace").strip()
        if process.returncode != 0:
            raise LimniumError(
                "limnium %s failed (exit %d): %s"
                % (" ".join(str(a) for a in args), process.returncode, stderr),
                returncode=process.returncode,
                stderr=stderr,
            )
        try:
            value = json.loads(stdout)
        except ValueError as error:
            raise LimniumError("limnium %s returned invalid JSON: %s" % (args[0], error))
        if isinstance(value, dict) and value.get("ok") is False:
            raise LimniumError(str(value.get("error", "limnium command failed")))
        return value

    # Convenience methods -------------------------------------------------

    def version(self):
        raw = self.run_raw("--version").decode("utf-8", errors="replace").strip()
        return raw

    def init(self, recipients=(), per_drop_keys=False):
        args = ["init"]
        for recipient in recipients:
            args += ["--recipient", recipient]
        if per_drop_keys:
            args.append("--per-drop-keys")
        return self.run(*args)

    def backup(self, source, tag="manual", excludes=(), profile=None):
        args = ["backup", str(source), "--tag", tag]
        for pattern in excludes:
            args += ["--exclude", pattern]
        if profile:
            args += ["--profile", profile]
        return self.run(*args)

    def snapshots(self):
        result = self.run("snapshots")
        if isinstance(result, list):
            return result
        return result.get("snapshots", [])

    def status(self):
        return self.run("status")

    def ls(self, snapshot, path=None):
        args = ["ls", str(snapshot)]
        if path:
            args += ["--path", path]
        return self.run(*args)

    def cat(self, snapshot, path):
        return self.run_raw("cat", str(snapshot), str(path))

    def find(self, query, snapshot=None, tag=None):
        args = ["find", query]
        if snapshot is not None:
            args += ["--snapshot", str(snapshot)]
        if tag:
            args += ["--tag", tag]
        return self.run(*args)

    def restore(self, snapshot, to, overwrite=False, path=None):
        args = ["restore", str(snapshot), "--to", str(to)]
        if overwrite:
            args.append("--overwrite")
        if path:
            args += ["--path", path]
        return self.run(*args)

    def verify(self, snapshot=None):
        args = ["verify"]
        if snapshot is not None:
            args += ["--seq", str(snapshot)]
        return self.run(*args)

    def admin(self, *args):
        """Call an `admin` suite command (issue #303)."""
        return self.run("admin", *args)

    def authz_check(self, principal, action, tenant=None, **fields):
        args = ["authz", "check", "--principal", principal, "--action", action]
        if tenant:
            args += ["--tenant", tenant]
        for key, value in fields.items():
            if value is None or value is False:
                continue
            flag = "--" + key.replace("_", "-")
            if value is True:
                args.append(flag)
            else:
                args += [flag, str(value)]
        return self.run(*args)

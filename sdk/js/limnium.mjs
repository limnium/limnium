// Limnium JavaScript SDK — dependency-free wrapper over the `limnium`
// CLI JSON interface (#305). Requires Node.js 18+ (ESM, `node:` imports).
//
//   import { Limnium } from "./limnium.mjs";
//   const client = new Limnium({ vault: "/var/lib/limnium/vault" });
//   await client.init();
//   const backup = await client.backup("/home/alice", { tag: "nightly" });
//   const bytes = await client.cat(backup.seq, "notes.txt");

import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export class LimniumError extends Error {
  constructor(message, { code = null, stderr = "" } = {}) {
    super(message);
    this.name = "LimniumError";
    this.code = code;
    this.stderr = stderr;
  }
}

export class Limnium {
  constructor({ vault, binary, env, timeoutMs = 300000 } = {}) {
    this.vault = vault || process.env.LIMNIUM_VAULT || null;
    this.binary = binary || process.env.LIMNIUM_BIN || "limnium";
    this.env = { ...process.env, ...(env || {}) };
    if (this.vault) this.env.LIMNIUM_VAULT = String(this.vault);
    this.timeoutMs = timeoutMs;
  }

  _command(args, jsonOutput) {
    const command = [this.binary];
    if (this.vault) command.push("--vault", String(this.vault));
    if (jsonOutput) command.push("--json");
    for (const arg of args) command.push(String(arg));
    return command;
  }

  async _exec(args, jsonOutput, encoding) {
    const [command, ...rest] = this._command(args, jsonOutput);
    try {
      const result = await execFileAsync(command, rest, {
        env: this.env,
        timeout: this.timeoutMs,
        maxBuffer: 64 * 1024 * 1024,
        encoding,
      });
      return result.stdout;
    } catch (error) {
      const stderr = (error.stderr || "").toString().trim();
      throw new LimniumError(
        `limnium ${args[0]} failed (exit ${error.code ?? "?"}): ${stderr || error.message}`,
        { code: error.code ?? null, stderr }
      );
    }
  }

  async run(...args) {
    const stdout = await this._exec(args, true, "utf8");
    let value;
    try {
      value = JSON.parse(stdout);
    } catch (error) {
      throw new LimniumError(`limnium ${args[0]} returned invalid JSON: ${error.message}`);
    }
    if (value && typeof value === "object" && value.ok === false) {
      throw new LimniumError(String(value.error || "limnium command failed"));
    }
    return value;
  }

  async runRaw(...args) {
    return this._exec(args, false, "buffer");
  }

  async version() {
    return (await this.runRaw("--version")).toString("utf8").trim();
  }

  async init({ recipients = [], perDropKeys = false } = {}) {
    const args = ["init"];
    for (const recipient of recipients) args.push("--recipient", recipient);
    if (perDropKeys) args.push("--per-drop-keys");
    return this.run(...args);
  }

  async backup(source, { tag = "manual", excludes = [], profile = null } = {}) {
    const args = ["backup", String(source), "--tag", tag];
    for (const pattern of excludes) args.push("--exclude", pattern);
    if (profile) args.push("--profile", profile);
    return this.run(...args);
  }

  async snapshots() {
    const value = await this.run("snapshots");
    return Array.isArray(value) ? value : value.snapshots || [];
  }

  async status() {
    return this.run("status");
  }

  async ls(snapshot, path = null) {
    const args = ["ls", String(snapshot)];
    if (path) args.push("--path", path);
    return this.run(...args);
  }

  async cat(snapshot, path) {
    return this.runRaw("cat", String(snapshot), String(path));
  }

  async find(query, { snapshot = null, tag = null } = {}) {
    const args = ["find", String(query)];
    if (snapshot !== null) args.push("--snapshot", String(snapshot));
    if (tag) args.push("--tag", String(tag));
    return this.run(...args);
  }

  async restore(snapshot, to, { overwrite = false, path = null } = {}) {
    const args = ["restore", String(snapshot), "--to", String(to)];
    if (overwrite) args.push("--overwrite");
    if (path) args.push("--path", String(path));
    return this.run(...args);
  }

  async verify(snapshot = null) {
    const args = ["verify"];
    if (snapshot !== null) args.push("--seq", String(snapshot));
    return this.run(...args);
  }

  async admin(...args) {
    return this.run("admin", ...args);
  }
}

export function createClient(options) {
  return new Limnium(options);
}

export default Limnium;

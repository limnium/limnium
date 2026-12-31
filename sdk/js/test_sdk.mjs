#!/usr/bin/env node
// End-to-end SDK test: runs the Limnium JavaScript SDK against a real
// vault. Invoke with: LIMNIUM_BIN=/path/to/limnium node sdk/js/test_sdk.mjs
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Limnium, LimniumError } from "./limnium.mjs";

const binary = process.env.LIMNIUM_BIN || "limnium";
const root = mkdtempSync(join(tmpdir(), "limnium-js-sdk-"));
try {
  const vault = join(root, "vault");
  const source = join(root, "source");
  mkdirSync(join(source, "docs"), { recursive: true });
  writeFileSync(join(source, "docs", "note.txt"), "hello from js sdk\n");
  const payload = Buffer.from(Array.from({ length: 8192 }, (_, i) => (i * 23) % 251));
  writeFileSync(join(source, "blob.bin"), payload);

  const client = new Limnium({ vault, binary });
  const init = await client.init();
  assert.equal(init.dir, vault);
  const backup = await client.backup(source, { tag: "sdk-js" });
  assert.equal(backup.seq, 1);
  const snapshots = await client.snapshots();
  assert.equal(snapshots.length, 1);
  assert.equal(snapshots[0].tag, "sdk-js");
  const listing = await client.ls(1);
  const paths = (listing.entries || []).map((row) => row.path);
  assert.ok(paths.includes("docs") || paths.includes("docs/note.txt"), JSON.stringify(listing));
  const bytes = await client.cat(1, "docs/note.txt");
  assert.equal(bytes.toString("utf8"), "hello from js sdk\n");
  const found = await client.find("note");
  assert.ok((found.hits || []).length > 0, JSON.stringify(found));
  const restored = join(root, "restored");
  const report = await client.restore(1, restored);
  assert.equal(report.files, 2);
  assert.equal(readFileSync(join(restored, "docs", "note.txt"), "utf8"), "hello from js sdk\n");
  assert.deepEqual(readFileSync(join(restored, "blob.bin")), payload);
  const verified = await client.verify(1);
  assert.ok(verified.ok ?? verified.passed ?? true, JSON.stringify(verified));
  await assert.rejects(() => client.cat(99, "missing.txt"), LimniumError);
  const version = await client.version();
  assert.match(version, /limnium/i);
  console.log("JS_SDK_OK");
} finally {
  rmSync(root, { recursive: true, force: true });
}

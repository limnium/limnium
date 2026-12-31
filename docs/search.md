# Snapshot-wide search and time travel (#113)

`limnium find` (alias `limnium search`) searches **filenames, paths,
metadata, and — opt-in — file text content across every snapshot and
version** in a vault. `limnium versions <path> --history` groups a
path's snapshots into content versions, and the existing `ls` / `cat` /
`diff` / `restore --path` / `sync` commands complete the time-travel
loop: find a version, compare it, copy just the selected path.

## Quick examples

```sh
# Filenames and paths (default; case-insensitive substring; * and ? glob)
limnium find thesis
limnium search 'docs/*.md'
limnium find notes --path docs --extension md --kind file --limit 20

# Snapshot filters: source prefix/glob, exact tag, seq range, UTC dates
limnium find report --source /Users/me/Documents --tag nightly
limnium find report --from 10 --to 20
limnium find report --since 2026-01-01 --until 2026-06-30
limnium find report --min-size 1MB --max-size 100MB

# Metadata search (opt-in): tag/source, kind, extension, mode, uid/gid,
# mtime (UTC), size in bytes
limnium find manual --metadata
limnium find 0644 --metadata

# Opt-in file content search (bounded, local only)
limnium find "quarterly forecast" --content
limnium find "api_key" --content --include-secrets   # default excludes keys/.env/...
limnium find phrase --content --content-budget 16MiB --content-max-file-bytes 512KiB

# Exclusions and machine-readable output (deterministic JSON)
limnium find draft --exclude '*.tmp' --exclude node_modules --json

# Classification filter (#299): match hits classified by `limnium classify scan`
limnium find invoice --classification financial --json
limnium find recipients --classification pii
limnium find any --classification credential,secret_key --content --json

# Version history for one path (grouped content versions + change info)
limnium versions docs/thesis.ch                  # every snapshot revision (array)
limnium versions docs/thesis.ch --history --json
limnium versions docs/thesis.ch --history --tag nightly --source /Users/me/Documents

# Optional persistent search index (#255): fast path for find/versions
limnium index build                               # build/rebuild from all manifests
limnium index status --json                       # fresh | stale | missing | ...
limnium index clear                               # remove search-index directory

# Opt-in OCR + PDF text extraction (#212): per-source, local, rebuildable
limnium index extract --source ~/Documents        # OCR images + extract PDF text
limnium index extract --pdf --source ~/Documents  # PDFs only (or --ocr for images)
limnium find kestrel --content                    # matches indexed OCR/PDF text too

# Opt-in on-device semantic search (#212): pinned model, local vectors
limnium index semantic fetch                      # download pinned model once (SHA-256)
limnium index semantic build --source ~/Documents # embed OCR/PDF/text content locally
limnium find "the invoice from last spring" --semantic --since 2026-01-01
limnium index semantic status --json
limnium index semantic clear

# Time travel with the hit's snapshot ids
limnium diff 11 12 --path docs
limnium cat 11 docs/notes.md
limnium restore 11 --path docs/thesis.ch --to /tmp/copy   # selected range only
limnium sync --from 11 --to 12 /Volumes/Restore
```

## Matching, filters, and ranking

`limnium find <query>` evaluates:

| Field | Matching | Weight (`score`) |
|---|---|---|
| filename | case-insensitive substring; `*`/`?` glob (`*` crosses `/`) | exact 100, prefix 80, substring/glob 60 |
| path | case-insensitive substring; `*`/`?` glob | 40 |
| metadata (`--metadata`) | literal case-insensitive substring over snapshot `tag`/`source`, kind (`file`/`dir`), extension, octal mode (e.g. `0644`), uid, gid, UTC mtime (`YYYY-MM-DD HH:MM:SS`), decimal size | 20 |
| content (`--content`) | literal case-insensitive substring in the inspected file payload prefix, and in indexed OCR/PDF text from `limnium index extract` when present | 10 |
| semantic (`--semantic`) | cosine similarity ≥ threshold between the query embedding and the file's indexed vector (`30 + round(100 × similarity)`) | 30–130 |

Weights add when a hit matches several fields. Hits are sorted by
**score descending, then path ascending, source ascending, first snapshot
sequence ascending** — identical inputs produce identical output (JSON and
text). `--limit N` (default 100) applies after ranking; the report's
`total_hits` / `returned` / `truncated` make the cut explicit.
`matched` lists fields in canonical order: `filename`, `path`,
`metadata`, `content`, `semantic`.

Filters:

* `--source PATTERN` — path prefix or glob matched against each
  snapshot's canonical source path (same prefix/glob semantics as
  retention path rules).
* `--tag TAG` — exact snapshot tag.
* `--from SEQ` / `--to SEQ` — inclusive snapshot sequence range.
* `--since TIME` / `--until TIME` — inclusive snapshot creation time
  range. `TIME` is unix milliseconds or `YYYY-MM-DD` /
  `YYYY-MM-DDTHH:MM[:SSZ]`; a date-only `--since` is UTC midnight and a
  date-only `--until` is 23:59:59.999 UTC.
* `--min-size SIZE` / `--max-size SIZE` — inclusive logical size bounds
  (`parse_size` units: `KB`/`MB`/`GB`, `KiB`/`MiB`/`GiB`, …).
* `--kind file|dir` — entry kind (`file` includes symlinks, matching
  `ls`/restore listing rows).
* `--extension EXT` — final extension, case-insensitive, leading `.`
  optional.
* `--path PATTERN` — snapshot-relative path prefix or glob.
* `--exclude PATTERN` (repeatable) — paths matching are dropped from the
  results and from all inspection (content is never read for them).
* `--metadata` — enables the metadata field above.
* `--content` — enables payload inspection (and indexed OCR/PDF text).
* `--semantic` — enables on-device semantic vector matching (#212); see
  [On-device semantic search](#on-device-semantic-search-212).
* `--semantic-threshold SCORE` — cosine-similarity floor for semantic
  hits, `0.0`–`1.0` (default `0.25`).
* `--limit N` — maximum returned hits (default 100; `0` is rejected).

Invalid arguments (empty query, inverted sequence/date/size range, zero
limit, empty filter/extension/exclude pattern, malformed date or size)
fail with `invalid search: ...` (and `{"ok":false,"error":"..."}` with
`--json`) without touching the vault.

## Version runs and change info

For each `(source, path)` the selected snapshots are walked in ascending
sequence order:

* consecutive snapshots of the same source with an equal content identity
  (inline payload fingerprint, slice map, directory hash, symlink target)
  and kind are **one version run**;
* a differing content identity in the immediately following selected
  snapshot of that source starts a `changed` run with `previous_size`
  and `delta_bytes = size - previous_size`;
* the first appearance, or an appearance after the path was absent from
  the previous selected snapshot of that source, starts an `added` run
  (`previous_size: null`, `delta_bytes: 0`).

Each hit carries `first_seq`/`first_seen_ms`/`last_seq`/`last_seen_ms`,
`snapshots` (up to 128 ascending ids), `snapshot_count` (always the full
count), `change` (`added` | `changed`), `size`, `previous_size`,
`delta_bytes`, `kind`, `source`, `score`, `matched` fields in canonical
order (`filename`, `path`, `metadata`, `content`), and an optional bounded
content `snippet`.

`limnium versions <path> --history [--source PATTERN] [--tag TAG]` applies
the same runs to one normalized path (leading `/` and trailing `/` are
stripped) and returns `{path, snapshots_scanned, versions: [...]}`,
ordered by source then first sequence. Without `--history`, `versions`
keeps its existing per-snapshot `FileVersion` array shape.

## Content search: opt-in, bounded, private

`--content` reads file payload **prefixes** through the existing vault
slab source (honoring vault encryption keys, locators, and the
retrieval-tier ceiling). It is local-only — nothing is uploaded, no
network call is made, and the default is air-gapped.

Bounds and behavior:

* `--content-max-file-bytes` (default `1MiB`) — at most this many leading
  bytes of each file are inspected. A hit found within a shorter prefix
  than the file is marked `content_truncated: true`.
* `--content-budget` (default `64MiB`) — total payload bytes read across
  one query. When exhausted, remaining files are skipped and the report
  sets `content_truncated: true` (`content_scanned_files` /
  `content_scanned_bytes` show the work done).
* Files with a NUL byte in the inspected prefix are treated as binary and
  skipped (`content_skipped_binary`).
* Snippets are bounded (about 40 characters of context on each side,
  control characters flattened to spaces, ellipses at cuts).
* Read errors propagate with the path and snapshot context (`content
  search at <path>: ...`); an encrypted vault without an unlocked
  identity fails closed like `ls` (`--identity` / `$LIMNIUM_IDENTITY`).

When an extracted-text record exists for a file's content hash (from
`limnium index extract`, below), `--content` matches the extracted OCR
or PDF text instead of the binary payload, reports the match with
`content_extracted_files`, and tags the hit with `extracted: "ocr"` or
`extracted: "pdf"` alongside its bounded snippet. Files without an
extracted record keep the payload-prefix behavior above; the default
secret exclusions and `--exclude` apply before any extracted record is
consulted (`--include-secrets` opts out).

### Redaction and exclusions

By default, content search **never reads the payload** of paths matching
these patterns (case-insensitive, prefix/glob semantics):

```
.env, .env.*, *.env, id_rsa*, id_ed25519*, id_ecdsa*, id_dsa*,
*.pem, *.key, *.p12, *.pfx, *.jks, *.keystore,
.ssh, .aws, .gnupg, .kube, .netrc, .npmrc, .pypirc,
secrets, secrets.*, *credential*, *secret*
```

Such version runs are counted in `content_redacted_files`; filename/path
matching still finds the files. `--include-secrets` disables the default
exclusions for that query (explicit user opt-in). `--exclude PATTERN`
removes paths from both name and content results entirely and before any
payload is read. Payload prefixes read by `--content` are never cached or
persisted; only the explicit `limnium index extract` command stores
extracted OCR/PDF text (see below), keyed by content hash.

## OCR and PDF text extraction (#212)

Scanned images, screenshots, and PDFs without a text layer are invisible
to payload-prefix content search (their bytes are binary). `limnium
index extract` is the **opt-in, per-source** indexer that extracts their
text into the search index:

```sh
limnium index extract --source ~/Documents --json   # OCR + PDF (default)
limnium index extract --pdf --source ~/Documents    # PDFs only
limnium index extract --ocr                          # images only, all sources
limnium index extract --budget 256MiB --max-file-bytes 16MiB
limnium index extract --rebuild                      # rebuild from the vault
limnium find kestrel --content                       # scanned PNG/PDF now found
```

**Indexing is off by default.** Nothing is read, recognized, or stored
until `limnium index extract` runs; `limnium index status` reports
`extracted_records: 0` (and `limnium find --content` finds nothing in a
scanned image or PDF) until then. Each invocation is opt-in per source:
`--source PATTERN` (repeatable, prefix/glob against the snapshot source)
restricts indexing to the matching sources; without it, every source in
the vault is considered. `--ocr` / `--pdf` restrict the extraction kinds;
without either flag both are extracted.

### Platform OCR

OCR uses the platform's built-in, on-device recognizer — no network, no
subprocess, no C dependency in the Cargo tree:

* **macOS** — Apple Vision (`VNRecognizeTextRequest`, accurate mode,
  language correction) through the `LimniumOcr.dylib` Swift shim
  (`packaging/macos/ocr/LimniumOCR.swift`), compiled next to cargo
  binaries by `limnium-core/build.rs` and loaded with `dlopen` using the
  same audited FFI pattern as the Secure Enclave shim. Engine name:
  `macos-vision`.
* **Windows** — `Windows.Media.Ocr` (`OcrEngine`) via the `windows`
  crate over an in-memory `BitmapDecoder` stream. Engine name:
  `windows-ocr`.
* **Linux (phase 1)** — **unsupported**: there is no acceptable
  pure-Rust OCR engine. `ocr_supported: false` and an
  `ocr_unavailable_reason` are reported; image files are counted in
  `files_ocr_unavailable` and PDF extraction still works. The CLI
  prints the engine or the unavailability reason.

In `--json` reports, `ocr_supported`, `ocr_engine` (`macos-vision` /
`windows-ocr`), and `ocr_unavailable_reason` make the platform state
explicit. Recognized text is normalized (control characters flattened,
CRLF → LF, trailing spaces and blank edge lines removed) and capped at
1 MiB UTF-8 per content hash (`truncated: true` when cut).

### Pure-Rust PDF text extraction

PDFs are detected by their `%PDF-` header and extracted in-process with
`pdf-extract` 0.12 + `lopdf` 0.42 (MIT, pure Rust: `flate2`/`miniz_oxide`,
`weezl`, `encoding_rs`; no C deps, no subprocess). Engine name:
`pdf-extract`. Extraction errors are recorded with a `notice` on the
content-hash record so incremental runs do not retry them (a
`--rebuild` retries). Image detection uses magic bytes (PNG, JPEG,
TIFF/BigTIFF, GIF, BMP, WebP, HEIC/HEIF/AVIF brands), not file
extensions.

### Storage: per content hash, rebuildable, private

Extracted text is stored in `<vault>/search-index/extracted.json`
(kind `limnium-extracted-text-index`, version 1) as a map keyed by the
manifest **content identity** (`inline:<len>:<a>:<b>` for inline
contents and `slices:<digest>` for slice-mapped files — the same content
hash the persistent search index uses for version runs). Each record
carries the payload SHA-256, extraction kind (`ocr` / `pdf`), engine
name, bounded text, and an optional notice.

* **Incremental and deduplicated** — content hashes already in the store
  are reused without reading the payload (`files_cached`); duplicated
  content is extracted once regardless of path or snapshot.
* **Rebuildable from the vault** — `--rebuild` ignores existing records
  and rebuilds the store; `limnium index clear` (or deleting
  `<vault>/search-index/`) removes it and the vault stays functional.
* **Bounded cost** — `--max-file-bytes` (default 64 MiB) skips larger
  files (`files_oversize`), `--budget` (default 512 MiB) caps total
  payload bytes read (`files_skipped_budget`); the report shows
  `bytes_read` and `budget_bytes`.
* **Private** — nothing is uploaded; no telemetry is emitted; paths
  matching the default secret exclusions are never read
  (`files_redacted`) unless `--include-secrets` is given; content search
  still redacts them at query time unless `--include-secrets` is passed.
* **Cost and battery disclosed** — OCR is on-device CPU/GPU/Neural-Engine
  work and PDF parsing is local CPU work; the CLI prints the engine,
  skipped counts, bytes read, and "local only: no network, no
  subprocess, no telemetry". Running `--ocr` over a large photo library
  is a battery/CPU-heavy operation, bounded by the budgets above.

## On-device semantic search (#212)

`limnium find --semantic "<query>"` ranks files by meaning, entirely on
device. It is opt-in end to end: no model is downloaded and no vector
is computed until you run the fetch/build commands.

```sh
limnium index semantic fetch     # download the pinned model once (~8 MB)
limnium index semantic build     # embed selected contents into the vault
limnium find "the invoice from last spring" --semantic --since 2026-01-01
limnium find "utility payment" --semantic --path docs --extension pdf
limnium find "the invoice from last spring" --semantic --semantic-threshold 0.4
limnium index semantic status --json   # state, records, model, model_installed
limnium index semantic clear           # remove search-index/semantic.json
```

### Model: pinned download, pure-Rust inference

* **Default model** — `minishlab/potion-base-2M` (MIT, static
  `Model2Vec` embeddings distilled from `baai/bge-base-en-v1.5`,
  64-dimensional, 29,528-token `WordPiece` vocabulary, ~8 MB across
  `config.json`, `tokenizer.json`, and `model.safetensors`). The
  revision (`389b9f64be5aa4ae7a6bc6fe95ef20ce485ae5da`) and the SHA-256
  and byte length of every file are pinned in
  `limnium_core::embedding::pinned_model`; `limnium index semantic
  fetch` downloads each file over HTTPS (following the CDN redirect),
  verifies length + SHA-256, refuses a mismatch (the bad file is never
  written), and skips the download when a verified copy is already in
  `<vault>/models/potion-base-2M/`. The model directory carries
  `limnium-model.json` (origin, revision, per-file SHA-256); every load
  re-hashes the files and fails closed on mismatch.
* **Local / offline models** — `limnium index semantic build --model
  <dir>` installs a compatible local model directory (`config.json`,
  `tokenizer.json`, `model.safetensors`; `Model2Vec`-style `F32`
  `[vocab, dim]` table) into `<vault>/models/<name>/` and records its
  SHA-256 digests. The repository's deterministic CI fixture is
  `limnium-core/tests/fixtures/tiny-embed/` (4-dim, 26-token) — no
  network is needed to test the full fetch → build → query pipeline.
* **Inference** — pure Rust in `limnium_core::embedding`: BERT
  normalization/`WordPiece` tokenization, mean-pool the first
  `max_tokens` (default 512) non-unknown token vectors, L2-normalize.
  No GPU runtime, no ONNX runtime, no subprocess, no C dependency.
* **Vectors** — stored in `<vault>/search-index/semantic.json` (kind
  `limnium-semantic-index`, version 1) keyed by content hash, alongside
  the model reference (name, dim, `model.safetensors` SHA-256) and
  `max_tokens`. Embedding text prefers an extracted OCR/PDF record for
  the content hash (so scanned invoices participate semantically) and
  falls back to a UTF-8 text payload prefix (`--max-doc-bytes`, default
  64 KiB); binary files without extracted text are skipped
  (`files_unsupported`). `--source`, `--include-secrets`, `--budget`
  (default 512 MiB), and `--rebuild` behave as for extraction.

### Querying

* `limnium find <query> --semantic` embeds the query with the installed
  model that matches the index (missing/unverified model or index fails
  with an actionable message and an `invalid search` error), computes
  cosine similarity against the indexed vector for every file that
  passes the query's existing filters, and keeps files at or above
  `--semantic-threshold` (default `0.25`). Hits get `matched: [...
  "semantic"]`, `semantic_score` (cosine similarity), and score
  `30 + round(100 × similarity)`; they blend with filename/path/
  metadata/content matches (a file can match several fields).
* **All existing filters apply** — `--source`, `--tag`, `--from`,
  `--to`, `--since`, `--until`, `--min-size`, `--max-size`, `--kind`,
  `--extension`, `--path`, `--exclude`, `--limit` and version-run
  grouping behave exactly as for lexical searches, so `limnium find
  --semantic "the invoice from last spring" --since 2026-01-01` searches
  only snapshots created since that date.
* Reports add `semantic_enabled`, `semantic_model`,
  `semantic_threshold`, and `semantic_scanned_files` (eligible files
  whose indexed vector was compared).
* **No network at query time** — the model is loaded from
  `<vault>/models/`, the vectors from the vault-local index, and no
  telemetry is emitted. An empty or missing index is an explicit error
  (`semantic index is missing; run limnium index semantic build
  first`), never a silent fallback.

### Cost and battery

Semantic search is local CPU work: the default model holds ~7.5 MB of
`f32` weights in memory for the lifetime of a query, tokenization runs
over the query (and, during `semantic build`, over each document's
bounded text), and a build performs one linear pass over
`records × dim` floats for the query. There is no GPU or network
requirement. The vault's model directory persists across `limnium index
clear` / `limnium index semantic clear`; delete `<vault>/models/` to
reclaim the ~8 MB.

## Index lifecycle

`limnium find` and `limnium versions --history` use an optional
persistent local index when it is present and fresh (#255):

```sh
limnium index build     # build/rebuild <vault>/search-index/index.json
limnium index status    # fresh | stale | missing | unreadable | incompatible
limnium index clear     # remove the index directory
```

The index is a derived cache keyed by snapshot **manifest root**: each
unique root owns one path table (path, kind, size, mode, mtime, uid/gid,
and the derived content identity used for version runs), and the index
records the catalog's `(seq, root, manifest)` references in ascending
sequence order. Indexed fields in `index.json` are path/name/metadata
only — **no file payloads, no content-search terms, no snippets, and no
query results**. `--content` always streams manifests and reads bounded
payload prefixes (and opt-in extracted OCR/PDF text, stored separately
per content hash in `extracted.json` as described above with its own
redaction and budget rules). The opt-in semantic vectors live in
`<vault>/search-index/semantic.json` keyed by content hash; `limnium
index status` reports `extracted_records`, `semantic_records`, and
`semantic_model` alongside the manifest-index state.

### Lifecycle and freshness

* The index is opt-in: it exists only after `limnium index build`.
* Snapshot creation and prune update an existing index incrementally:
  new manifest roots are parsed once (a root shared by an unchanged
  snapshot is reused), and pruned snapshots plus roots no longer
  referenced are dropped. `limnium index build` rebuilds from every
  catalog manifest and produces byte-identical output for identical
  vault state (deterministic ordering: catalog sequence, sorted root
  map, manifest path order).
* Freshness is exact: the index's snapshot references `(seq, root,
  manifest)` must equal the live catalog's. A missing, stale,
  unreadable, or incompatible (format `version: 1`) index never fails a
  query — the query falls back to streaming the manifests and prints a
  notice on stderr (for example `notice: search index stale (snapshot(s)
  #4 not indexed); streamed snapshot manifests (run `limnium index
  build` to rebuild)`). `limnium index status --json` reports the same
  state and notice.
* Clearing the index (`limnium index clear`) or deleting
  `<vault>/search-index/` by hand leaves the vault completely
  functional: searches stream manifests, and snapshots/prune continue.
  `limnium index clear` also removes the opt-in `extracted.json` and
  `semantic.json` stores (the downloaded model under `<vault>/models/`
  is kept and can be removed by hand).
* Indexed and streaming queries share the same ranking, version-run
  grouping, metadata matching, and deterministic ordering; a
  differential test asserts identical reports across the query matrix
  and path history.

### Privacy

Thin snapshot manifests already store paths, metadata, and inline
content handles unencrypted (encrypted vaults keep their manifests
unencrypted too); the index stores only those same derived fields plus
content-identity hashes, and never payload bytes, content-search terms,
or results. An unreadable or incompatible index is ignored rather than
trusted; the index carries no cross-vault state.

### Streaming path (always available)

Without a fresh index (or with `--content`), every query streams the
vault's thin snapshot manifests in ascending sequence order:

1. the catalog is filtered by `--source`/`--tag`/`--from`/`--to`/
   `--since`/`--until`;
2. each selected manifest is parsed one at a time (its derived path map
   is released before the next);
3. only compact per-`(source, path)` state (content identity + current
   version run) survives between snapshots; version runs reference the
   ordinal range in the selected snapshot list instead of storing a
   snapshot id list per path;
4. content reads, when enabled, are batched per snapshot through one
   slab-source handle and bounded by the per-file and total budgets.

Consequences:

* **Nothing needs rebuilding or repairing** for streaming queries — a
  search always reflects the current catalog and manifests; pruning or
  adding snapshots is picked up on the next query (and an existing index
  is updated incrementally on snapshot/prune).
* Name/path/metadata search performs **zero slab reads**.
* Memory is bounded by one manifest plus per-unique-path state (or one
  loaded index), and output is deterministic (no unordered map iteration
  in result paths).

## Time-travel browsing in the CLI

The CLI is the parity surface for every time-travel operation:

* **Find a version** — `limnium find` reports the snapshot ids holding
  each version; `limnium versions <path> --history` lists all runs.
* **Inspect** — `limnium ls <seq> --path <dir>`, `limnium cat <seq>
  <path>`, `limnium diff <from> <to> --path <range>`.
* **Restore/copy a selected range** — `limnium restore <seq> --path
  <file-or-dir> --to <dest>` copies only that path (or subtree) from that
  snapshot, with `--fidelity` and cost estimation; `limnium sync --from
  <seq> --to <seq> <dest>` overlays only the changed bytes onto an
  existing restored tree.
* **Daemon parity** — `limnium --daemon find ...` (IPC `Request::Search`,
  including `--content` and `--semantic`) and `limnium --daemon versions
  <path> --history` (IPC `Request::PathHistory`) run against the
  resident `limniumd` vault lock; `limnium --daemon index
  build|status|clear` use IPC `Request::IndexBuild|IndexStatus|IndexClear`,
  `limnium --daemon index extract` uses `Request::IndexExtract`, and
  `limnium --daemon index semantic fetch|build|status|clear` use
  `Request::SemanticFetch|SemanticBuild|SemanticStatus|SemanticClear`.

### GUI and Finder/Spotlight (#113 follow-up status)

The GPUI time-travel browser shipped on the **Timeline** screen as a thin
IPC client of the same reports (IPC-first law — no vault logic moves into
the GUI):

* **Search panel** — query box, `Metadata` / `Content` toggles (plus an
  explicit `Include secrets` opt-in with Content; the result chips label
  the new `semantic` match field too), and filters for source,
  tag, extension, inclusive snapshot sequence range, and limit; it sends
  `Request::Search` with the same `SearchQuery` the CLI builds and shows
  the ranked hits with matched fields, change/size/delta, source, and the
  snapshot ids/times holding each version run. `⌘F`/`Ctrl+F` focuses the
  box, `Enter` runs the search, `Esc` clears the form/results/detail.
* **Version history & diff** — selecting a hit calls
  `Request::PathHistory` (equivalent to `limnium versions <path>
  --history`), lists every version run, and `Compare previous` calls
  `Request::Diff` between the previous same-source version and the current
  one.
* **Time travel actions** — `Restore…` jumps to the Restore browser with
  the snapshot and row preselected; `Show in Timeline` preselects the path
  for the per-file chart; `Reveal in Finder` (`cx.reveal_path`) and `Open`
  (`cx.open_with_system`) restore that single version to a deterministic
  preview copy under `~/Limnium Restore/preview/snapshot-<seq>/…` first.
  The preview copy is outside the vault, and the single-path
  `Request::Restore` keeps the normal tier/cost ceilings.
* **Offline** — sample data never fabricates search results, history, or
  diffs; every action reports that `limniumd` is needed.

**Finder / Spotlight (macOS-first)** — the read-only Finder File Provider
extension ships as an embedded appex (#161; see
[design/app-ux.md](design/app-ux.md) §6.7): `snapshots/<seq>/`,
`latest/`, and `versions/` over daemon IPC, strictly **read-only** (no
writes into snapshots or the vault), local-only (no network), with content
indexing off (working-set enumeration is empty). The metadata-only
Spotlight import extension ships as a second embedded appex
(`LimniumSpotlight.appex`, `CSImportExtension`, #137; see
[design/app-ux.md](design/app-ux.md) §6.7): `.lim` snapshot manifests
(exported UTI `org.limnium.snapshot-manifest`) are indexed from
`catalog.json` plus the daemon's `restore-listing` path/size rows (sorted,
bounded, 3-second IPC timeout with catalog-only fallback) — **no file
contents are indexed**: the importer never opens slab files or reads
payload bytes, so secret-content exposure is unchanged and the opt-in
content search above remains CLI/app-only. Both extensions are embedded
appexes built by `scripts/package-macos-app.sh`; GPUI 0.2.2 has no
Finder/Spotlight extension API, so no subprocess is spawned and no
extension is faked. Spotlight only indexes files under locations macOS
Spotlight indexes (hidden directories such as `~/.limnium` are not
indexed by default), and the app must be installed and
LaunchServices-registered. (Live-disk and live duplicate rows
in the app do get macOS Quick Look preview through the audited
`LimniumQuickLook.dylib` `QLPreviewView` shim — see
[design/app-ux.md](design/app-ux.md) §6.7 — which previews live files, not
snapshot paths.) App-side `NSFileProviderDomain` registration ships in
the app via Settings → Finder integration
(`LimniumFileProviderDomain.dylib`); signed/notarized Finder and
Spotlight verification remain owner-secret-gated follow-ups.

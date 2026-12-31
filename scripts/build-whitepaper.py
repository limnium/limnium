#!/usr/bin/env python3
"""Render the security/trust whitepaper from Markdown to a deterministic,
self-contained HTML page (#306).

No external tools, no network, no timestamps: the same Markdown always
produces byte-identical HTML. The page inlines its CSS (no external
assets or fonts) and builds a table of contents from `##`/`###` headings.

Usage:
    python3 scripts/build-whitepaper.py            # write docs/trust/whitepaper.html
    python3 scripts/build-whitepaper.py --check    # fail if committed HTML is stale
    python3 scripts/build-whitepaper.py --self-test
"""

from __future__ import annotations

import argparse
import html
import pathlib
import re
import sys

DEFAULT_SOURCE = pathlib.Path("docs/trust/whitepaper.md")
DEFAULT_OUT = pathlib.Path("docs/trust/whitepaper.html")

CSS = """
:root{color-scheme:light dark;--bg:#ffffff;--fg:#1c2328;--muted:#5b6770;--accent:#0b6b7a;--code:#f2f5f7;--border:#d8dee3}
@media (prefers-color-scheme:dark){:root{--bg:#12181c;--fg:#e6edf1;--muted:#9fb0ba;--accent:#63c7d6;--code:#1b252b;--border:#2b3a43}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:820px;margin:0 auto;padding:2rem 1.25rem 4rem}
h1,h2,h3{line-height:1.25}
h2{border-bottom:1px solid var(--border);padding-bottom:.25em;margin-top:2.2em}
a{color:var(--accent)}
code{background:var(--code);padding:.1em .35em;border-radius:4px;font-size:.92em}
pre{background:var(--code);padding:1em;border-radius:8px;overflow-x:auto}
pre code{padding:0;background:transparent}
table{border-collapse:collapse;width:100%;margin:1em 0;display:block;overflow-x:auto}
th,td{border:1px solid var(--border);padding:.45em .6em;text-align:left;vertical-align:top}
blockquote{border-left:4px solid var(--accent);margin:1em 0;padding:.2em 1em;color:var(--muted)}
nav.toc{background:var(--code);border-radius:8px;padding:1em 1.25em;margin:1.5em 0}
nav.toc ul{list-style:none;padding-left:0;margin:.25em 0}
nav.toc li.toc-h3{padding-left:1.2em}
footer{margin-top:3rem;color:var(--muted);font-size:.85em}
""".strip()


def slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "section"


def inline(text: str) -> str:
    parts = re.split(r"(`[^`]+`)", text)
    out = []
    for part in parts:
        if part.startswith("`") and part.endswith("`") and len(part) >= 2:
            out.append("<code>" + html.escape(part[1:-1], quote=False) + "</code>")
            continue
        escaped = html.escape(part, quote=False)
        escaped = re.sub(
            r"\[([^\]]+)\]\(([^)\s]+)\)",
            lambda m: f'<a href="{html.escape(m.group(2), quote=True)}">{m.group(1)}</a>',
            escaped,
        )
        escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
        escaped = re.sub(r"(?<!\*)\*([^*\n]+)\*(?!\*)", r"<em>\1</em>", escaped)
        out.append(escaped)
    return "".join(out)


def split_table_row(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def render_markdown(markdown: str) -> str:
    lines = markdown.splitlines()
    title = "Whitepaper"
    body: list[str] = []
    toc: list[tuple[int, str, str]] = []
    used_slugs: dict[str, int] = {}
    index = 0
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        if not stripped:
            index += 1
            continue
        if stripped.startswith("```"):
            language = stripped[3:].strip()
            code: list[str] = []
            index += 1
            while index < len(lines) and not lines[index].strip().startswith("```"):
                code.append(lines[index])
                index += 1
            index += 1
            cls = f' class="language-{html.escape(language, quote=True)}"' if language else ""
            body.append(f"<pre><code{cls}>{html.escape(chr(10).join(code))}</code></pre>")
            continue
        heading = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if heading:
            level = len(heading.group(1))
            text = heading.group(2).strip()
            if level == 1 and title == "Whitepaper":
                title = re.sub(r"`|\*", "", text)
                body.append(f"<h1>{inline(text)}</h1>")
            else:
                base = slugify(re.sub(r"`|\*", "", text))
                count = used_slugs.get(base, 0)
                used_slugs[base] = count + 1
                slug = base if count == 0 else f"{base}-{count}"
                if level in (2, 3):
                    toc.append((level, slug, text))
                body.append(f'<h{level} id="{slug}">{inline(text)}</h{level}>')
            index += 1
            continue
        if stripped.startswith("|") and index + 1 < len(lines) and re.match(
            r"^\s*\|?[\s:|-]+\|?\s*$", lines[index + 1]
        ):
            header = split_table_row(stripped)
            index += 2
            rows: list[list[str]] = []
            while index < len(lines) and lines[index].strip().startswith("|"):
                rows.append(split_table_row(lines[index]))
                index += 1
            parts = ["<table><thead><tr>"]
            parts += [f"<th>{inline(cell)}</th>" for cell in header]
            parts.append("</tr></thead><tbody>")
            for row in rows:
                parts.append("<tr>" + "".join(f"<td>{inline(cell)}</td>" for cell in row) + "</tr>")
            parts.append("</tbody></table>")
            body.append("".join(parts))
            continue
        if stripped in ("---", "***", "___"):
            body.append("<hr>")
            index += 1
            continue
        if stripped.startswith(">"):
            quote: list[str] = []
            while index < len(lines) and lines[index].strip().startswith(">"):
                quote.append(lines[index].strip()[1:].strip())
                index += 1
            body.append("<blockquote><p>" + inline(" ".join(quote)) + "</p></blockquote>")
            continue
        list_match = re.match(r"^\s*(?:[-*+]|\d+\.)\s+(.*)$", line)
        if list_match:
            ordered = bool(re.match(r"^\s*\d+\.", line))
            items: list[str] = []
            while index < len(lines):
                item = re.match(r"^\s*(?:[-*+]|\d+\.)\s+(.*)$", lines[index])
                if not item:
                    if lines[index].startswith("  ") and lines[index].strip() and items:
                        items[-1] += " " + lines[index].strip()
                        index += 1
                        continue
                    break
                items.append(item.group(1).strip())
                index += 1
            tag = "ol" if ordered else "ul"
            body.append(f"<{tag}>" + "".join(f"<li>{inline(item)}</li>" for item in items) + f"</{tag}>")
            continue
        paragraph = [stripped]
        index += 1
        while (
            index < len(lines)
            and lines[index].strip()
            and not lines[index].strip().startswith(("#", "```", "|", ">"))
            and not re.match(r"^\s*(?:[-*+]|\d+\.)\s+", lines[index])
        ):
            paragraph.append(lines[index].strip())
            index += 1
        body.append("<p>" + inline(" ".join(paragraph)) + "</p>")

    toc_html = ""
    if toc:
        items = []
        for level, slug, text in toc:
            css = "toc-h3" if level == 3 else "toc-h2"
            items.append(f'<li class="{css}"><a href="#{slug}">{inline(text)}</a></li>')
        toc_html = '<nav class="toc" aria-label="Contents"><strong>Contents</strong><ul>' + \
            "".join(items) + "</ul></nav>"

    # Insert the TOC after the first heading/lede paragraph (after first h1 block).
    rendered = "\n".join(body)
    if toc_html:
        marker = rendered.find("</h1>")
        if marker != -1:
            end = rendered.find("\n", marker)
            if end == -1:
                rendered = rendered + "\n" + toc_html
            else:
                rendered = rendered[: end + 1] + toc_html + "\n" + rendered[end + 1 :]
        else:
            rendered = toc_html + "\n" + rendered
    return (
        "<!doctype html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{html.escape(title)}</title>\n"
        f"<style>\n{CSS}\n</style>\n</head>\n<body>\n<main>\n{rendered}\n"
        "<footer>Generated deterministically from docs/trust/whitepaper.md by "
        "scripts/build-whitepaper.py. No audit, certification, or customer is claimed.</footer>\n"
        "</main>\n</body>\n</html>\n"
    )


def self_test() -> int:
    sample = "# Title\n\nIntro with `code`, **bold**, *em* and [a link](https://example.org).\n\n## Section one\n\n- one\n- two\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n```sh\necho hi\n```\n\n> quote\n"
    first = render_markdown(sample)
    second = render_markdown(sample)
    if first != second:
        print("self-test: output not deterministic", file=sys.stderr)
        return 1
    for needle in (
        "<h1>Title</h1>",
        'id="section-one"',
        "<code>code</code>",
        "<strong>bold</strong>",
        "<em>em</em>",
        '<a href="https://example.org">a link</a>',
        "<table>",
        "<pre><code",
        "<blockquote>",
        'href="#section-one"',
    ):
        if needle not in first:
            print(f"self-test: missing {needle}", file=sys.stderr)
            return 1
    if "<script" in first:
        print("self-test: unexpected script tag", file=sys.stderr)
        return 1
    print("scripts/build-whitepaper.py self-test: ok")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", type=pathlib.Path, default=DEFAULT_SOURCE)
    parser.add_argument("--out", type=pathlib.Path, default=DEFAULT_OUT)
    parser.add_argument("--check", action="store_true", help="fail if the committed HTML is stale")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    if not args.source.is_file():
        print(f"error: whitepaper source not found: {args.source}", file=sys.stderr)
        return 1
    rendered = render_markdown(args.source.read_text(encoding="utf-8"))
    if args.check:
        if not args.out.is_file():
            print(f"error: missing {args.out} (run `python3 scripts/build-whitepaper.py`)", file=sys.stderr)
            return 1
        if args.out.read_text(encoding="utf-8") != rendered:
            print(f"error: {args.out} is stale (run `python3 scripts/build-whitepaper.py`)", file=sys.stderr)
            return 1
        print("scripts/build-whitepaper.py --check: ok")
        return 0
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(rendered, encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

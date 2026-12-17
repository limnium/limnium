#!/usr/bin/env python3
"""Insert or update a signed release entry in a Sparkle appcast feed.

Used by .github/workflows/release.yml after Sparkle's `sign_update`
produces `sparkle:edSignature` and `length` for the release DMG. The
template lives at packaging/appcast/appcast.xml; `--output dist/appcast.xml`
is uploaded as a release asset for the site deploy to publish at
https://www.limnium.org/updates/appcast.xml.

Example:

    scripts/update-appcast.py \
        --version 1.2.3 --tag v1.2.3 \
        --signature 'abc123...==' --length 12345678 \
        --output dist/appcast.xml

`sparkle:version` is the monotonic numeric build number derived from the
version (major*1000000 + minor*1000 + patch), matching CFBundleVersion
produced by scripts/package-macos-app.sh.
"""

import argparse
import html
import os
import re
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from xml.sax.saxutils import quoteattr

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_APPCAST = os.path.join(REPO_ROOT, "packaging", "appcast", "appcast.xml")
APPCAST_MARKER = "<!-- APPCAST_ITEMS -->"
MIN_SYSTEM_VERSION = "14.0"


def build_number(version):
    core = re.split(r"[-+]", version, 1)[0]
    parts = core.split(".")
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        raise ValueError("version %r is not x.y.z SemVer" % (version,))
    major, minor, patch = (int(part) for part in parts)
    return major * 1000000 + minor * 1000 + patch


def default_dmg_url(tag, version):
    return (
        "https://github.com/limnium/limnium/releases/download/%s/Limnium-%s.dmg"
        % (tag, version)
    )


def default_notes(version, tag):
    return (
        "<h2>What's new in Limnium %s</h2>\n"
        '<p>See the <a href="https://github.com/limnium/limnium/releases/tag/%s">'
        "release notes</a> for details.</p>"
        % (html.escape(version), html.escape(tag))
    )


def format_pub_date(explicit):
    if explicit:
        return explicit
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch and epoch.strip().isdigit():
        moment = datetime.fromtimestamp(int(epoch), tz=timezone.utc)
    else:
        moment = datetime.now(tz=timezone.utc)
    return moment.strftime("%a, %d %b %Y %H:%M:%S +0000")


def cdata(text):
    return text.replace("]]>", "]]]]><![CDATA[>")


def markdown_inline(text):
    escaped = html.escape(text)
    escaped = re.sub(
        r"\[([^\]]+)\]\(([^)\s]+)\)", r'<a href="\2">\1</a>', escaped
    )
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    return escaped


def markdown_to_html(text):
    """Small Markdown -> HTML conversion for GitHub-generated release notes."""
    out = []
    in_list = False
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        stripped = line.strip()
        if not stripped:
            if in_list:
                out.append("</ul>")
                in_list = False
            continue
        heading = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if heading:
            if in_list:
                out.append("</ul>")
                in_list = False
            level = min(6, len(heading.group(1)) + 1)
            out.append(
                "<h%d>%s</h%d>" % (level, markdown_inline(heading.group(2)), level)
            )
            continue
        bullet = re.match(r"^[-*]\s+(.*)$", stripped)
        if bullet:
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append("<li>%s</li>" % markdown_inline(bullet.group(1)))
            continue
        if in_list:
            out.append("</ul>")
            in_list = False
        out.append("<p>%s</p>" % markdown_inline(stripped))
    if in_list:
        out.append("</ul>")
    return "\n".join(out)


def render_item(version, build, pub_date, notes, dmg_url, signature, length):
    return (
        "    <item>\n"
        "      <title>Limnium {version}</title>\n"
        "      <pubDate>{pub_date}</pubDate>\n"
        "      <sparkle:version>{build}</sparkle:version>\n"
        "      <sparkle:shortVersionString>{version}</sparkle:shortVersionString>\n"
        "      <sparkle:minimumSystemVersion>{min_os}</sparkle:minimumSystemVersion>\n"
        "      <description><![CDATA[\n"
        "{notes}\n"
        "      ]]></description>\n"
        "      <enclosure\n"
        "        url={url}\n"
        "        sparkle:edSignature={signature}\n"
        "        length={length}\n"
        '        type="application/octet-stream" />\n'
        "    </item>"
    ).format(
        version=html.escape(version),
        pub_date=html.escape(pub_date),
        build=build,
        min_os=MIN_SYSTEM_VERSION,
        notes=cdata(notes),
        url=quoteattr(dmg_url),
        signature=quoteattr(signature),
        length=quoteattr(str(length)),
    )


def item_matches(block, version, tag):
    return (
        "<sparkle:shortVersionString>%s</sparkle:shortVersionString>" % version in block
        or "/download/%s/" % tag in block
        or "Limnium-%s.dmg" % version in block
    )


def update_appcast(text, item_text, version, tag):
    item_pattern = re.compile(r"[ \t]*<item>.*?</item>[ \t]*\n?", re.DOTALL)
    out = []
    last = 0
    replaced = False
    for match in item_pattern.finditer(text):
        if not item_matches(match.group(0), version, tag):
            continue
        out.append(text[last : match.start()])
        if not replaced:
            out.append(item_text + "\n")
            replaced = True
        last = match.end()
    out.append(text[last:])
    new_text = "".join(out)

    if not replaced:
        if APPCAST_MARKER in new_text:
            new_text = new_text.replace(
                APPCAST_MARKER, APPCAST_MARKER + "\n" + item_text, 1
            )
        else:
            index = new_text.rfind("</channel>")
            if index == -1:
                raise ValueError("appcast template has neither marker nor </channel>")
            new_text = new_text[:index] + item_text + "\n" + new_text[index:]
    return new_text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--appcast", default=DEFAULT_APPCAST, help="Source appcast XML")
    parser.add_argument("--output", default=None, help="Output path (default: in place)")
    parser.add_argument("--version", required=True, help="Release version, x.y.z")
    parser.add_argument("--tag", default=None, help="Release tag (default: v<version>)")
    parser.add_argument("--signature", required=True, help="Sparkle edSignature (base64)")
    parser.add_argument("--length", required=True, help="DMG byte length")
    parser.add_argument("--dmg-url", default=None, help="Enclosure URL")
    parser.add_argument("--notes-file", default=None, help="HTML release notes file")
    parser.add_argument(
        "--notes-markdown-file", default=None, help="Markdown release notes file"
    )
    parser.add_argument("--notes", default=None, help="Inline release notes")
    parser.add_argument("--pub-date", default=None, help="RFC 2822 pubDate")
    args = parser.parse_args()

    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?", args.version):
        sys.exit("error: --version %r is not x.y.z SemVer" % args.version)
    if not args.signature.strip():
        sys.exit("error: --signature must not be empty")
    if not args.length.isdigit() or int(args.length) <= 0:
        sys.exit("error: --length must be a positive integer")
    tag = args.tag or ("v" + args.version)
    if not tag.startswith("v"):
        tag = "v" + tag

    with open(args.appcast, encoding="utf-8") as fh:
        text = fh.read()
    try:
        ET.fromstring(text)
    except ET.ParseError as error:
        sys.exit("error: %s is not well-formed XML: %s" % (args.appcast, error))

    if args.notes_markdown_file:
        with open(args.notes_markdown_file, encoding="utf-8") as fh:
            notes = markdown_to_html(fh.read().strip())
    elif args.notes_file:
        with open(args.notes_file, encoding="utf-8") as fh:
            notes = fh.read().strip()
    elif args.notes:
        notes = args.notes
    else:
        notes = default_notes(args.version, tag)

    dmg_url = args.dmg_url or default_dmg_url(tag, args.version)
    build = build_number(args.version)
    pub_date = format_pub_date(args.pub_date)
    item_text = render_item(
        args.version, build, pub_date, notes, dmg_url, args.signature, args.length
    )
    new_text = update_appcast(text, item_text, args.version, tag)

    try:
        ET.fromstring(new_text)
    except ET.ParseError as error:
        sys.exit("error: generated appcast is not well-formed XML: %s" % error)

    output = args.output or args.appcast
    os.makedirs(os.path.dirname(os.path.abspath(output)), exist_ok=True)
    with open(output, "w", encoding="utf-8") as fh:
        fh.write(new_text)
    print(
        "updated appcast: Limnium %s (build %d, %s bytes) -> %s"
        % (args.version, build, args.length, output)
    )


if __name__ == "__main__":
    sys.exit(main())

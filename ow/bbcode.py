"""Render source descriptions in the subset understood by description-codec.js."""

from __future__ import annotations

import re
from collections.abc import Callable
from urllib.parse import unquote, urljoin, urlsplit

from markdown_it import MarkdownIt
from selectolax.lexbor import LexborHTMLParser, LexborNode

_MARKDOWN = MarkdownIt("commonmark", {"html": False}).enable(["table", "strikethrough"])
_INLINE = {
    "strong": "b",
    "b": "b",
    "em": "i",
    "i": "i",
    "u": "u",
    "s": "strike",
    "strike": "strike",
    "del": "strike",
    "code": "code",
}
_BLOCK = {"blockquote": "quote", "table": "table", "tr": "tr", **{f"h{i}": f"h{i}" for i in range(1, 7)}}
_STEAM = {"bb_" + tag: tag for tag in (*_BLOCK, "spoiler", "strike", "u", "b", "i", "hr")}
_STEAM.update(bb_code="pre", bb_quote="blockquote", bb_ul="ul", bb_ol="ol", bb_olist="ol")
_TOKEN = re.compile(
    r"\[(/?)(h[1-6]|b|i|u|strike|spoiler|code|url|img|list|quote|table|tr|td)(?:=[^\]\n]*)?]", re.IGNORECASE
)


_ENCODED_SCHEME = re.compile(r"^https?%3A%2F%2F", re.I)
_DAMAGED = re.compile(r"@@MDPLACEHOLDER_\d+@@|\[(?:url=|img])https?%3A%2F%2F", re.I)
_CODE = re.compile(r"(\[code].*?\[/code]|`[^`\n]*`)", re.I | re.S)


def damaged_description(text: str) -> bool:
    """Don't publish converter artifacts. Literal examples inside code are valid."""
    return any(_DAMAGED.search(part) for part in _CODE.split(text)[::2])


def normalize_link(raw: str | None, *, base: str = "", steam_link: Callable[[str], str] | None = None) -> str:
    """Only decode an encoded outer URL, never escapes belonging to its path or query."""
    if not raw:
        return ""

    def decode_outer(value: str) -> str:
        if _ENCODED_SCHEME.match(value):
            value = unquote(value, errors="strict")
        if any(ord(c) < 32 for c in value) or "\\" in value:
            raise ValueError("Invalid URL character")
        return value

    try:
        url = urljoin(base, decode_outer(raw.strip()))
        if steam_link:
            url = decode_outer(steam_link(url))
        parsed = urlsplit(url)
        if parsed.scheme not in {"https", "http"} or not parsed.hostname or parsed.username is not None:
            return ""
    except ValueError:
        return ""
    return url.replace("[", "%5B").replace("]", "%5D").replace(" ", "%20")


def html_to_bbcode(text: str, *, base: str = "", steam_link: Callable[[str], str] | None = None) -> str:
    if not text:
        return ""

    def link(raw: str | None) -> str:
        return normalize_link(raw, base=base, steam_link=steam_link)

    def render(node: LexborNode, depth: int = 0, in_list: bool = False) -> str:
        tag = node.tag
        if tag == "-text":
            content = re.sub(r"\s+", " ", node.text())
            return steam_link(content) if steam_link else content
        if tag in {"script", "style", "template", "-comment", "noscript"}:
            return ""
        if depth > 64:
            return node.text()
        attrs = node.attributes
        if steam_link:
            classes = (attrs.get("class") or "").split()
            if tag == "span" and "bb_link_host" in classes:
                return ""
            tag = next((_STEAM[c] for c in classes if c in _STEAM), tag)
        if tag == "br":
            return "\n"
        if tag == "hr":
            return "\n[hr]\n"
        if tag == "img":
            src = link(attrs.get("data-src") or attrs.get("src"))
            return f"[img]{src}[/img]" if src else (attrs.get("alt") or "")
        if tag == "pre":
            return "\n[code]" + node.text().strip("\n") + "[/code]\n"
        # The site only interprets literal text inside table cells.
        if tag in {"td", "th"}:
            return (
                "[td]"
                + "".join(
                    child.text()
                    for child in node.traverse(include_text=True)
                    if child.tag == "-text"
                    and "bb_link_host" not in (child.parent.attributes.get("class") or "").split()
                ).strip()
                + "[/td]"
            )
        parts = []
        child = node.child
        while child is not None:
            parts.append(render(child, depth + 1, in_list or tag in {"ul", "ol"}))
            child = child.next
        content = "".join(parts)
        value = content.strip()
        if not value:
            return content
        if tag == "a":
            href = link(attrs.get("href"))
            if not href:
                return content
            # Steam permits a single link around headings, banners and line breaks.
            # The site's renderer parses inline markup one line at a time.
            lines = []
            for line in content.split("\n"):
                heading = re.fullmatch(r"\[(h[1-6])](.*?)\[/\1]", line)
                if heading:
                    name, title = heading.groups()
                    lines.append(f"[{name}][url={href}]{title}[/url][/{name}]")
                else:
                    lines.append(f"[url={href}]{line}[/url]" if line.strip() else line)
            return "\n".join(lines)
        if tag == "code" and "`" not in value and "\n" not in value:
            return "`" + value + "`"
        if tag in _INLINE or tag == "spoiler":
            name = _INLINE.get(tag, tag)
            # Inline tags cannot span separate paragraphs on the site.
            return "\n".join(f"[{name}]{line}[/{name}]" if line else "" for line in content.split("\n"))
        if tag in _BLOCK:
            name = _BLOCK[tag]
            return f"\n[{name}]{value}[/{name}]\n"
        if tag == "li":
            return "\n[*] " + value + "\n"
        if tag in {"ul", "ol"}:
            # Nested [list] would terminate the outer list at its first closing tag.
            return "\n" + value + "\n" if in_list else f"\n[list]\n{value}\n[/list]\n"
        if tag in {"p", "div", "section"}:
            return "\n" + value + "\n"
        return content

    rendered = render(LexborHTMLParser(text).body)
    chunks = re.split(r"(\[code].*?\[/code])", rendered, flags=re.DOTALL)
    for i in range(0, len(chunks), 2):
        chunks[i] = re.sub(r"\[/img][ \t]*(?=\[img])", "[/img]\n", chunks[i])
        chunks[i] = re.sub(r"\n{3,}", "\n\n", re.sub(r" *\n *", "\n", chunks[i]))
    return "".join(chunks).strip()


def markdown_to_bbcode(text: str, *, base: str = "") -> str:
    return html_to_bbcode(_MARKDOWN.render(text or ""), base=base)


def bbcode_to_text(text: str) -> str:
    text = re.sub(r"\[img(?:=[^\]]*)?].*?\[/img]", " ", text, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"(?<!`)`([^`\n]+)`", r"\1", text)
    text = _TOKEN.sub("", text).replace("[*]", " ").replace("[hr]", " ")
    return " ".join(text.split())


def limit_description(text: str, limit: int) -> str:
    """Reserve closing tags while cutting. Never include a partial image or URL."""
    if len(text) <= limit:
        return text
    stack: list[str] = []
    end = 0
    for match in _TOKEN.finditer(text, 0, limit + 1):
        if match.start() >= limit:
            break
        closing, name = match.groups()
        name = name.lower()
        if stack and stack[-1] in {"code", "img"} and name != stack[-1]:
            continue
        needed = 3 + len(name) + (name == "list")
        if closing:
            if not stack or stack[-1] != name:
                continue
            stack.pop()
        else:
            if match.end() + needed > limit:
                limit = match.start()
                break
            if name == "img" and text.find("[/img]", match.end(), limit) < 0:
                limit = match.start()
                break
            stack.append(name)
        end = match.end()
        if closing:
            limit += needed
        else:
            limit -= needed
    result = text[:limit].rstrip()
    if result.rfind("[", end) > result.rfind("]", end):
        result = result[: result.rfind("[")].rstrip()
    for name in reversed(stack):
        result += ("\n" if name == "list" else "") + f"[/{name}]"
    return result

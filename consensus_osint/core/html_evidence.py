"""Preserve original markup while excluding uninstantiated HTML evidence."""
import html
import re
import unicodedata
from html.parser import HTMLParser

_COMMENT_END = re.compile(r"--!?>")
_COMMENT_ABRUPT_END = re.compile(r"-?>")
_JSON_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")


def mentions_query(text: str, query: str) -> bool:
    """Whether a response names the query, including its escaped spellings.

    JSON APIs commonly send non-ASCII names as backslash-u escapes and pages send
    character references; a raw substring test would call those responses
    unrelated to the name they were asked about.
    """
    needle = (query or "").strip().lower()
    haystack = (text or "").lower()
    if needle in haystack:
        return True
    if "\\" not in haystack and "&" not in haystack and needle.isascii():
        return False
    decoded = _JSON_ESCAPE.sub(lambda match: chr(int(match.group(1), 16)), text or "").replace("\\/", "/")
    try:  # join surrogate pairs used for characters outside the basic plane
        decoded = decoded.encode("utf-16", "surrogatepass").decode("utf-16")
    except UnicodeError:
        pass
    decoded = unicodedata.normalize("NFC", html.unescape(decoded)).lower()
    return unicodedata.normalize("NFC", needle) in decoded


_NON_PROFILE = {"template", "script", "style", "noscript", "nav", "form", "aside", "footer"}
_VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
              "param", "source", "track", "wbr"}


class _ProfileIdentity(HTMLParser):
    """Keep headings and ownership metadata; scan the full page for contradictory declarations."""

    def __init__(self, query):
        super().__init__(convert_charrefs=True)
        self.name = unicodedata.normalize("NFC", query).casefold()
        handle = re.escape(self.name)
        self.identity_label = re.compile(
            rf"(?:@?{handle}(?:['’]s (?:profile|page|account)| on [^|]+)?|"
            rf"[^()@]+\(\s*@{handle}\s*\)|"
            rf"(?:profile (?:of|for)|(?:profile|member|username|user)\s*:)\s*@?{handle}|"
            # Forum software titles its profile pages "<name>'s profile" or
            # "Profile of <name>" in the board language; a board name may follow.
            rf"{handle}的(?:个人资料|個人資料|空间|空間)(?:[\s_\-].*)?|"
            rf"(?:профиль пользователя|perfil de|profilo di|profil de|profil von)\s+@?{handle})")
        self.declared = None
        self.has_label = self.named = False
        self.heading = self.excluded = ""
        self.excluded_depth = 0
        self.parts = []
        self.sole_text = ""

    def label(self, value):
        value = unicodedata.normalize("NFC", value).strip().casefold()
        if not value:
            return
        self.has_label = True
        # Site titles often append their brand. A person's name somewhere in
        # an article headline or search title does not identify the page owner.
        label = re.split(r"\s+[-–—]\s+|\s*[•|]\s*", value, maxsplit=1)[0]
        if (label not in {"home", "welcome", "members only", "sign in", "log in", "profile"}
                and not re.search(r"\b(?:search results?|sign in|log in|access denied)\b", value)
                and self.identity_label.fullmatch(label)):
            self.named = True

    def handle_starttag(self, tag, attrs):
        if self.excluded_depth:
            self.excluded_depth += tag == self.excluded
            return
        attributes = dict(attrs)
        if (tag in _NON_PROFILE or "hidden" in attributes or "inert" in attributes
                or (attributes.get("aria-hidden") or "").lower() == "true"
                or (attributes.get("role") or "").lower() in {"navigation", "search"}
                or re.search(r"display\s*:\s*none|visibility\s*:\s*hidden", attributes.get("style") or "", re.I)):
            if tag not in _VOID_TAGS:
                self.excluded, self.excluded_depth = tag, 1
            return
        if tag in {"title", "h1"}:
            self.heading, self.parts = tag, []
        elif tag == "meta":
            kinds = {(value or "").lower() for key, value in attrs if key in {"property", "name"}}
            values = [value or "" for key, value in attrs if key == "content"]
            if "profile:username" in kinds:
                valid = (len(kinds) == len(values) == 1 and
                         unicodedata.normalize("NFC", values[0]).strip().casefold() in (self.name, "@" + self.name))
                self.declared = self.declared is not False and valid
            elif kinds & {"og:title", "twitter:title"} and len(values) == 1:
                self.label(values[0])

    def handle_startendtag(self, tag, attrs):
        # HTML ignores a trailing slash on non-void elements, including templates.
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if self.excluded_depth:
            if tag == self.excluded:
                self.excluded_depth -= 1
            return
        if self.heading == tag:
            self.label(" ".join(self.parts))
            self.heading, self.parts = "", []

    def handle_data(self, data):
        if self.excluded_depth or not (value := data.strip()):
            return
        if self.heading:
            self.parts.append(value)
        if self.sole_text is not None:
            value = unicodedata.normalize("NFC", value).casefold()
            value = (self.sole_text + " " + value).strip()
            self.sole_text = value if len(value) <= len(self.name) + 1 else None


def profile_names_query(text: str, query: str) -> bool:
    """Whether the page identifies the queried handle independently of navigation or a request echo."""
    if not query or not mentions_query(text, query):
        return False
    page = _ProfileIdentity(query)
    try:
        page.feed(text)
        page.close()
    except (ValueError, AssertionError):
        return False
    if page.declared is not None:
        return page.declared
    if not page.has_label and page.sole_text in (page.name, "@" + page.name):
        page.label(page.sole_text)
    return page.named


def mask_comments(text: str) -> str:
    if "<!--" not in text:
        return text
    offsets = [0]
    offsets.extend(match.end() for match in re.finditer("\n", text))
    spans = []

    class Comments(HTMLParser):
        def parse_comment(self, i, report=True):
            # Python patch releases differ on abrupt/malformed closes and on
            # whether EOF comments call handle_comment. Consume each comment
            # here so its boundary is stable and spans cannot overlap. The
            # parser still protects quoted attributes and script/style data.
            close = (_COMMENT_ABRUPT_END.match(self.rawdata, i + 4)
                     or _COMMENT_END.search(self.rawdata, i + 4))
            end = close.end() if close else len(self.rawdata)
            line, column = self.getpos()
            start = offsets[line - 1] + column
            spans.append((start, start + end - i))
            return end

    parser = Comments(convert_charrefs=False)
    parser.feed(text)
    parser.close()
    pieces = []
    previous = 0
    for start, end in spans:
        pieces.extend((text[previous:start], " " * (end - start)))
        previous = end
    pieces.append(text[previous:])
    return "".join(pieces)


def mask_inert(text: str) -> str:
    """Mask comments and template fragments without reserializing live markup."""
    return mask_elements(mask_comments(text), ("template",))


def mask_elements(text: str, names: tuple[str, ...]) -> str:
    """Mask the named elements and their contents, keeping every other offset."""
    lowered = text.lower()
    if not any("<" + name in lowered for name in names):
        return text
    offsets = [0]
    offsets.extend(match.end() for match in re.finditer("\n", text))
    spans = []

    class Templates(HTMLParser):
        depth = 0
        start = 0
        name = None

        def position(self):
            line, column = self.getpos()
            return offsets[line - 1] + column

        def handle_starttag(self, tag, attrs):
            if tag == self.name if self.depth else tag in names:
                if self.depth == 0:
                    self.start = self.position()
                    self.name = tag
                self.depth += 1

        def handle_startendtag(self, tag, attrs):
            # A slash does not close a non-void HTML template element.
            self.handle_starttag(tag, attrs)

        def handle_endtag(self, tag):
            if tag == self.name and self.depth:
                self.depth -= 1
                if not self.depth:
                    end = text.find(">", self.position())
                    spans.append((self.start, end + 1 if end >= 0 else len(text)))

    parser = Templates(convert_charrefs=False)
    parser.feed(text)
    parser.close()
    if parser.depth:
        spans.append((parser.start, len(text)))
    pieces = []
    previous = 0
    for start, end in spans:
        pieces.extend((text[previous:start], " " * (end - start)))
        previous = end
    pieces.append(text[previous:])
    return "".join(pieces)

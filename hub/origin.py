"""Origin labels that travel with text, survive storage, and gate actions.

A label records where a run of characters came from. It is not a safety verdict
and never depends on what the text says: text cannot relabel itself, and no
model output can change a label. Only `Origin.OWNER` text may create, widen or
trigger an action or a memory write; every other origin is quoted data.

A `Marked` value is a string plus a contiguous, gap-free cover of (start, end,
origin) spans, so a label cannot be lost by slicing, joining or storing the
text. Unlabelled or malformed stored labels decode as `Origin.UNKNOWN`, which is
the most restrictive label, never as owner text.
"""

from dataclasses import dataclass
from enum import StrEnum

from hub.orchestrator.schemas import digest


class Origin(StrEnum):
    OWNER = "owner"  # typed by the owner in his own client
    DOCUMENT = "document"  # pasted outside text or local file contents
    WEB = "web"  # search results, snippets and fetched pages
    SCREEN = "screen"  # screen capture, window titles, clipboard
    TOOL = "tool"  # tool, CLI and adapter output
    MODEL = "model"  # text a model wrote
    MEMORY = "memory"  # stored rows whose own label is missing
    UNKNOWN = "unknown"  # anything unlabelled


# Restriction rank. OWNER is the only trusted origin; mixed text keeps the most
# restrictive label of its parts. Ranks order reporting only: every rank above
# zero is denied action authority by the same rule.
RANK = {
    Origin.OWNER: 0,
    Origin.MODEL: 1,
    Origin.DOCUMENT: 2,
    Origin.WEB: 2,
    Origin.SCREEN: 2,
    Origin.TOOL: 2,
    Origin.MEMORY: 3,
    Origin.UNKNOWN: 4,
}

# Text that may be replayed into trusted model context: the owner's own words
# and a model's own earlier reply. Anything derived from outside text is quoted
# data again on the next turn, never recovered history.
REPLAYABLE = (Origin.OWNER, Origin.MODEL)


class OriginDenied(PermissionError):
    """Raised when outside text reaches a decision reserved for the owner."""


@dataclass(frozen=True)
class Marked:
    """Immutable text with a complete origin cover. Invalid covers never exist."""

    text: str
    spans: tuple

    def __post_init__(self):
        if type(self.text) is not str or type(self.spans) is not tuple:
            raise ValueError("invalid marked text")
        position = 0
        for span in self.spans:
            if (
                type(span) is not tuple
                or len(span) != 3
                or type(span[0]) is not int
                or type(span[1]) is not int
                or type(span[2]) is not Origin
                or span[0] != position
                or span[1] <= span[0]
            ):
                raise ValueError("invalid origin span")
            position = span[1]
        if position != len(self.text):
            raise ValueError("origin cover is incomplete")

    @classmethod
    def label(cls, text, origin):
        if type(origin) is not Origin:
            raise ValueError("unknown origin")
        if not isinstance(text, str):
            raise ValueError("invalid marked text")
        return cls(text, ((0, len(text), origin),) if text else ())

    @classmethod
    def owner(cls, text):
        return cls.label(text, Origin.OWNER)

    @classmethod
    def outside(cls, text, origin=Origin.UNKNOWN):
        if origin is Origin.OWNER:
            raise ValueError("outside text cannot be owner text")
        return cls.label(text, origin)

    @classmethod
    def join(cls, parts):
        """Concatenate marked parts, keeping every part's own label."""
        text = []
        spans = []
        position = 0
        for part in parts:
            if type(part) is not Marked:
                raise ValueError("invalid marked text")
            text.append(part.text)
            for start, end, origin in part.spans:
                if (
                    spans
                    and spans[-1][2] is origin
                    and spans[-1][1] == position + start
                ):
                    spans[-1] = (spans[-1][0], position + end, origin)
                else:
                    spans.append((position + start, position + end, origin))
            position += len(part.text)
        return cls("".join(text), tuple(spans))

    def segments(self):
        return tuple(
            (self.text[start:end], origin) for start, end, origin in self.spans
        )

    def outside_segments(self):
        return tuple(
            (origin, chunk)
            for chunk, origin in self.segments()
            if origin is not Origin.OWNER
        )

    def origins(self):
        return frozenset(origin for _, _, origin in self.spans)

    def has_outside(self):
        return any(origin is not Origin.OWNER for _, _, origin in self.spans)

    def floor(self):
        """The most restrictive label present, preserved across artifacts.

        A value with no labelled characters has nothing to vouch for it, so it
        reports UNKNOWN. Absence of a label is never read as owner text.
        """
        return max(self.origins(), key=RANK.get, default=Origin.UNKNOWN)

    def owner_text(self, separator=" "):
        """Only the owner's own characters. Outside runs are dropped, not read.

        Separators keep neighbouring owner words apart so dropping outside text
        cannot fuse two owner words into a third one.
        """
        return "".join(
            chunk if origin is Origin.OWNER else separator
            for chunk, origin in self.segments()
        ).strip()

    def redacted(self, placeholder="[outside text removed]", keep=(Origin.OWNER,)):
        return self.redacted_marked(placeholder, keep).text

    def redacted_marked(
        self, placeholder="[outside text removed]", keep=(Origin.OWNER,)
    ):
        """Replace runs outside `keep` with a placeholder, keeping their labels."""
        return Marked.join(
            Marked.label(chunk if origin in keep else placeholder, origin)
            for chunk, origin in self.segments()
        )

    def record(self):
        return {
            "text": self.text,
            "spans": [[start, end, str(origin)] for start, end, origin in self.spans],
        }


def from_record(record):
    """Decode stored labels, failing closed to UNKNOWN rather than to owner."""
    if isinstance(record, str):
        return Marked.label(record, Origin.UNKNOWN)
    if type(record) is not dict or set(record) != {"text", "spans"}:
        raise ValueError("invalid origin record")
    text, spans = record["text"], record["spans"]
    if not isinstance(text, str) or type(spans) is not list:
        raise ValueError("invalid origin record")
    cover = []
    for span in spans:
        if (
            type(span) is not list
            or len(span) != 3
            or type(span[0]) is not int
            or type(span[1]) is not int
            or span[2] not in tuple(Origin)
        ):
            raise ValueError("invalid origin record")
        cover.append((span[0], span[1], Origin(span[2])))
    return Marked(text, tuple(cover))


def restore(record, text=None):
    """Stored labels for `text`, or UNKNOWN when they are absent or unusable."""
    try:
        marked = from_record(record)
    except (ValueError, TypeError):
        marked = None
    if marked is None or (text is not None and marked.text != text):
        return Marked.label("" if text is None else text, Origin.UNKNOWN)
    return marked


def owner_binding(text):
    """Digest of the owner's own request, for binding an approval to it."""
    if not isinstance(text, str):
        raise ValueError("invalid owner request")
    return digest({"owner_request": text})

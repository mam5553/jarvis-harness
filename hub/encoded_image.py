"""Shared encoded-image detection for cloud egress screening.

Cloud CLIs are text-only. Any prompt that carries an image data URI or a raw
base64 (or base64url) PNG, JPEG, GIF, WebP, or BMP payload must be rejected
before it reaches a cloud provider, including when the payload is glued to an
assignment (image=iVBORw0KGgo...), wrapped in JSON quotes, split by MIME line
breaks, or embedded directly after other base64 characters.
"""

import base64
import binascii
import re

DATA_IMAGE_URI = re.compile(
    r"data\s*:\s*image/[a-z0-9.+-]+(?:;[a-z0-9.=+-]+)*\s*,",
    re.I,
)
# MIME and email transports wrap base64 at fixed column widths, so a line
# break or space can land anywhere, including inside the image signature
# itself ("iVBO\nRw0KGgo"). Whitespace is therefore tolerated between every
# signature character as well as between payload characters.
_B64_GAP = r"\s*"
_B64_CHAR = r"[A-Za-z0-9+/=_-]"
# Characters that continue a base64 token. "=" is deliberately excluded: it is
# only base64 padding, and it is also the assignment operator, so
# "image=iVBORw0KGgo..." must still be detected.
_B64_CONTINUATION = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_"
)


def _spaced_signature(signature):
    """Join signature atoms with optional whitespace; '[' starts a character class."""
    atoms = []
    index = 0
    while index < len(signature):
        if signature[index] == "[":
            end = signature.index("]", index) + 1
            atoms.append(signature[index:end])
            index = end
        else:
            atoms.append(re.escape(signature[index]))
            index += 1
    return _B64_GAP.join(atoms)


# Long, distinctive signatures (PNG, JPEG, GIF, WebP) are matched wherever they
# occur, so a payload embedded straight after other base64 text is still caught.
_DISTINCTIVE_SIGNATURES = (
    _spaced_signature("iVBORw0KGgo") + r"(?:" + _B64_CHAR + r"\s*){24,}",
    _spaced_signature("[/_]9j[/_]") + r"(?:" + _B64_CHAR + r"\s*){32,}",
    _spaced_signature("R0lGOD[dl]h") + r"(?:" + _B64_CHAR + r"\s*){24,}",
    _spaced_signature("UklGR") + r"(?:" + _B64_CHAR + r"\s*){32,}",
)
_BMP_SIGNATURE = _spaced_signature("Qk[0-3]") + r"(?:" + _B64_CHAR + r"\s*){48,}"
DISTINCTIVE_BASE64_IMAGE = re.compile("(?:" + "|".join(_DISTINCTIVE_SIGNATURES) + ")")
BMP_BASE64_IMAGE = re.compile(_BMP_SIGNATURE)
_BMP_DIB_HEADER_SIZES = frozenset({12, 16, 40, 52, 56, 64, 108, 124})

# Boundary-anchored form kept for callers and tests that inspect the pattern.
# "=" is not part of the lookbehind so assignment-prefixed payloads match.
RAW_BASE64_IMAGE = re.compile(
    r"(?<![A-Za-z0-9+/_-])"
    r"(?:" + "|".join(_DISTINCTIVE_SIGNATURES + (_BMP_SIGNATURE,)) + r")"
)


def _bmp_header_ok(candidate):
    compact = re.sub(r"\s+", "", candidate).replace("-", "+").replace("_", "/")
    compact = compact[: len(compact) // 4 * 4]
    try:
        raw = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError):
        return False
    if len(raw) < 18 or raw[:2] != b"BM" or raw[6:10] != b"\x00\x00\x00\x00":
        return False
    return int.from_bytes(raw[14:18], "little") in _BMP_DIB_HEADER_SIZES


def _bmp_present(text):
    for match in BMP_BASE64_IMAGE.finditer(text):
        start = match.start()
        if start and text[start - 1] in _B64_CONTINUATION:
            if _bmp_header_ok(match.group(0)):
                return True
        else:
            return True
    return False


def contains_encoded_image(text):
    """Return True if text carries an image data URI or raw base64 image payload."""
    if not isinstance(text, str) or not text:
        return False
    return bool(
        DATA_IMAGE_URI.search(text)
        or DISTINCTIVE_BASE64_IMAGE.search(text)
        or _bmp_present(text)
    )

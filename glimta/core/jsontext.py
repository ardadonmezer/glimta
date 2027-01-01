"""Reading JSON that this program did not write itself.

``json.loads`` accepts two kinds of text nothing can be done with afterwards:

- a string with half of a surrogate pair in it (``"\\ud800"``). It is valid
  JSON and no text: it cannot be written as UTF-8, so not into an answer and
  not into a file;
- objects and lists nested deeper than MAX_DEPTH.

``loads`` refuses both with a ValueError, which is what every reader already
handles for a text that is not JSON.
"""

from __future__ import annotations

import json
import re

#: How deep objects and lists may stand in one another. The deepest file and
#: answer of this program is under twenty.
MAX_DEPTH = 64

_SURROGATE = re.compile(r"\\u[dD][89a-fA-F]|[\ud800-\udfff]")


class UnusableJson(ValueError):
    """Valid JSON whose value cannot be used: too deep, or not writable as
    UTF-8. The text itself is not kept."""


def _too_deep(value: object) -> bool:
    level = [value]
    for _ in range(MAX_DEPTH):
        level = [child for item in level if isinstance(item, (dict, list))
                 for child in (item.values() if isinstance(item, dict) else item)]
        if not level:
            return False
    return True


def loads(raw: bytes | str) -> object:
    """``json.loads(raw)``, or ValueError: not JSON, not UTF-8 (bytes are
    decoded strictly), or UnusableJson."""
    text = raw if isinstance(raw, str) else bytes(raw).decode(json.detect_encoding(bytes(raw)))
    try:
        value = json.loads(text)
        if _too_deep(value):
            raise UnusableJson("nested too deep")
        if _SURROGATE.search(text):
            json.dumps(value, ensure_ascii=False).encode("utf-8")
    except RecursionError:
        raise UnusableJson("nested too deep") from None
    except UnicodeEncodeError:
        raise UnusableJson("text that cannot be written as UTF-8") from None
    return value

import json
from typing import Any, Dict, List, NamedTuple

from . import rules


class Finding(NamedTuple):
    check: str
    severity: str
    message: str


class InputError(Exception):
    pass


def show(text: str, limit: int = 40) -> str:
    out = "".join(c if " " <= c <= "~" else "?" for c in text)
    return out if len(out) <= limit else out[:limit] + "..."


def text_of(value: Any) -> str:
    if isinstance(value, str):
        return show(value)
    pending: List[Any] = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            for key, child in item.items():
                if (key in rules.SECRET_KEYS or key in rules.SECRET_LISTS
                        or any(word in key.lower() for word in rules.SECRET_WORDS)):
                    return "[redacted]"
                pending.append(child)
        elif isinstance(item, list):
            pending.extend(item)
    return show(compact_json_prefix(value, 41))


def compact_json_prefix(value: Any, budget: int) -> str:
    """Return the start of json.dumps(value, ensure_ascii=True, separators=(",", ":")).

    The text is at least budget characters long unless the whole value is
    shorter. It uses an explicit stack, so deep nesting cannot raise
    RecursionError, and it stops early, so a large value stays cheap.
    """
    parts: List[str] = []
    size = 0
    stack: List[Any] = [(value,)]
    while stack and size < budget:
        entry = stack.pop()
        if isinstance(entry, str):
            piece = entry
        else:
            item = entry[0]
            if isinstance(item, dict):
                piece = "{"
                stack.append("}")
                pairs = list(item.items())
                for index in range(len(pairs) - 1, -1, -1):
                    key, child = pairs[index]
                    stack.append((child,))
                    stack.append(("," if index else "") + json.dumps(str(key), ensure_ascii=True) + ":")
            elif isinstance(item, list):
                piece = "["
                stack.append("]")
                for index in range(len(item) - 1, -1, -1):
                    stack.append((item[index],))
                    if index:
                        stack.append(",")
            else:
                piece = json.dumps(item, ensure_ascii=True)
        parts.append(piece)
        size += len(piece)
    return "".join(parts)


def tally(results: List[Any]) -> Dict[str, int]:
    counts = {"errors": 0, "warnings": 0, "infos": 0}
    for _, found in results:
        for f in found:
            counts[f.severity + "s"] += 1
    return counts


def render_text(results: List[Any], order: tuple) -> str:
    lines: List[str] = []
    per_check: Dict[str, int] = {}
    for name, found in results:
        for f in found:
            lines.append("%s %s %s: %s" % (name, f.check, f.severity, f.message))
            per_check[f.check] = per_check.get(f.check, 0) + 1
    counts = tally(results)
    detail = ", ".join("%s %d" % (c, per_check[c]) for c in order if c in per_check)
    lines.append("findings: %d errors, %d warnings, %d infos%s" % (counts["errors"], counts["warnings"], counts["infos"], " (" + detail + ")" if detail else ""))
    return chr(10).join(lines) + chr(10)


def render_json(results: List[Any]) -> str:
    doc = {
        "files": [{"file": name, "findings": [{"check": f.check, "severity": f.severity, "message": f.message} for f in found]} for name, found in results],
        "summary": tally(results),
    }
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + chr(10)

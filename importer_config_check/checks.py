from collections import deque
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Set, Tuple

from . import rules
from .model import Finding, show, text_of


class _AhoCorasick:
    def __init__(self, patterns: Iterable[str]) -> None:
        self.goto: List[Dict[str, int]] = [{}]
        self.fail: List[int] = [0]
        self.match_len: List[int] = [0]
        for pat in patterns:
            node = 0
            for ch in pat:
                nxt = self.goto[node].get(ch)
                if nxt is None:
                    nxt = len(self.goto)
                    self.goto[node][ch] = nxt
                    self.goto.append({})
                    self.fail.append(0)
                    self.match_len.append(0)
                node = nxt
            if len(pat) > self.match_len[node]:
                self.match_len[node] = len(pat)
        queue: deque[int] = deque(self.goto[0].values())
        while queue:
            node = queue.popleft()
            for ch, nxt in self.goto[node].items():
                queue.append(nxt)
                f = self.fail[node]
                while f and ch not in self.goto[f]:
                    f = self.fail[f]
                target = self.goto[f].get(ch, 0)
                self.fail[nxt] = target
                if self.match_len[target] > self.match_len[nxt]:
                    self.match_len[nxt] = self.match_len[target]

    def redact(self, text: str) -> str:
        if len(self.goto) == 1:
            return text
        spans: List[Tuple[int, int]] = []
        node = 0
        goto = self.goto
        fail = self.fail
        match_len = self.match_len
        for idx, ch in enumerate(text):
            while node and ch not in goto[node]:
                node = fail[node]
            node = goto[node].get(ch, 0)
            mlen = match_len[node]
            if mlen:
                spans.append((idx - mlen + 1, idx + 1))
        if not spans:
            return text
        spans.sort()
        merged: List[Tuple[int, int]] = []
        for start, end in spans:
            if merged and start < merged[-1][1]:
                if end > merged[-1][1]:
                    merged[-1] = (merged[-1][0], end)
            else:
                merged.append((start, end))
        parts: List[str] = []
        pos = 0
        for start, end in merged:
            if start > pos:
                parts.append(text[pos:start])
            parts.append("[redacted]")
            pos = end
        if pos < len(text):
            parts.append(text[pos:])
        return "".join(parts)


class SecretValues:
    def __init__(self, scalars: FrozenSet[Tuple[type, Any]], strings: FrozenSet[str]) -> None:
        self.scalars = scalars
        self.strings = strings
        self._matcher: Optional[_AhoCorasick] = None

    def redact_string(self, value: str) -> str:
        if value in self.strings:
            return "[redacted]"
        if self._matcher is None:
            # Match every non-empty secret, short ones too: a 3-character
            # token inside a longer value must not be printed either.
            self._matcher = _AhoCorasick(s for s in self.strings if s)
        return self._matcher.redact(value)


def is_column(key: str) -> bool:
    return key.isascii() and key.isdigit()


def _is_secret_key(key: str, top: bool, value: Any) -> bool:
    if top and key in rules.SECRET_KEYS:
        return True
    if top and key in rules.SECRET_LISTS and isinstance(value, list):
        return True
    return any(word in key.lower() for word in rules.SECRET_WORDS)


def collect_secret_values(doc: Dict[str, Any]) -> SecretValues:
    scalars: Set[Tuple[type, Any]] = set()
    strings: Set[str] = set()
    stack: List[Tuple[Optional[str], Any, bool, bool]] = [(None, doc, True, False)]
    while stack:
        key, value, top, protected = stack.pop()
        if key is not None:
            protected = protected or _is_secret_key(key, top, value)
        if isinstance(value, dict):
            for child_key, child in value.items():
                stack.append((child_key, child, key is None and top, protected))
        elif isinstance(value, list):
            for child in value:
                stack.append((None, child, False, protected))
        elif protected and value is not None:
            if isinstance(value, str):
                if value != "":
                    scalars.add((str, value))
                    strings.add(value)
            elif isinstance(value, (int, float, bool)):
                scalars.add((type(value), value))
                if not isinstance(value, bool):
                    strings.add(str(value))
    return SecretValues(frozenset(scalars), frozenset(strings))


def _has_secret_key(value: Dict[str, Any]) -> bool:
    return any(key in rules.SECRET_KEYS or key in rules.SECRET_LISTS
               or any(word in key.lower() for word in rules.SECRET_WORDS)
               for key in value)


def _scrub_value(value: Any, secrets: Optional[SecretValues]) -> Any:
    """Return a copy of value with secret text replaced by "[redacted]".

    The walk uses an explicit stack, not recursion, so a deeply nested value
    that the JSON decoder accepted cannot raise RecursionError here.
    """
    if secrets is None:
        return value
    root: List[Any] = [None]
    stack: List[Tuple[Any, Any, Any]] = [(value, root, 0)]
    while stack:
        item, parent, slot = stack.pop()
        if isinstance(item, dict):
            if _has_secret_key(item):
                parent[slot] = "[redacted]"
                continue
            copy: Dict[str, Any] = {}
            parent[slot] = copy
            for key, child in item.items():
                safe_key = secrets.redact_string(key)
                copy[safe_key] = None
                stack.append((child, copy, safe_key))
        elif isinstance(item, list):
            items: List[Any] = [None] * len(item)
            parent[slot] = items
            for index, child in enumerate(item):
                stack.append((child, items, index))
        elif isinstance(item, str):
            parent[slot] = secrets.redact_string(item)
        elif (type(item), item) in secrets.scalars:
            parent[slot] = "[redacted]"
        else:
            parent[slot] = item
    return root[0]


def _safe_text(value: Any, secrets: Optional[SecretValues]) -> str:
    return text_of(_scrub_value(value, secrets))


def _safe_show(text: str, secrets: Optional[SecretValues]) -> str:
    return show(str(_scrub_value(text, secrets)))


def check_version(doc: Dict[str, Any], secrets: Optional[SecretValues] = None) -> List[Finding]:
    if "version" not in doc:
        return [Finding("version", "error", "the version key is missing: the upgrade command reads a missing version as 1 (classic keys) while the upload path ignores version, so the file behaves differently in each place")]
    value = doc["version"]
    valid = isinstance(value, int) and not isinstance(value, bool) and value in rules.VERSIONS
    if not valid:
        return [Finding("version", "error", 'Configuration file version "%s" cannot be parsed.' % _safe_text(value, secrets))]
    found: List[Finding] = []
    if value == 1:
        found.append(Finding("version", "warning", "version 1 is the classic format (keys such as has-headers, date-format and column-roles)"))
    elif value == 2:
        found.append(Finding("version", "info", "version 2 is accepted, but version 3 is the current format"))
    else:
        pass
    if value in (2, 3):
        for key in rules.CLASSIC_KEYS:
            if key in doc:
                found.append(Finding("version", "warning", 'the key "%s" is a classic (version 1) key that the version 3 reader ignores' % key))
    return found


def check_roles(doc: Dict[str, Any], known: FrozenSet[str], secrets: Optional[SecretValues] = None) -> List[Finding]:
    found: List[Finding] = []
    flow = doc.get("flow", "file")
    is_file = isinstance(flow, str) and flow in rules.FILE_FLOWS
    roles = doc.get("roles")
    count: Optional[int] = None
    if isinstance(roles, list):
        count = len(roles)
        if not roles and is_file:
            found.append(Finding("roles", "warning", "roles is empty, so no column has a role"))
        for index, name in enumerate(roles):
            if not isinstance(name, str):
                found.append(Finding("roles", "error", "column %d: the role is not text" % index))
            elif name not in known:
                found.append(Finding("roles", "error", 'column %d: the role "%s" is not in the importer role list in roles.json' % (index, _safe_show(name, secrets))))
                if name == "subscription-id":
                    found.append(Finding("roles", "info", 'column %d: the docs page lists "subscription-id", but the importer role list has "bill-id" instead' % index))
    elif roles is None:
        if is_file:
            found.append(Finding("roles", "warning", "roles is missing, so no column has a role"))
    else:
        found.append(Finding("roles", "warning", "roles is not an array, so the role names were not checked"))
    for label in ("do_mapping", "mapping"):
        value = doc.get(label)
        if isinstance(value, dict):
            for key in value:
                if not is_column(key):
                    found.append(Finding("roles", "warning", '%s key "%s" is not a column number (columns count from 0)' % (label, _safe_show(key, secrets))))
                elif label == "do_mapping" and count is not None and (len(key) > 9 or int(key) >= count):
                    found.append(Finding("roles", "warning", "do_mapping has an entry for column %s, but roles lists only %d columns" % (_safe_show(key, secrets), count)))
        elif isinstance(value, list) and label == "do_mapping" and count is not None:
            for index in range(count, len(value)):
                found.append(Finding("roles", "warning", "do_mapping has an entry for column %d, but roles lists only %d columns" % (index, count)))
    return found


def check_values(doc: Dict[str, Any], secrets: Optional[SecretValues] = None) -> List[Finding]:
    found: List[Finding] = []
    if "delimiter" in doc:
        value = doc["delimiter"]
        if isinstance(value, str) and value in rules.DELIMITER_WORDS:
            pass
        elif isinstance(value, str) and value in rules.DELIMITER_SYMBOLS:
            shown = {chr(9): "the tab character", ",": "the comma symbol", ";": "the semicolon symbol"}[value]
            found.append(Finding("values", "info", "delimiter is %s: the importer accepts it, but its JSON Schema allows only comma, semicolon and tab" % shown))
        else:
            found.append(Finding("values", "error", 'delimiter "%s" is not recognised; the importer silently falls back to comma' % _safe_text(value, secrets)))
    if "duplicate_detection_method" in doc:
        method = doc["duplicate_detection_method"]
        if not (isinstance(method, str) and method in rules.DUPLICATE_METHODS):
            found.append(Finding("values", "error", 'duplicate_detection_method "%s" is not none, classic or cell' % _safe_text(method, secrets)))
        elif method == "cell":
            column = doc.get("unique_column_type")
            if not isinstance(column, str) or column.strip() == "":
                found.append(Finding("values", "error", "duplicate_detection_method is cell, but unique_column_type is empty or missing"))
        elif method == "none" and doc.get("ignore_duplicate_transactions") is True:
            found.append(Finding("values", "info", "duplicate_detection_method is none, so the importer forces ignore_duplicate_transactions to false"))
    elif doc.get("ignore_duplicate_transactions") is False:
        found.append(Finding("values", "info", "duplicate_detection_method is missing and ignore_duplicate_transactions is false, so the importer infers none"))
    if doc.get("flow") == "csv":
        found.append(Finding("values", "info", 'flow "csv" is rewritten to "file" by the importer, but its JSON Schema rejects it'))
    date = doc.get("date")
    if isinstance(date, str) and not rules.DATE_MIN <= len(date) <= rules.DATE_MAX:
        found.append(Finding("values", "warning", "date is %d characters long; the importer web form allows %d to %d" % (len(date), rules.DATE_MIN, rules.DATE_MAX)))
    if "specifics" in doc:
        found.append(Finding("values", "info", "specifics is set; no code reading it was found at the pinned importer commit"))
    return found


def size_of(value: Any) -> str:
    if isinstance(value, str):
        return "%d characters" % len(value)
    if isinstance(value, (list, dict)):
        return "%d entries" % len(value)
    return "a non-empty value"


def check_secrets(doc: Dict[str, Any]) -> List[Finding]:
    found: List[Finding] = []
    stack: List[Tuple[str, Optional[str], Any, bool]] = [("", None, doc, True)]
    while stack:
        path, key, value, top = stack.pop()
        if key is not None:
            named = top and key in rules.SECRET_KEYS and value not in (None, "", [], {})
            listed = top and key in rules.SECRET_LISTS and isinstance(value, list) and len(value) > 0
            words = isinstance(value, str) and value != "" and any(w in key.lower() for w in rules.SECRET_WORDS)
            if named or listed or words:
                found.append(Finding("secrets", "warning", '"%s" holds a value (%s); remove it before the file is committed or shared' % (show(path), size_of(value))))
        if isinstance(value, dict):
            for child_key, child in reversed(list(value.items())):
                stack.append((child_key if path == "" else path + "." + child_key, child_key, child, path == ""))
        elif isinstance(value, list):
            for index in range(len(value) - 1, -1, -1):
                stack.append(("%s[%d]" % (path, index), None, value[index], False))
    return found

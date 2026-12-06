import json
import os
from typing import Any, Dict, FrozenSet

from . import rules
from .model import InputError, show

# roles.json ships inside the package so an installed wheel can find it.
ROLES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "roles.json")


def base_name(path: str) -> str:
    return path.replace(chr(92), "/").split("/")[-1]


def read_text(path: str) -> str:
    try:
        with open(path, "rb") as fh:
            blob = fh.read(rules.MAX_BYTES + 1)
    except OSError:
        raise InputError("%s: cannot read the file" % show(base_name(path)))
    if len(blob) > rules.MAX_BYTES:
        raise InputError("%s: the file is too large (limit is %d bytes)" % (show(base_name(path)), rules.MAX_BYTES))
    try:
        return blob.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("%s: the file is not UTF-8 text" % show(base_name(path)))


def _reject_constant(token: str) -> Any:
    raise ValueError("invalid JSON constant: %s" % token)


def parse_object(text: str, name: str) -> Dict[str, Any]:
    try:
        doc = json.loads(text, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise InputError("%s: not valid JSON" % name)
    if not isinstance(doc, dict):
        raise InputError("%s: the top level must be a JSON object" % name)
    return doc


def load_roles(path: str) -> FrozenSet[str]:
    doc = parse_object(read_text(path), "roles.json")
    names = doc.get("roles")
    if not isinstance(names, list) or not names or not all(isinstance(n, str) for n in names):
        raise InputError("roles.json: roles must be a non-empty list of text names")
    return frozenset(names)

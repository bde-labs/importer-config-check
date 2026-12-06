import sys
from typing import Any, FrozenSet, List, Optional, Tuple

from . import rules
from .checks import check_roles, check_secrets, check_values, check_version, collect_secret_values
from .loader import ROLES_PATH, base_name, load_roles, parse_object, read_text
from .model import Finding, InputError, render_json, render_text


def check_text(text: str, name: str, known: FrozenSet[str]) -> List[Finding]:
    doc = parse_object(text, name)
    secrets = collect_secret_values(doc)
    return check_version(doc, secrets) + check_roles(doc, known, secrets) + check_values(doc, secrets) + check_secrets(doc)


def parse_args(argv: List[str]) -> Optional[Tuple[bool, List[str]]]:
    as_json = False
    paths: List[str] = []
    for arg in argv:
        if arg == "--json" and not as_json:
            as_json = True
        elif arg == "" or arg.startswith("-"):
            return None
        else:
            paths.append(arg)
    return (as_json, paths) if paths else None


def main(argv: List[str]) -> int:
    parsed = parse_args(argv)
    if parsed is None:
        sys.stderr.write(rules.USAGE + chr(10))
        return 2
    as_json, paths = parsed
    try:
        known = load_roles(ROLES_PATH)
        results: List[Any] = []
        for path in paths:
            name = base_name(path)
            results.append((name, check_text(read_text(path), name, known)))
    except InputError as exc:
        sys.stderr.write("error: %s%s" % (exc, chr(10)))
        return 2
    sys.stdout.write(render_json(results) if as_json else render_text(results, rules.ID_ORDER))
    return 1 if any(f.severity == "error" for _, found in results for f in found) else 0


def main_cli() -> int:
    """Console-script entry point: read arguments from sys.argv."""
    return main(sys.argv[1:])

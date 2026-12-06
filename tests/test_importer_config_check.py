import contextlib
import io
import json
import os
import sys
from typing import Any, Dict, List
import unittest

from importer_config_check import rules
from importer_config_check.checks import check_roles, check_secrets, check_values, check_version, collect_secret_values
from importer_config_check.cli import check_text, main
from importer_config_check.loader import ROLES_PATH, load_roles, parse_object
from importer_config_check.model import Finding, InputError, render_json, render_text

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KNOWN = load_roles(ROLES_PATH)
CLEAN = [0, "findings: 0 errors, 0 warnings, 0 infos" + chr(10), ""]
SAMPLE_CREDENTIAL = "PLACEHOLDER-NOT-A-TOKEN"


def sample(name: str) -> str:
    return os.path.join(ROOT, "samples", name)


def run(argv: List[str]) -> List[Any]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return [code, out.getvalue(), err.getvalue()]


def config(**changes: Any) -> Dict[str, Any]:
    doc: Dict[str, Any] = {
        "version": 3, "flow": "file", "delimiter": "comma", "date": "Y-m-d",
        "roles": ["date_transaction", "description", "amount"],
        "duplicate_detection_method": "classic", "ignore_duplicate_transactions": True,
    }
    doc.update(changes)
    for key in [k for k, v in doc.items() if v is None]:
        del doc[key]
    return doc


def found(doc: Dict[str, Any]) -> List[Finding]:
    return check_text(json.dumps(doc), "c.json", KNOWN)


def lines(doc: Dict[str, Any]) -> List[str]:
    return ["%s %s %s" % (f.check, f.severity, f.message) for f in found(doc)]


class ImporterConfigTests(unittest.TestCase):
    def test_clean_v3_config_exits_0(self) -> None:
        self.assertEqual(run([sample("clean-v3.json")]), CLEAN)
        self.assertEqual(found(config()), [])

    def test_missing_version_gives_the_error(self) -> None:
        got = found(config(version=None))
        self.assertEqual([(f.check, f.severity) for f in got], [("version", "error")])
        self.assertEqual(got[0].message, "the version key is missing: the upgrade command reads a missing version as 1 (classic keys) while the upload path ignores version, so the file behaves differently in each place")
        self.assertEqual(run([sample("no-version.json")])[0], 1)

    def test_version_4_exits_1_with_the_quoted_message(self) -> None:
        self.assertEqual(lines(config(version=4)), ['version error Configuration file version "4" cannot be parsed.'])
        self.assertEqual(lines(config(version="3")), ['version error Configuration file version "3" cannot be parsed.'])
        self.assertEqual(lines(config(version=True)), ['version error Configuration file version "true" cannot be parsed.'])
        self.assertEqual(lines(config(version=[1])), ['version error Configuration file version "[1]" cannot be parsed.'])
        self.assertEqual(lines(config(version=3.0)), ['version error Configuration file version "3.0" cannot be parsed.'])

    def test_version_1_warns_and_version_2_is_info(self) -> None:
        self.assertEqual([(f.severity) for f in found(config(version=1))], ["warning"])
        self.assertEqual(lines(config(version=2)), ["version info version 2 is accepted, but version 3 is the current format"])
        classic = run([sample("classic-v1.json")])
        self.assertEqual(classic[0], 0)
        self.assertIn("classic-v1.json version warning: version 1 is the classic format", classic[1])

    def test_classic_keys_in_a_v3_file_warn(self) -> None:
        got = lines(config(**{"has-headers": True, "apply-rules": False}))
        self.assertEqual(got, [
            'version warning the key "has-headers" is a classic (version 1) key that the version 3 reader ignores',
            'version warning the key "apply-rules" is a classic (version 1) key that the version 3 reader ignores',
        ])
        self.assertEqual(len(found(config(version=1, **{"has-headers": True}))), 1)

    def test_unknown_role_gives_error_with_column_index(self) -> None:
        got = lines(config(roles=["amount", "price", "description"]))
        self.assertEqual(got, ['roles error column 1: the role "price" is not in the importer role list in roles.json'])
        self.assertEqual(lines(config(roles=["amount", 5])), ["roles error column 1: the role is not text"])
        self.assertEqual(lines(config(roles="amount")), ["roles warning roles is not an array, so the role names were not checked"])

    def test_subscription_id_gets_the_extra_line(self) -> None:
        got = lines(config(roles=["subscription-id"]))
        self.assertEqual(got, [
            'roles error column 0: the role "subscription-id" is not in the importer role list in roles.json',
            'roles info column 0: the docs page lists "subscription-id", but the importer role list has "bill-id" instead',
        ])
        self.assertEqual(lines(config(roles=["bill-id"])), [])

    def test_empty_roles_warns_only_for_file_flow(self) -> None:
        self.assertEqual(lines(config(roles=[])), ["roles warning roles is empty, so no column has a role"])
        self.assertEqual(lines(config(roles=None)), ["roles warning roles is missing, so no column has a role"])
        self.assertEqual(lines(config(roles=None, flow=None)), ["roles warning roles is missing, so no column has a role"])
        self.assertEqual(lines(config(roles=[], flow="nordigen")), [])
        self.assertEqual([f.severity for f in found(config(roles=[], flow="csv"))], ["warning", "info"])

    def test_do_mapping_index_beyond_roles_warns(self) -> None:
        got = lines(config(do_mapping={"0": False, "2": True, "3": True, "12345678901234": True}))
        self.assertEqual(got, [
            "roles warning do_mapping has an entry for column 3, but roles lists only 3 columns",
            "roles warning do_mapping has an entry for column 12345678901234, but roles lists only 3 columns",
        ])
        self.assertEqual(lines(config(do_mapping=[False, True, False, True])), ["roles warning do_mapping has an entry for column 3, but roles lists only 3 columns"])
        self.assertEqual(lines(config(do_mapping=[False, True, False])), [])
        self.assertEqual(lines(config(roles=None, flow="nordigen", do_mapping={"7": True})), [])

    def test_non_integer_mapping_keys_warn(self) -> None:
        got = lines(config(do_mapping={"a": True, "-1": True, "1": True}, mapping={"0": {}, "x": {}, "1.5": {}}))
        self.assertEqual(got, [
            'roles warning do_mapping key "a" is not a column number (columns count from 0)',
            'roles warning do_mapping key "-1" is not a column number (columns count from 0)',
            'roles warning mapping key "x" is not a column number (columns count from 0)',
            'roles warning mapping key "1.5" is not a column number (columns count from 0)',
        ])

    def test_delimiter_pipe_exits_1_and_symbols_are_info(self) -> None:
        self.assertEqual(lines(config(delimiter="pipe")), ['values error delimiter "pipe" is not recognised; the importer silently falls back to comma'])
        self.assertEqual(lines(config(delimiter=5)), ['values error delimiter "5" is not recognised; the importer silently falls back to comma'])
        for symbol, label in ((",", "the comma symbol"), (";", "the semicolon symbol")):
            self.assertEqual(lines(config(delimiter=symbol)), ["values info delimiter is %s: the importer accepts it, but its JSON Schema allows only comma, semicolon and tab" % label])
        self.assertEqual(lines(config(delimiter=chr(9))), ["values info delimiter is the tab character: the importer accepts it, but its JSON Schema allows only comma, semicolon and tab"])
        self.assertEqual(lines(config(delimiter="tab")), [])

    def test_duplicate_detection_rules(self) -> None:
        self.assertEqual(lines(config(duplicate_detection_method="cell")), ["values error duplicate_detection_method is cell, but unique_column_type is empty or missing"])
        self.assertEqual(lines(config(duplicate_detection_method="cell", unique_column_type="  ")), ["values error duplicate_detection_method is cell, but unique_column_type is empty or missing"])
        self.assertEqual(lines(config(duplicate_detection_method="cell", unique_column_type="external-id")), [])
        self.assertEqual(lines(config(duplicate_detection_method="hash")), ['values error duplicate_detection_method "hash" is not none, classic or cell'])
        self.assertEqual(lines(config(duplicate_detection_method=None, ignore_duplicate_transactions=False)), ["values info duplicate_detection_method is missing and ignore_duplicate_transactions is false, so the importer infers none"])
        self.assertEqual(lines(config(duplicate_detection_method=None, ignore_duplicate_transactions=True)), [])
        self.assertEqual(lines(config(duplicate_detection_method="none")), ["values info duplicate_detection_method is none, so the importer forces ignore_duplicate_transactions to false"])

    def test_flow_csv_is_info(self) -> None:
        self.assertEqual(lines(config(flow="csv")), ['values info flow "csv" is rewritten to "file" by the importer, but its JSON Schema rejects it'])

    def test_date_length_and_specifics(self) -> None:
        self.assertEqual(lines(config(date="")), ["values warning date is 0 characters long; the importer web form allows 1 to 25"])
        self.assertEqual(lines(config(date="x" * 26)), ["values warning date is 26 characters long; the importer web form allows 1 to 25"])
        self.assertEqual(lines(config(date="x" * 25)), [])
        self.assertEqual(lines(config(specifics=[])), ["values info specifics is set; no code reading it was found at the pinned importer commit"])

    def test_access_token_warns_and_the_value_is_never_printed(self) -> None:
        doc = config(access_token=SAMPLE_CREDENTIAL)
        self.assertEqual(lines(doc), ['secrets warning "access_token" holds a value (23 characters); remove it before the file is committed or shared'])
        for text in (json.dumps(found(doc)), run([sample("problems.json")])[1], run(["--json", sample("problems.json")])[1]):
            self.assertNotIn(SAMPLE_CREDENTIAL, text)
            self.assertNotIn("PLACEHOLDER-NOT-A-SECRET", text)
        self.assertEqual(run([sample("problems.json")])[0], 1)
        overlap = config(version=SAMPLE_CREDENTIAL, delimiter=SAMPLE_CREDENTIAL, roles=[SAMPLE_CREDENTIAL], access_token=SAMPLE_CREDENTIAL)
        results = [("c.json", found(overlap))]
        for output in (render_text(results, rules.ID_ORDER), render_json(results)):
            self.assertNotIn(SAMPLE_CREDENTIAL, output)
            self.assertIn("[redacted]", output)
        escaped = 'PLACEHOLDER-"SECRET"'
        overlap = config(version=[escaped], access_token=escaped)
        self.assertNotIn(json.dumps(escaped, ensure_ascii=True)[1:-1], found(overlap)[0].message)
        num_overlap = config(version=987654321, access_token=987654321)
        num_results = [("c.json", found(num_overlap))]
        for text in (render_text(num_results, rules.ID_ORDER), render_json(num_results)):
            self.assertNotIn("987654321", text)
            self.assertIn("[redacted]", text)
        short_secret = config(version="a", access_token="a")
        short_lines = lines(short_secret)
        self.assertEqual(short_lines, [
            'version error Configuration file version "[redacted]" cannot be parsed.',
            'secrets warning "access_token" holds a value (1 characters); remove it before the file is committed or shared',
        ])
        for field in ("version", "delimiter", "duplicate_detection_method"):
            for key in ("access_token", "lunch_flow_api_key", "enable_banking_auth_id", "enable_banking_sessions", "nordigen_requisitions", "Client_Secret", "password"):
                doc = config(**{field: [{"nested": {key: SAMPLE_CREDENTIAL}}]})
                results = [("c.json", found(doc))]
                for text in (render_text(results, rules.ID_ORDER), render_json(results)):
                    self.assertNotIn(SAMPLE_CREDENTIAL, text)
                    self.assertIn("[redacted]", text)

    def test_short_secret_inside_another_value_is_redacted(self) -> None:
        for secret in ("abc", "ab", "q"):
            doc = config(version="prefix-%s-suffix" % secret, access_token=secret)
            results = [("c.json", found(doc))]
            self.assertEqual(found(doc)[0].message, 'Configuration file version "prefix-[redacted]-suffix" cannot be parsed.')
            for text in (render_text(results, rules.ID_ORDER), render_json(results)):
                self.assertNotIn("prefix-%s-suffix" % secret, text)
                self.assertIn("prefix-[redacted]-suffix", text)
        doc = config(delimiter=["xy-abc"], roles=["role-abc"], access_token="abc")
        messages = " ".join(f.message for f in found(doc))
        self.assertNotIn("abc", messages)
        self.assertIn("xy-[redacted]", messages)
        self.assertIn("role-[redacted]", messages)
        keyed = config(version={"key-abc": 1}, access_token="abc")
        self.assertEqual(found(keyed)[0].message, 'Configuration file version "{"key-[redacted]":1}" cannot be parsed.')

    def test_deeply_nested_values_do_not_raise(self) -> None:
        # Keep raw JSON nesting safely inside Python 3.11's combined recursion limit
        # when invoked under unittest, and also test iterative checks directly above
        # sys.getrecursionlimit() so recursion bugs are caught on every Python version.
        depth = 800
        deep = "[" * depth + "]" * depth
        deep_object = '{"a":' * depth + "1" + "}" * depth
        for field in ("version", "delimiter", "duplicate_detection_method", "roles"):
            for nested in (deep, deep_object):
                with self.subTest(field=field, nested=nested[:2]):
                    head = '{"access_token":"abc",' if field == "version" else '{"version":3,"access_token":"abc",'
                    text = head + '"%s":%s}' % (field, nested)
                    got = check_text(text, "deep.json", KNOWN)
                    self.assertTrue(got)
                    self.assertTrue(all(len(f.message) < 400 for f in got))
        got = check_text('{"version":%s}' % deep, "deep.json", KNOWN)
        self.assertEqual(got[0].message, 'Configuration file version "%s" cannot be parsed.' % ("[" * 40 + "..."))

        over_limit = sys.getrecursionlimit() + 200
        deep_list: Any = []
        deep_dict: Any = 1
        for _ in range(over_limit):
            deep_list = [deep_list]
            deep_dict = {"a": deep_dict}
        for field in ("version", "delimiter", "duplicate_detection_method", "roles"):
            for nested_val in (deep_list, deep_dict):
                with self.subTest(over_limit_field=field, kind=type(nested_val).__name__):
                    doc = {"access_token": "abc", field: nested_val} if field == "version" else {"version": 3, "access_token": "abc", field: nested_val}
                    secrets = collect_secret_values(doc)
                    findings = check_version(doc, secrets) + check_roles(doc, KNOWN, secrets) + check_values(doc, secrets) + check_secrets(doc)
                    self.assertTrue(findings)
                    self.assertTrue(all(len(f.message) < 400 for f in findings))

    def test_empty_secrets_pass(self) -> None:
        self.assertEqual(lines(config(access_token="", lunch_flow_api_key="", enable_banking_auth_id=None, enable_banking_sessions=[], nordigen_requisitions=[], client_secret="", password="")), [])

    def test_secret_named_keys_and_lists(self) -> None:
        got = lines(config(lunch_flow_api_key="k" * 5, enable_banking_auth_id="abc", enable_banking_sessions=[{"id": 1}], nordigen_requisitions=["r1", "r2"]))
        self.assertEqual(got, [
            'secrets warning "lunch_flow_api_key" holds a value (5 characters); remove it before the file is committed or shared',
            'secrets warning "enable_banking_auth_id" holds a value (3 characters); remove it before the file is committed or shared',
            'secrets warning "enable_banking_sessions" holds a value (1 entries); remove it before the file is committed or shared',
            'secrets warning "nordigen_requisitions" holds a value (2 entries); remove it before the file is committed or shared',
        ])
        nested = lines(config(provider={"Client_Secret": "s3", "items": [{"my_password": "pw"}], "note": "token"}))
        self.assertEqual(nested, [
            'secrets warning "provider.Client_Secret" holds a value (2 characters); remove it before the file is committed or shared',
            'secrets warning "provider.items[0].my_password" holds a value (2 characters); remove it before the file is committed or shared',
        ])
        self.assertEqual(lines(config(provider={"nordigen_requisitions": ["a"]})), [])

    def test_json_output_format(self) -> None:
        got = run(["--json", sample("clean-v3.json"), sample("no-version.json")])
        self.assertEqual(got[0], 1)
        self.assertEqual(got[2], "")
        doc = json.loads(got[1])
        self.assertEqual(sorted(doc), ["files", "summary"])
        self.assertEqual(doc["summary"], {"errors": 1, "warnings": 0, "infos": 2})
        self.assertEqual([f["file"] for f in doc["files"]], ["clean-v3.json", "no-version.json"])
        self.assertEqual(doc["files"][0]["findings"], [])
        self.assertEqual(doc["files"][1]["findings"][0]["check"], "version")
        self.assertEqual(got[1], json.dumps(doc, indent=2, sort_keys=True) + chr(10))

    def test_roles_file_lists_52_roles_and_the_pinned_commit(self) -> None:
        with open(ROLES_PATH, encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertEqual(len(doc["roles"]), 52)
        self.assertEqual(len(KNOWN), 52)
        self.assertEqual(doc["commit"], "523f10912bb436f16dd70af990313abef8ed59a7")
        self.assertEqual(doc["importer_version"], "v2.3.5")
        self.assertIn("bill-id", KNOWN)
        self.assertNotIn("subscription-id", KNOWN)
        self.assertEqual(doc["roles"][:3], ["_ignore", "bill-id", "note"])

    def test_committed_samples(self) -> None:
        bad = run([sample("problems.json")])
        out = bad[1].splitlines()
        self.assertEqual(bad[0], 1)
        self.assertEqual(out[-1], "findings: 5 errors, 8 warnings, 4 infos (version 2, roles 7, values 5, secrets 3)")
        self.assertEqual(out[0], "problems.json version info: version 2 is accepted, but version 3 is the current format")
        self.assertEqual(len(out), 18)
        self.assertEqual(run([sample("clean-v3.json")]), CLEAN)
        self.assertEqual(run([sample("clean-v3.json"), sample("clean-v3.json")]), [0, "findings: 0 errors, 0 warnings, 0 infos" + chr(10), ""])

    def test_bad_files_exit_2(self) -> None:
        arr = run([sample("not-an-object.json")])
        self.assertEqual(arr, [2, "", "error: not-an-object.json: the top level must be a JSON object" + chr(10)])
        with self.assertRaises(InputError):
            parse_object("{", "c.json")
        with self.assertRaises(InputError):
            parse_object("[" * 100000, "c.json")
        with self.assertRaises(InputError):
            parse_object("null", "c.json")
        for bad_const in ('{"version": NaN}', '{"version": Infinity}', '{"version": -Infinity}'):
            with self.assertRaises(InputError):
                parse_object(bad_const, "c.json")
        many_secrets = config(
            nordigen_requisitions=["tok_%05d" % i for i in range(10000)],
            version="prefix-" + ("x" * 200000) + "-tok_09999-suffix",
        )
        many_found = found(many_secrets)
        self.assertTrue(any(f.check == "version" and f.severity == "error" for f in many_found))
        self.assertNotIn("tok_09999", " ".join(f.message for f in many_found))
        self.assertEqual(run([sample("missing.json")]), [2, "", "error: missing.json: cannot read the file" + chr(10)])
        script = run([os.path.join(ROOT, "check")])
        self.assertEqual(script, [2, "", "error: check: not valid JSON" + chr(10)])
        odd = run(["no" + chr(233) + "/x.json"])
        self.assertEqual(odd, [2, "", "error: x.json: cannot read the file" + chr(10)])

    def test_usage_exits_2(self) -> None:
        usage = [2, "", "error: expected [--json] CONFIG.json..." + chr(10)]
        self.assertEqual(run([]), usage)
        self.assertEqual(run(["--json"]), usage)
        self.assertEqual(run(["--bogus", "a.json"]), usage)
        self.assertEqual(run(["--json", "--json", "a.json"]), usage)
        self.assertEqual(run([""]), usage)


if __name__ == "__main__":
    unittest.main()

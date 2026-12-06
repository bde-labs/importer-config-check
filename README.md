# importer-config-check

Catch broken column roles, bad versions, loose values, and leaked tokens in Firefly III Data Importer JSON configs before you import or share them.

[![Checks](https://github.com/bde-labs/importer-config-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/importer-config-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

A small offline lint for a Firefly III Data Importer JSON configuration file (the file the importer lets you download and re-use). It reads one or more files and reports, in plain words, a missing or odd `version`, column roles the importer does not list, loose values, and credential-named keys that should not be shared. It only reads the files you give it. It never talks to Firefly III or a bank and does not change a file.

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/importer-config-check importer-config-check config.json

# Install the command
pipx install git+https://github.com/bde-labs/importer-config-check
importer-config-check --json config.json other.json

# Or clone the repository and run the module on bundled samples
python3 -B -m importer_config_check samples/clean-v3.json
python3 -B -m importer_config_check samples/classic-v1.json
```

Example output for `samples/classic-v1.json` (exit 0, warnings only):

```text
classic-v1.json version warning: version 1 is the classic format (keys such as has-headers, date-format and column-roles)
classic-v1.json roles warning: roles is missing, so no column has a role
findings: 0 errors, 2 warnings, 0 infos (version 1, roles 1)
```

Example lines for `samples/problems.json` (exit 1, errors found):

```text
problems.json roles error: column 3: the role "price" is not in the importer role list in roles.json
problems.json values error: delimiter "pipe" is not recognised; the importer silently falls back to comma
problems.json secrets warning: "access_token" holds a value (23 characters); remove it before the file is committed or shared
findings: 5 errors, 8 warnings, 4 infos (version 2, roles 7, values 5, secrets 3)
```

## What a clean result does not mean

- This checks file shape against a dated snapshot of the importer's role list. It cannot say whether an import will succeed, and a clean result is not a promise that a bank file will import correctly.
- The role list in `roles.json` (bundled as `importer_config_check/roles.json`) is the 52 `import_roles` keys of `config/csv.php` in `firefly-iii/data-importer` at commit `523f10912bb436f16dd70af990313abef8ed59a7` (importer v2.3.5), read on Dec 2, 2026. The file was byte-identical at the newer commit `38c0c3e7` checked on Dec 1, 2026 (release v2.3.8). The role list changes between releases, so compare it with the importer you run.
- The rules come from reading the importer's code and docs at that commit: the upload path never looks at `version`, only the `importer:upgrade-import-configurations` command does (and it overwrites the files it reads), and that command reads a missing `version` as 1. The docs page lists `subscription-id`, while the code's list has `bill-id`.
- Not checked: whether the importer's JSON Schema is applied on the web upload path or only by its console commands; what the importer does at import time with an unknown role (error, skip or wrong value); whether `version` is checked anywhere on the upload path outside `Configuration`. A `version` written as text such as "3" is reported as an error here because only the numbers 1, 2 and 3 were read in the importer; whether it accepts the text form was not tested.
- The importer's own `import:validate-json` command (and `import:validate-json-directory`) checks a file against its JSON Schema, `resources/schemas/v3.json`. That schema requires all 17 listed top-level keys, limits `version`, `delimiter`, `duplicate_detection_method` and `flow` to fixed lists (it rejects `flow` `csv` and the symbol delimiters that the loader accepts), leaves `roles` as any object or array, and does not check for secrets. Use it for structure alongside this tool; this tool adds the role-name check against the importer's own list, the secret check, and the cross-field and classic-key rules.
- All samples are invented: made-up column names, accounts and keys. No file was copied from the public `import-configurations` repository, and no real statement, token or IBAN is used. The `PLACEHOLDER-...` strings are not credentials.

## Run

From this folder: `python3 -B -m importer_config_check [--json] CONFIG.json...`. `bash check` runs the unit tests and the committed samples, offline.

## Output and exit codes

Text output is one line per finding, `FILE CHECK-ID SEVERITY: message`, then `findings: E errors, W warnings, I infos (CHECK-ID count, ...)`. `--json` prints one JSON document with `files` (each with `file` and `findings`) and `summary` (`errors`, `warnings`, `infos`), keys sorted. A credential-like value is never printed: the message names the key path and the value's length only, in both forms. When another value is quoted in a message, each place where it contains a credential value (of any length, even one character) is shown as `[redacted]`, so a very short credential can hide more text than it needs to. Quoted values are cut to 40 characters, and deeply nested arrays or objects that the JSON reader accepts are quoted without error. Exit 1 if any finding is an error, 0 otherwise (warnings and infos do not fail). Exit 2, with one line on standard error and nothing on standard output, for a file that is unreadable, too large (over 1,000,000 bytes), not UTF-8, not valid JSON or not a JSON object, for a damaged `roles.json`, and for a bad command line.

## Checks

| Check id | Meaning |
|---|---|
| `version` | Missing `version`: error (the upgrade command reads it as 1, the upload path ignores `version`). A value other than the numbers 1, 2 or 3: error quoting the importer's message `Configuration file version "<v>" cannot be parsed.`. Version 1: warning (classic format). Version 2: info. In a version 2 or 3 file, the classic keys `has-headers`, `date-format`, `column-roles` and `apply-rules` are each a warning (the version 3 reader ignores them). |
| `roles` | A role in `roles` that is not in `roles.json`, or not text: error naming the column index (`subscription-id` also gets an info line about `bill-id`). An empty or missing `roles` when `flow` is `file`, `csv` or missing: warning. `do_mapping` (array or object) with an entry at or beyond the number of roles: warning. `do_mapping` or `mapping` object keys that are not whole numbers: warning (columns count from 0). |
| `values` | `delimiter` not `comma`, `semicolon` or `tab`: error (the importer silently falls back to comma); `,`, `;` and the tab character: info. `duplicate_detection_method` not `none`, `classic` or `cell`: error. `cell` with an empty or missing `unique_column_type`: error. A missing method with `ignore_duplicate_transactions` false: info (the importer infers `none`); method `none` with `ignore_duplicate_transactions` true: info (the importer forces false). `flow` `csv`: info. `date` text shorter than 1 or longer than 25 characters: warning (the web form's limit). A `specifics` key: info (no code reading it was found at the pinned commit). |
| `secrets` | At the top level, a non-empty `access_token`, `lunch_flow_api_key` or `enable_banking_auth_id`, and a non-empty `enable_banking_sessions` or `nordigen_requisitions` list; at any depth, a non-empty text value under a key whose name contains `token`, `secret` or `password` (any letter case): warning to remove it before the file is committed or shared. Empty strings and empty lists pass. |

## Contributing

Bug reports and invented sample configs are welcome. Open an [issue](https://github.com/bde-labs/importer-config-check/issues) or start a [discussion](https://github.com/bde-labs/importer-config-check/discussions). Never attach a real importer config, statement, token, or IBAN. Run `bash check` from the repository root to verify all tests offline.

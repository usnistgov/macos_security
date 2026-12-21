---
title: mscp.common_utils.validate_rules
description: "Schema and folder-structure validators for rule YAML files."
sidebar:
  order: 1
  label: validate_rules
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/common_utils/</span><strong>validate_rules.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/common_utils/validate_rules.py">View on GitHub</a></div>

Schema and folder-structure validators for rule YAML files.

Wires up the `mscp admin validate` subcommand. `validate_yaml_file`
walks the configured rules directory (plus any custom rules) and
validates each file against `schema/mscp_rule.json`;
`validate_rule_folder_structure` is an `argparse` type validator that
makes sure `--rules_dir` points at a properly organized tree.
`get_rule_identifier` is a small helper that prefers a rule file's
`id` field, falling back to its filename stem.


## Functions

### get_rule_identifier

```python
get_rule_identifier(rule_file: Path) -> str
```

Return the rule's canonical ID, preferring the YAML `id` field.

Falls back to the filename stem when the YAML doesn't define one.

**Args**

- **`rule_file`** *(Path)* — Path to a rule YAML file.

**Returns**

- **`str`** — The rule's identifier.


### get_benchmark_names

```python
get_benchmark_names(platforms: dict) -> set
```

Collect every benchmark `name` referenced across a rule's platforms.

**Args**

- **`platforms`** *(dict)* — The rule's `platforms` mapping (e.g. macOS, iOS, visionOS), each keyed by OS version.

**Returns**

- **`set`** — All benchmark names found under any platform/OS version.


### validate_odv_benchmarks

```python
validate_odv_benchmarks(data: dict) -> list
```

Check that non-`recommended` odv keys map to a benchmark in platforms.

`odv` keys other than `hint` and `recommended` are expected to
correspond to a benchmark `name` listed somewhere under the rule's
`platforms` object (e.g. `cis_lvl1`, `disa_stig`). Keys that
don't match any benchmark usually indicate a typo or a stale odv
entry left over from a benchmark that was removed from `platforms`.

**Args**

- **`data`** *(dict)* — A parsed rule YAML document.

**Returns**

- **`list`** — Human-readable error messages, one per unmatched odv key.


### validate_yaml_file

```python
validate_yaml_file(args: argparse.Namespace) -> None
```

Validate every rule YAML against `schema/mscp_rule.json`.

Loads the schema, then iterates either `args.rules_dir` (if set)
or the default rules tree plus any custom rules. Prints / logs a
line per file: `✅ VALID`, `❌ INVALID`, or `⚠️ ERROR`. Files
with duplicate rule identifiers are flagged with a warning. Also
cross-checks `odv` keys against the benchmark names declared under
`platforms` (see `validate_odv_benchmarks`).

**Args**

- **`args`** *(argparse.Namespace)* — Parsed CLI arguments. Reads `rules_dir` (override) and `all_validation` (when true, successful files are also printed).


### validate_rule_folder_structure

```python
validate_rule_folder_structure(path_str: str) -> Path
```

Argparse 'type' validator:
- Ensures PATH exists and is a directory.
- Ensures root contains only subdirectories (no files).
- Ensures each subdir contains only YAML files and/or is empty.
- Disallows nested directories under subfolders (can be toggled).

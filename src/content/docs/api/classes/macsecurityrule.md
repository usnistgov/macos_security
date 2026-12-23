---
title: mscp.classes.macsecurityrule
description: "macOS security rule model."
sidebar:
  order: 1
  label: macsecurityrule
tableOfContents:
  maxHeadingLevel: 5
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/classes/</span><strong>macsecurityrule.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/classes/macsecurityrule.py">View on GitHub</a></div>

macOS security rule model.

Defines `Macsecurityrule`, the top-level model for an mSCP rule, plus the
`Sectionmap` enum that maps rule directories to their canonical section
filenames, and the `deep_merge` and `resolve_enforcement_info` helper
functions.


## Classes

### Sectionmap

```python
class Sectionmap(StrEnum)
```

Mapping from rule directory names to canonical section filenames.

Each member's string value is the stem of a per-section YAML file under
`config["sections_dir"]` (e.g. `"auditing"` → `auditing.yaml`),
except `SRG`, for which no section file is shipped. `SETTINGS` is
an alias of `SYSTEM_SETTINGS`. Members are looked up from folder
names like `Sectionmap[folder.upper()]` during rule collection.


### Macsecurityrule

```python
class Macsecurityrule(BaseModelWithAccessors)
```

A macOS security rule.

The top-level domain object for mSCP. Combines rule metadata (title,
discussion, references), enforcement information (`check`, `fix`,
`mechanism`), and platform / version targeting. Instances are normally
constructed via `load_rules` or `collect_platform_rules` rather than
directly.

**Attributes**

- **`title`** — Human-readable title shown in generated guidance.
- **`rule_id`** — Unique identifier for the rule (matches the YAML file stem).
- **`discussion`** — Long-form discussion or rationale for the rule.
- **`references`** — NIST / DISA / CIS / BSI / BZK / HHS / custom reference identifiers grouped by namespace.
- **`odv`** — Organizational Defined Values keyed by benchmark name, plus optional `hint` / `custom` entries.
- **`tags`** — Tag list categorising the rule (e.g. `"inherent"`, `"permanent"`, `"n_a"`, `"supplemental"`).
- **`result_value`** — Expected result for compliance, when applicable.
- **`result_value_is_base64`** — `True` when the check result is given under a `base64` key. `_fill_in_odv` then replaces `result_value` with the base64-encoded ODV value.
- **`result_exit_code`** — Expected exit code of the check command, when the rule is evaluated by exit code rather than output.
- **`mobileconfig_info`** — Configuration profile payloads when the rule defines `mobileconfig_info`; `None` otherwise.
- **`ddm_info`** — Declarative Device Management payload, when applicable.
- **`customized`** — Field names that have been overridden by customization files.
- **`mechanism`** — Enforcement mechanism. `load_rules` assigns one of `"Manual"`, `"Script"`, `"Configuration Profile"`, or `"Declarative Device Management"`.
- **`section`** — Section name the rule belongs to (e.g. `"Operating System"`, `"Inherent"`).
- **`uuid`** — Per-instance UUID4 string. Generated automatically.
- **`platforms`** — Platform-specific data from the YAML, keyed by OS family then version.
- **`os_name`** — OS marketing name resolved from version data (e.g. `"sequoia"`).
- **`os_type`** — OS family (e.g. `"macOS"`).
- **`os_version`** — Target OS version as a float (e.g. `15.0`). Defaults to `0.0`.
- **`check`** — Shell command that evaluates rule state.
- **`fix`** — Shell command that brings the system into compliance. `load_rules` sets it only when the resolved enforcement info has both a check and a fix command and the rule is not tagged `n_a`; otherwise it is `None`.
- **`enforcement_info`** — Check, fix, and default-state details resolved for the target OS version. A rule loaded by `load_rules` without any holds an instance whose fields are all `None`.
- **`severity`** — Severity for the matching benchmark, when specified.
- **`default_state`** — Shell command that restores the default configuration, when defined.
- **`source_file`** — Path of the file the rule was loaded from. Excluded from serialization.


#### Class Methods

##### validate_odv_hint

```python
validate_odv_hint(v: dict[str, Any] | None) -> dict[str, Any] | None
```

*Decorators:* `@field_validator('odv', mode='after')`

Validate the `hint` entry of a rule's ODV block.

When `odv` holds a `hint` dict, it is checked against the
`OdvHint` model. The value is returned unchanged.

**Args**

- **`v`** — The `odv` field value.

**Returns**

- The `odv` value, unchanged.

**Raises**

- **`ValidationError`** — If `hint` does not match `OdvHint`.

##### load_rules

```python
load_rules(
    rule_ids: list[str],
    os_type: str,
    os_version: float,
    parent_values: str,
    section: str,
    tailoring: bool=False,
    language: str='en',
) -> list['Macsecurityrule']
```

Load `Macsecurityrule` objects for a list of rule IDs.

Resolves each rule ID against `config["rules_dir"]` (and the
custom rules directory), parses the YAML, and, when not tailoring,
applies any matching customizations (`references` are replaced
per namespace, `tags` are appended, `platforms` are merged
recursively; other keys overwrite). Rules whose YAML lacks the
requested `os_type` / `os_version` are skipped with a debug
log.

**Args**

- **`rule_ids`** — Rule IDs to load.
- **`os_type`** — Operating system family (e.g. `"macOS"`).
- **`os_version`** — Operating system version (e.g. `15.0`).
- **`parent_values`** — Benchmark name used as the ODV lookup key in `_fill_in_odv` and to select the rule's `severity`.
- **`section`** — Section label assigned to the loaded rules and used in log messages. Entries in a rule's `tags` list (such as `inherent`) do not override it.
- **`tailoring`** — If true, suppresses loading of customization overrides. Defaults to `False`.
- **`language`** — Language code passed to `open_file` for localized text. Defaults to `"en"`.

**Returns**

- Successfully loaded rules. Rules whose YAML file is missing, whose platform/version is not supported, or that fail model validation are skipped and logged.

**Raises**

- **`ValueError`** — If `os_type` or `os_version` is not listed in the project version data (raised by `get_version_data`).

##### collect_platform_rules

```python
collect_platform_rules(
    os_type: str,
    os_version: int,
    tailoring: bool=False,
    parent_values: str='default',
) -> list['Macsecurityrule']
```

Load every rule under `config["rules_dir"]` for a specific OS type and version.

Walks each subfolder of the rules directory and the custom rules
directory (skipping `sysprefs`), maps each folder name through
`Sectionmap` to the matching section file, and delegates
per-section loading to `load_rules`. Rules that do not declare
support for the requested `os_type` / `os_version` are skipped.

**Args**

- **`os_type`** — Operating system family (e.g. `"macos"`).
- **`os_version`** — Operating system version.
- **`tailoring`** — If true, skips customization overrides. Defaults to `False`.
- **`parent_values`** — ODV lookup key forwarded to `load_rules`. Defaults to `"default"`.

**Returns**

- All rules across all sections that match the given platform and version.

**Raises**

- **`ValueError`** — Propagated from `load_rules` when `os_type` or `os_version` is not listed in the project version data.

##### odv_query

```python
odv_query(
    rules: list['Macsecurityrule'],
    benchmark: str,
) -> list['Macsecurityrule']
```

Walk a rule list interactively to include / exclude / set ODVs.

For each rule, prompts whether to include it (with options `y`,
`n`, `all`, `?`) and, when included and an ODV is defined,
prompts for the ODV value. Excluded rules have an exclusion notice
prepended to their `discussion`, are reassigned to the
`"Excluded"` section, and are still returned in the result list
so callers can render them as exclusions. Rules tagged `inherent`
are always included without prompting.

This method writes to disk via `write_odv_custom_rule` and
`write_excluded_custom_rule_discussion` as the user makes choices,
deletes the existing per-rule custom file of every included rule
via `remove_custom_rule`, and prints to stdout.

**Args**

- **`rules`** — Rules to walk.
- **`benchmark`** — Benchmark name being tailored. When equal to `"recommended"` the recommended ODV is used as the default; otherwise the benchmark-specific ODV is used and a warning is printed.

**Returns**

- Both included rules and excluded rules (with exclusion notices applied), ready to be written into a tailored baseline.

##### get_tags

```python
get_tags(rules: list['Macsecurityrule']) -> list
```

Return the unique set of tags across `rules`, sorted.

**Args**

- **`rules`** — Rules to scan.

**Returns**

- All distinct tag values found across the input rules, in ascending order.


#### Methods

##### write_odv_custom_rule

```python
write_odv_custom_rule(odv: Any) -> None
```

Persist a custom ODV value for this rule.

Updates `self.odv["custom"]` with `odv`, clears the
`customized` list, and writes a minimal YAML file containing
only the `odv` key into `config["custom"]["rules_dir"]`.

**Args**

- **`odv`** — The custom ODV value to record. Stored verbatim under the `"custom"` key of `self.odv`.

##### remove_custom_rule

```python
remove_custom_rule() -> None
```

Delete the per-rule custom YAML, if it exists.

Removes `<custom_rules_dir>/<rule_id>.yaml` from disk. Missing
files are tolerated and produce only a warning log.

##### write_excluded_custom_rule_discussion

```python
write_excluded_custom_rule_discussion() -> None
```

Persist the modified discussion for an excluded rule.

Writes a minimal YAML file under `config["custom"]["rules_dir"]`
containing only the `discussion` field. The caller is expected to
have already prepended the exclusion notice to `self.discussion`.

##### to_yaml

```python
to_yaml(output_path: Path, *fields) -> None
```

Serialize this rule to a YAML file in canonical key order.

Top-level keys are written in the order `id`, `title`,
`discussion`, `references`, `customized`, `platforms`,
`tags`, `odv`, `mobileconfig`, `mobileconfig_info`,
`ddm_info` (any keys not in this list are dropped;
`mobileconfig` is not a model field, so it never appears). NIST
references keep their Python-friendly attribute names
(`nist_800_53r5` / `nist_800_171r3`); they are not renamed
back to `800-53r5` / `800-171r3`. Fields whose value is
`None` are left out. `_clean_references` runs after the data
has been dumped, so it changes `self.references` but not the
file written by this call.

If positional `fields` are supplied, only the last one named is
written (used by `write_odv_custom_rule` and
`write_excluded_custom_rule_discussion` to write minimal
per-customization files). When no `fields` are given, empty
sections are dropped except for the always-required keys
`id` / `title` / `discussion` / `references` /
`platforms`.

**Args**

- **`output_path`** — Destination YAML file.
- **`*fields`** — Optional top-level keys to write. Only the last one takes effect; all other keys are stripped. The `odv` key is additionally restricted to `hint` / `custom`.

##### to_dict

```python
to_dict() -> dict[str, Any]
```

Return a plain-dict representation of this rule.

Thin wrapper around `model_dump` for callers that want a
non-Pydantic value (e.g. for JSON serialization).

**Returns**

- All declared fields except `source_file`, including their nested sub-models recursively dumped.


## Functions

### deep_merge

```python
deep_merge(a, b, preferred_key=None)
```

Recursively merge dict `b` into dict `a`.

Values from `b` overwrite those in `a`. When both hold a dict under
the same key, the two dicts are merged recursively instead. The value
under `preferred_key` is the exception: it always replaces the value
in `a` outright, at any depth, even when both are dicts.

**Args**

- **`a`** *(dict)* — The dict to merge into. Modified in place.
- **`b`** *(dict)* — The dict whose values take precedence.
- **`preferred_key`** *(str, optional)* — Key whose value in `b` replaces the value in `a` rather than being merged. Defaults to None.

**Returns**

- **`dict`** — `a`, after merging.


### resolve_enforcement_info

```python
resolve_enforcement_info(platform_data: dict, os_version_str: str) -> dict
```

Resolve the enforcement_info that applies to a specific OS version.

The platform-level `enforcement_info` (e.g.
`platforms.macOS.enforcement_info`) is the default. An OS-version-specific
block (e.g. `platforms.macOS.26.0.enforcement_info`) augments that
default rather than replacing it wholesale: only the top-level keys it
actually specifies (`check`, `fix`, `default_state`) override the
default's corresponding key, so a version override that defines only
`fix` still gets the default's `check`, and vice versa.

**Args**

- **`platform_data`** *(dict)* — The rule's data for one OS family (e.g. `rule_yaml["platforms"]["macOS"]`), keyed by OS version plus top-level keys like `enforcement_info`/`introduced`.
- **`os_version_str`** *(str)* — The OS version being processed (e.g. `"26.0"`).

**Returns**

- **`dict`** — The merged enforcement_info, or `{}` if neither a platform-level nor a version-specific block is defined.

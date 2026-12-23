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
filenames.


## Classes

### Sectionmap

```python
class Sectionmap(StrEnum)
```

Mapping from rule directory names to canonical section filenames.

Each member corresponds to one of the per-section YAML files under
`config["sections_dir"]`. The string value is the stem of that file
(e.g. `"auditing"` → `auditing.yaml`). Members are looked up from
folder names like `Sectionmap[folder.upper()]` during rule collection.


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
- **`references`** — NIST / DISA / CIS / BSI / custom reference identifiers grouped by namespace.
- **`odv`** — Organizational Defined Values keyed by benchmark name, plus optional `hint` / `custom` entries.
- **`tags`** — Tag list categorising the rule (e.g. `"inherent"`, `"permanent"`, `"n_a"`, `"supplemental"`).
- **`result_value`** — Expected result for compliance, when applicable.
- **`result_value_is_base64`** — When `True`, `result_value` holds a raw string that must be base64-encoded after ODV substitution.
- **`mobileconfig_info`** — Configuration profile payloads when the rule is enforced via a profile; `None` otherwise.
- **`ddm_info`** — Declarative Device Management payload, when applicable.
- **`customized`** — Field names that have been overridden by customization files.
- **`mechanism`** — Enforcement mechanism — one of `"Manual"`, `"Script"`, `"Configuration Profile"`, `"Declarative Device Management"`, `"Inherent"`, `"Permanent"`, `"N/A"`.
- **`section`** — Section name the rule belongs to (e.g. `"Operating System"`, `"Inherent"`).
- **`uuid`** — Per-instance UUID4 string. Generated automatically.
- **`platforms`** — Platform-specific data from the YAML, keyed by OS family then version.
- **`os_name`** — OS marketing name resolved from version data (e.g. `"Sequoia"`).
- **`os_type`** — OS family (e.g. `"macOS"`).
- **`os_version`** — Target OS version as a float (e.g. `15.0`). Defaults to `0.0`.
- **`check`** — Shell command that evaluates rule state.
- **`fix`** — Shell command that brings the system into compliance, or instructional text for non-script mechanisms.
- **`severity`** — Severity for the matching benchmark, when specified.
- **`default_state`** — Shell command that restores the default configuration, when defined.


#### Class Methods

##### validate_odv_hint

```python
validate_odv_hint(v: dict[str, Any] | None) -> dict[str, Any] | None
```

*Decorators:* `@field_validator('odv', mode='after')`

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
custom rules directory when not tailoring), parses the YAML, and
applies any matching customizations (references / tags / platforms
merge; other keys overwrite). Rules whose YAML lacks the requested
`os_type` / `os_version` are skipped with a debug log.

**Args**

- **`rule_ids`** — Rule IDs to load.
- **`os_type`** — Operating system family (e.g. `"macOS"`).
- **`os_version`** — Operating system version (e.g. `15.0`).
- **`parent_values`** — Benchmark name used as the ODV lookup key in `_fill_in_odv`.
- **`section`** — Section label assigned to the loaded rules (used for logging and falls through into the rule when no special-section override applies).
- **`tailoring`** — If true, suppresses loading of customization overrides. Defaults to `False`.
- **`language`** — Language code passed to `open_file` for localized text. Defaults to `"en"`.

**Returns**

- Successfully loaded rules. Rules whose YAML file is missing or whose platform/version is not supported are skipped silently.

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

Walks each subfolder of the rules directory (skipping
`sysprefs`), maps each folder name through `Sectionmap` to the
matching section file, and delegates per-section loading to
`load_rules`. Rules that do not declare support for the requested
`os_type` / `os_version` are skipped.

**Args**

- **`os_type`** — Operating system family (e.g. `"macos"`).
- **`os_version`** — Operating system version.
- **`tailoring`** — If true, skips customization overrides. Defaults to `False`.
- **`parent_values`** — ODV lookup key forwarded to `load_rules`. Defaults to `"default"`.

**Returns**

- All rules across all sections that match the given platform and version.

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
and prints to stdout.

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
`ddm_info` (any keys not in this list are dropped). NIST
references that use Python-friendly attribute names
(`nist_800_53r5` / `nist_800_171r3`) are renamed back to their
canonical YAML keys (`800-53r5` / `800-171r3`), and reference
list values are sorted with `None` / `"NA"` / `"N/A"`
entries dropped.

If positional `fields` are supplied, only those keys are written
(used by `write_odv_custom_rule` and
`write_excluded_custom_rule_discussion` to write minimal
per-customization files). When no `fields` are given, empty
sections are dropped except for the always-required keys
`id` / `title` / `discussion` / `references` /
`platforms`.

**Args**

- **`output_path`** — Destination YAML file.
- **`*fields`** — Optional whitelist of top-level keys to write. When supplied, all other keys are stripped. The `odv` key is additionally restricted to `hint` / `custom`.

##### to_dict

```python
to_dict() -> dict[str, Any]
```

Return a plain-dict representation of this rule.

Thin wrapper around `model_dump` for callers that want a
non-Pydantic value (e.g. for JSON serialization).

**Returns**

- All declared fields, including their nested sub-models recursively dumped.


## Functions

### deep_merge

```python
deep_merge(a, b, preferred_key=None)
```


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

---
title: mscp.classes.rule_library
description: "Collection class for Macsecurityrule objects."
sidebar:
  order: 1
  label: rule_library
tableOfContents:
  maxHeadingLevel: 5
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/classes/</span><strong>rule_library.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/classes/rule_library.py">View on GitHub</a></div>

Collection class for Macsecurityrule objects.

Provides `RuleLibrary`, an ordered, indexed container that supports
lookup by rule ID, positional access, and filtering by tag, mechanism,
and OS with method chaining.


## Classes

### RuleLibrary

```python
class RuleLibrary
```

An ordered, indexed collection of `Macsecurityrule` objects.

Maintains both a list (for ordered iteration and positional access)
and a dict keyed by `rule_id` mapping to a list of rules. When the
library spans multiple platforms the same `rule_id` may appear once
per platform. String-key access via `__getitem__` and `get` raises
`KeyError` in that case — call `by_platform` or `by_os` first to
narrow to a single platform.

Construct directly from a list of rules, or use `from_rules_dir`
to load every supported platform at once.

**Args**

- **`rules`** *(list[Macsecurityrule])* — Initial rules to populate the library with.


#### Constructor

##### __init__

```python
__init__(rules: list[Macsecurityrule]) -> None
```


#### Class Methods

##### from_rules_dir

```python
from_rules_dir() -> RuleLibrary
```

Load all rules for every supported platform and OS version.

Reads the platform/version matrix from the bundled
`mscp-data.yaml` (via `mscp_data`) and calls
`Macsecurityrule.collect_platform_rules` once per combination. Use
`by_platform` or `by_os` to narrow the result to a specific
platform.

**Returns**

- **`RuleLibrary`** — A new library containing rules for all supported platforms and versions.


#### Properties

##### rules

```python
rules -> list[str]
```

list[str]: The rule IDs of every rule in the library, in order.


#### Methods

##### get

```python
get(
    rule_id: str,
    default: Macsecurityrule | None=None,
) -> Macsecurityrule | None
```

Return the rule with the given `rule_id`, or `default` if absent.

Raises `KeyError` if the ID matches rules from multiple platforms;
call `by_platform` or `by_os` first in that case.

**Args**

- **`rule_id`** *(str)* — The unique rule identifier to look up.
- **`default`** *(Macsecurityrule | None)* — Value returned when the rule is not found. Defaults to `None`.

**Returns**

- Macsecurityrule | None: The matching rule, or `default`.

**Raises**

- **`KeyError`** — If `rule_id` matches rules from multiple platforms.

##### has_odv

```python
has_odv() -> RuleLibrary
```

Return a new library containing only rules that have an ODV.

ODV (Organization Defined Value) rules require a value to be set
by the deploying organization before enforcement.

**Returns**

- **`RuleLibrary`** — Matching rules in their original order.

##### has_mobileconfig

```python
has_mobileconfig() -> RuleLibrary
```

Return a new library containing only rules that have a mobileconfig payload.

Rules with a mobileconfig payload are enforced via a configuration
profile rather than a shell script or manual action.

**Returns**

- **`RuleLibrary`** — Matching rules in their original order.

##### has_ddm

```python
has_ddm() -> RuleLibrary
```

Return a new library containing only rules that have a DDM payload.

DDM (Declarative Device Management) rules include a declaration
payload for delivery via declarative management solutions.

**Returns**

- **`RuleLibrary`** — Matching rules in their original order.

##### by_nist_control

```python
by_nist_control(control: str) -> RuleLibrary
```

Return a new library containing only rules mapped to the given NIST SP 800-53r5 control.

**Args**

- **`control`** *(str)* — NIST SP 800-53r5 control identifier to match (e.g. `"AU-9"`). Comparison is case-insensitive.

**Returns**

- **`RuleLibrary`** — Matching rules in their original order.

##### by_tag

```python
by_tag(tag: str) -> RuleLibrary
```

Return a new library containing only rules tagged with `tag`.

**Args**

- **`tag`** *(str)* — Tag string to match against each rule's `tags` list.

**Returns**

- **`RuleLibrary`** — Matching rules in their original order.

##### by_mechanism

```python
by_mechanism(mechanism: str) -> RuleLibrary
```

Return a new library containing only rules with the given enforcement mechanism.

Valid values are `"Manual"`, `"Script"`, `"Configuration
Profile"`, `"Inherent"`, `"Permanent"`, and `"N/A"`.

**Args**

- **`mechanism`** *(str)* — Enforcement mechanism to filter on. Comparison is case-insensitive.

**Returns**

- **`RuleLibrary`** — Matching rules in their original order.

##### by_benchmark

```python
by_benchmark(benchmark: str) -> RuleLibrary
```

Return a new library containing only rules that belong to the given benchmark.

Benchmark membership is determined by the `benchmarks` list in
the rule's platform/version entry (e.g. `"cis_lvl1"`,
`"disa_stig"`). Comparison is case-insensitive.

**Args**

- **`benchmark`** *(str)* — Benchmark keyword to match (e.g. `"disa_stig"`, `"cis_lvl1"`).

**Returns**

- **`RuleLibrary`** — Matching rules in their original order.

**Raises**

- **`ValueError`** — If no rules match, listing the available benchmark keywords for this library.

##### by_platform

```python
by_platform(platform: str) -> RuleLibrary
```

Return a new library containing only rules for the given OS family.

**Args**

- **`platform`** *(str)* — OS family to match — `"macos"`, `"ios"`, or `"visionos"`. Comparison is case-insensitive.

**Returns**

- **`RuleLibrary`** — Matching rules in their original order.

##### add_tag

```python
add_tag(tag: str) -> RuleLibrary
```

Add `tag` to every rule in this library and write each source file once.

**Args**

- **`tag`** *(str)* — Tag to add.

**Returns**

- **`RuleLibrary`** — `self`, for method chaining.

##### remove_tag

```python
remove_tag(tag: str) -> RuleLibrary
```

Remove `tag` from every rule in this library and write each source file once.

**Args**

- **`tag`** *(str)* — Tag to remove.

**Returns**

- **`RuleLibrary`** — `self`, for method chaining.

##### add_nist_control

```python
add_nist_control(control: str) -> RuleLibrary
```

Add a NIST SP 800-53r5 control to every rule in this library and write each source file once.

The control is inserted in sorted order within the `800-53r5:` list.

**Args**

- **`control`** *(str)* — Control identifier to add (e.g. `"AC-2"`). Normalized to uppercase with no leading zeros before comparison.

**Returns**

- **`RuleLibrary`** — `self`, for method chaining.

##### remove_nist_control

```python
remove_nist_control(control: str) -> RuleLibrary
```

Remove a NIST SP 800-53r5 control from every rule in this library and write each source file once.

**Args**

- **`control`** *(str)* — Control identifier to remove (e.g. `"AC-20"`). Normalized to uppercase with no leading zeros before comparison.

**Returns**

- **`RuleLibrary`** — `self`, for method chaining.

##### add_benchmark

```python
add_benchmark(name: str, severity: str | None=None) -> RuleLibrary
```

Add a benchmark entry to every rule in this library and write each source file once.

Appends `- name: {name}` (and optionally `severity: {severity}`) to
every `benchmarks:` block that corresponds to a version present in
this library. Entries are added only if the benchmark is not already
present.

**Args**

- **`name`** *(str)* — Benchmark name (e.g. `"cis_lvl1"`).
- **`severity`** *(str | None)* — Optional severity string (e.g. `"medium"`).

**Returns**

- **`RuleLibrary`** — `self`, for method chaining.

##### remove_benchmark

```python
remove_benchmark(name: str) -> RuleLibrary
```

Remove a benchmark entry from every rule in this library and write each source file once.

**Args**

- **`name`** *(str)* — Benchmark name to remove (e.g. `"cis_lvl1"`).

**Returns**

- **`RuleLibrary`** — `self`, for method chaining.

##### by_os

```python
by_os(os_name: str | None=None, os_version: float | None=None) -> RuleLibrary
```

Return a new library filtered by OS name, version, or both.

To filter by OS family (macOS vs iOS vs visionOS) use
`by_platform` instead.

**Args**

- **`os_name`** *(str | None)* — OS marketing name to match (e.g. `"sequoia"`). Comparison is case-insensitive. Omit to skip this filter.
- **`os_version`** *(float | None)* — OS version to match (e.g. `15.0`). Omit to skip this filter.

**Returns**

- **`RuleLibrary`** — Matching rules in their original order.

**Raises**

- **`ValueError`** — If neither argument is provided.

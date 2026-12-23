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
and OS with method chaining. It also provides mutation methods for tags,
NIST controls, and benchmarks that update the rules in memory and patch
their source YAML files on disk.


## Classes

### RuleLibrary

```python
class RuleLibrary
```

An ordered, indexed collection of `Macsecurityrule` objects.

Maintains both a list (for ordered iteration and positional access)
and a dict keyed by `rule_id` mapping to a list of rules. When the
library spans multiple platforms or OS versions the same `rule_id`
may appear once per platform and version. String-key access via
`__getitem__` and `get` raises `KeyError` in that case — narrow
the library first with `by_platform` and `by_os` (for example
`by_platform("macos").by_os(os_version=15.0)`) so that each ID
matches a single rule.

Construct directly from a list of rules, or use `from_rules_dir`
to load every supported platform at once.

**Args**

- **`rules`** *(list[Macsecurityrule])* — Initial rules to populate the library with.


#### Constructor

##### __init__

```python
__init__(rules: list[Macsecurityrule]) -> None
```

Build the library, index its rules by ID, and collect benchmark names.

**Args**

- **`rules`** *(list[Macsecurityrule])* — Initial rules to populate the library with. The list is copied.


#### Class Methods

##### from_rules_dir

```python
from_rules_dir() -> RuleLibrary
```

Load all rules for every supported platform and OS version.

Reads the platform/version matrix from the bundled
`mscp-data.yaml` (via `mscp_data`) and calls
`Macsecurityrule.collect_platform_rules` once per combination. Use
`by_platform` and `by_os` to narrow the result to a specific
platform and OS version.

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

Raises `KeyError` if the ID matches more than one rule (several
platforms or OS versions); narrow the library with `by_platform`
and `by_os` first in that case.

**Args**

- **`rule_id`** *(str)* — The unique rule identifier to look up.
- **`default`** *(Macsecurityrule | None)* — Value returned when the rule is not found. Defaults to `None`.

**Returns**

- Macsecurityrule | None: The matching rule, or `default`.

**Raises**

- **`KeyError`** — If `rule_id` matches more than one rule.

##### has_odv

```python
has_odv() -> RuleLibrary
```

Return a new library containing only rules that have an ODV.

ODV (Organization Defined Value) rules contain a value that the
deploying organization can override; a benchmark or recommended
value is used otherwise.

**Returns**

- **`RuleLibrary`** — Matching rules in their original order.

##### has_mobileconfig

```python
has_mobileconfig() -> RuleLibrary
```

Return a new library containing only rules that have a mobileconfig payload.

Rules with a mobileconfig payload can be enforced via a
configuration profile rather than a shell script or manual action.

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

Rules loaded by `Macsecurityrule.load_rules` have one of
`"Manual"`, `"Script"`, `"Configuration Profile"`, or
`"Declarative Device Management"`. The loader does not currently
assign `"Inherent"`, `"Permanent"`, or `"N/A"`, so filtering
on those values returns an empty library.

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

In memory, the control is added in uppercase, and the list sorted,
only when no existing entry matches after normalization. The source
file is checked separately by exact text: unless its `800-53r5:`
block list already holds the control in uppercase, the control is
added and the whole list is rewritten in sorted order (so
`"ac-03"` adds `- AC-03` to a file that lists `AC-3`). A file
with no `800-53r5:` block list is left unchanged.

**Args**

- **`control`** *(str)* — Control identifier to add (e.g. `"AC-2"`). Stored in uppercase. The in-memory comparison also ignores leading zeros; the file comparison does not.

**Returns**

- **`RuleLibrary`** — `self`, for method chaining.

##### remove_nist_control

```python
remove_nist_control(control: str) -> RuleLibrary
```

Remove a NIST SP 800-53r5 control from every rule in this library and write each source file once.

In memory, entries are compared after normalization to uppercase
with no leading zeros, and the list becomes `None` when its last
entry is removed. In the source file, only `- {control}` list
items indented six spaces that match `control` exactly as passed
are removed, so `"ac-20"` updates the rule in memory but leaves a
file that lists `AC-20` unchanged.

**Args**

- **`control`** *(str)* — Control identifier to remove (e.g. `"AC-20"`). Must match the text in the source file exactly for the file to be changed.

**Returns**

- **`RuleLibrary`** — `self`, for method chaining.

##### add_benchmark

```python
add_benchmark(name: str, severity: str | None=None) -> RuleLibrary
```

Add a benchmark entry to every rule in this library and write each source file once.

A rule is skipped when its own platform/version entry already lists
the benchmark in memory. Otherwise the benchmark is added to that
entry in memory, and `- name: {name}` (and optionally
`severity: {severity}`) is appended in the source file to every
existing `benchmarks:` block under a version key equal to the
rule's version. The file match is by version key only, so a block
for the same version under another OS family is changed as well,
without checking whether it already lists the benchmark. Every
rule that is not skipped appends in this way, so if the library
holds the same rule for two OS families that share a version, a
block can get the entry twice. No `benchmarks:` block is
created in the file for a version that lacks one.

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

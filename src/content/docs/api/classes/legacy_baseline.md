---
title: mscp.classes.legacy_baseline
description: "Legacy baseline format support and migration to the current format."
sidebar:
  order: 1
  label: legacy_baseline
tableOfContents:
  maxHeadingLevel: 5
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/classes/</span><strong>legacy_baseline.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/classes/legacy_baseline.py">View on GitHub</a></div>

Legacy baseline format support and migration to the current format.

Pre-2.0 mSCP baseline YAML files differ from the current format in three ways:

1. **authors** is a raw multiline AsciiDoc string (not a list of dicts).
2. **platform** is absent (the OS name and version are embedded in the title).
3. Profile **section** names are lowercase stems (`"auditing"`, `"macos"`,
   …) rather than canonical display names, and section grouping may reflect
   an older version of the rule library.

Rather than attempting to map old section names to new ones, migration
re-resolves every rule ID against the *current* rule library for the target
platform.  Each found rule carries its up-to-date section assignment, so the
resulting baseline reflects the current structure.  Rule IDs that no longer
exist in the library are reported but do not abort the migration.

Typical usage::

from mscp.classes.legacy_baseline import LegacyBaseline

if LegacyBaseline.is_legacy(path):
        lb = LegacyBaseline.from_yaml(path)
        # platform is inferred from the title; pass platform= explicitly
        # if inference fails (e.g. non-standard title format).
        missing = lb.migrate(output_path)
        if missing:
            print("Rules not found in current library:", missing)


## Re-exports (`__all__`)

[`LegacyBaseline`](#legacybaseline), [`LegacyProfile`](#legacyprofile)

## Classes

### LegacyProfile

```python
class LegacyProfile(BaseModel)
```

A profile section as stored in the legacy format.

Unlike the current `Profile`, rules are kept as plain strings (rule IDs)
rather than loaded `Macsecurityrule` objects.

**Attributes**

- **`section`** *(str)* — Raw section name from the legacy YAML.
- **`rules`** *(list[str])* — Rule IDs in the order they appear in the file.


### LegacyBaseline

```python
class LegacyBaseline(BaseModel)
```

Parser and migrator for pre-2.0 mSCP baseline YAML files.

**Attributes**

- **`title`** *(str)* — Full title string, used to infer the target platform.
- **`description`** *(str)* — Baseline description text.
- **`authors`** *(str)* — Raw AsciiDoc authors block.
- **`parent_values`** *(str)* — Parent benchmark identifier.
- **`profile`** *(list[LegacyProfile])* — Profile sections with rule-ID lists.


#### Class Methods

##### is_legacy

```python
is_legacy(file_path: Path) -> bool
```

Return `True` if *file_path* looks like a pre-2.0 baseline.

The primary indicator is an `authors` value that is a plain string
rather than a list of dicts.  A missing `platform` key is treated as
a secondary indicator.

**Args**

- **`file_path`** *(Path)* — Path to the baseline YAML to inspect.

**Returns**

- **`bool`** — `True` when the file appears to be in legacy format.

##### from_yaml

```python
from_yaml(file_path: Path) -> 'LegacyBaseline'
```

Load a legacy baseline YAML file.

**Args**

- **`file_path`** *(Path)* — Path to the legacy baseline YAML.

**Returns**

- **`LegacyBaseline`** — The parsed legacy baseline.

**Raises**

- **`ValueError`** — If the file does not appear to be in legacy format. Use `Baseline.from_yaml` for current-format files.

##### migrate_file

```python
migrate_file(
    source: Path,
    output: Path,
    platform: dict[str, Any] | None=None,
    language: str='en',
) -> list[str]
```

Convenience: load *source* and write the migrated YAML to *output*.

Equivalent to `LegacyBaseline.from_yaml(source).migrate(output, ...)`.

**Args**

- **`source`** *(Path)* — Path to the legacy baseline YAML.
- **`output`** *(Path)* — Destination path for the migrated file.
- **`platform`** *(dict[str, Any] | None)* — Override the platform inferred from the title. See `migrate` for the expected format.
- **`language`** *(str)* — Language code forwarded to `migrate`, where it currently does not change the migrated file.  Defaults to `"en"`.

**Returns**

- **`list[str]`** — Rule IDs not found in the current library (see `migrate`).

**Raises**

- **`ValueError`** — If *source* is not in legacy format (see `from_yaml`), or for the reasons listed under `migrate`.


#### Methods

##### parse_authors

```python
parse_authors() -> list[Author]
```

Parse the raw AsciiDoc `authors` string into `Author` objects.

Recognizes the AsciiDoc simple table format used by early mSCP
baselines::

*macOS Security Compliance Project*

|===
    |Jordy Witteman|Root3
    |Aron van den Herik|Root3
    |===

Each row between the `|===` delimiters is split on `|` and the
first two cells become `name` and `organization`.

If no table rows are found, every `*...*` emphasis span is removed
together with the text it encloses, and whatever remains is used as
a single author name with no organization.  A string holding only
emphasized text (such as `*macOS Security Compliance Project*`)
therefore yields no authors.

Authors whose names do not appear in `mscp_data["authors"]`
(compared case-insensitively) are marked `additional=True`, the
same flag the baseline generator sets on the author it adds to a
tailored baseline.  All other authors keep `additional=None`.

**Returns**

- **`list[Author]`** — Parsed author entries, with `additional` set appropriately for each.

##### parse_platform

```python
parse_platform() -> dict[str, Any]
```

Infer the `platform` dict from the baseline title.

Looks for a pattern like `macOS 26.0` or `iOS 17.0` anywhere in
the title.

**Returns**

- dict[str, Any]: `{"os": "<family>", "version": <float>}`

**Raises**

- **`ValueError`** — If no recognizable platform string is found.  The caller should catch this and supply `platform=` explicitly when calling `migrate`.

##### migrate

```python
migrate(
    output_path: Path,
    platform: dict[str, Any] | None=None,
    language: str='en',
) -> list[str]
```

Convert this legacy baseline to the current format and write it.

Collects every rule ID across all legacy profile sections, looks each
one up in the *current* rule library for the target platform, and
builds a new baseline via `Baseline.create_new`.  Rules are placed
into the sections defined by the current library — the legacy section
groupings are not preserved.  The original `title` and
`description` are carried over unchanged.

**Args**

- **`output_path`** *(Path)* — Destination file for the migrated baseline.
- **`platform`** *(dict[str, Any] | None)* — Target platform as `{"os": "<family>", "version": <float>}` (e.g. `{"os": "macOS", "version": 26.0}`).  When `None`, the platform is inferred from `title` via `parse_platform`. Pass this explicitly when the title does not contain a recognizable platform string, or to override the inferred value.
- **`language`** *(str)* — Language code forwarded to `Baseline.create_new`, which uses it only for section descriptions, and those are not written to the output file.  The rule library is always loaded in the default language, so this currently does not change the migrated file.  Defaults to `"en"`.

**Returns**

- **`list[str]`** — Rule IDs from the legacy file that were **not** found in the current rule library for the target platform.  An empty list means every rule resolved successfully.

**Raises**

- **`ValueError`** — If *platform* is `None` and cannot be inferred from the title, or if the OS family or version of the resolved platform is not a known one.

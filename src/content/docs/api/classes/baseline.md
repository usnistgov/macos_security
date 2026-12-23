---
title: mscp.classes.baseline
description: "Baseline document model."
sidebar:
  order: 1
  label: baseline
tableOfContents:
  maxHeadingLevel: 5
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/classes/</span><strong>baseline.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/classes/baseline.py">View on GitHub</a></div>

Baseline document model.

A *baseline* is a top-level mSCP document that pairs metadata (authors,
title, description, target platform) with a set of `Profile` sections, each
of which groups one or more `Macsecurityrule` objects. This module defines
the `Baseline`, `Profile`, and `Author` Pydantic models, along with class
methods to load baselines from YAML and write them back out.


## Re-exports (`__all__`)

[`Author`](#author), [`Profile`](#profile), [`Baseline`](#baseline)

## Classes

### Author

```python
class Author(BaseModel)
```

One author or owning organization of a baseline.

**Attributes**

- **`name`** *(str | None)* — Personal name of the author, if available.
- **`organization`** *(str | None)* — Organization the author represents, if applicable.
- **`additional`** *(bool | None)* — True when this author is in addition to the primary MSCP contributors.


#### Properties

##### is_additional

```python
is_additional -> bool
```

True if this author is in addition to the primary MSCP contributors.

**Returns**

- **`bool`** — True when `additional` is true, false otherwise.


### Profile

```python
class Profile(BaseModel)
```

A named section of a baseline grouping related rules.

Profiles correspond to the top-level groupings rendered in generated
guidance (`Auditing`, `Authentication`, `Operating System`,
etc.), plus the synthetic special sections (`Inherent`, `Permanent`,
`Not Applicable`, `Supplemental`).

**Attributes**

- **`section`** *(str)* — Display name of the section (e.g. `"Operating System"`).
- **`description`** *(str)* — Section description copied from the matching section YAML file.
- **`rules`** *(list[Macsecurityrule])* — Rules included in this profile, generally sorted by `rule_id`.


### Baseline

```python
class Baseline(BaseModel)
```

An mSCP baseline document.

A baseline pairs metadata about a security guide (title, description,
authors, target platform) with the `Profile` sections that hold its
rules. Instances are normally constructed via `from_yaml` (loading an
existing baseline file) or `create_new` (assembling one from a rule
set).

**Attributes**

- **`authors`** *(list[Author])* — Authors and/or owning organizations.
- **`profile`** *(list[Profile])* — Section profiles holding the baseline's rules.
- **`name`** *(str)* — Short identifier, typically derived from the baseline filename stem.
- **`title`** *(str)* — Human-readable full title of the baseline.
- **`description`** *(str)* — Description rendered in generated guidance.
- **`platform`** *(dict[str, Any])* — Target platform metadata, e.g. `{"os": "macOS", "version": 15.0}`.
- **`parent_values`** *(str)* — Name of the parent benchmark this baseline inherits from (e.g. `"recommended"`), or empty.


#### Class Methods

##### from_yaml

```python
from_yaml(file_path: Path, language: str='en') -> 'Baseline'
```

Load a `Baseline` from a YAML file with rules resolved.

Reads the baseline document, then for each profile entry resolves
the matching section file.  The custom sections directory (from
`config["custom"]["sections_dir"]`) is always searched first so
that user-provided section files shadow the bundled defaults on a
per-file basis.

**Args**

- **`file_path`** *(Path)* — Path to the baseline YAML file.
- **`language`** *(str)* — Language code passed through to the file loader for localized strings. Defaults to `"en"`.

**Returns**

- **`Baseline`** — A fully populated baseline with all profiles and rules resolved. Profiles whose section file cannot be found are skipped with a warning.

**Raises**

- **`KeyError`** — If the file has no `platform` key.
- **`TypeError`** — If `authors` is a plain string, as in legacy baselines (see `LegacyBaseline`).
- **`ValueError`** — If an author entry lacks `name` or `organization` (a `pydantic.ValidationError`), or if the platform `os` or `version` is not a known one (raised when the rules of a profile are loaded).

##### create_new

```python
create_new(
    output_file: Path,
    rules: list[Macsecurityrule],
    baseline_name: str | None,
    authors: list[Author],
    full_title: str,
    benchmark: str,
    os_type: str,
    os_version: float,
    baseline_dict: dict[str, Any],
    language: str='en',
) -> 'Baseline'
```

Build a new baseline from a rule set and write it to YAML.

Groups `rules` into profiles by their `section` (or by special
section tags `inherent`, `permanent`, `n_a`, `supplemental`
when present), loads section descriptions from
`config["sections_dir"]`, and serializes the result via
`to_yaml`. If `baseline_dict` lacks a `title` or
`description` they're synthesized from the other arguments.

**Args**

- **`output_file`** *(Path)* — Destination YAML file for the new baseline.
- **`rules`** *(list[Macsecurityrule])* — Rules to include.
- **`baseline_name`** *(str | None)* — Short identifier folded into the synthesized title/description if those aren't supplied.
- **`authors`** *(list[Author])* — Authors attributed to the baseline.
- **`full_title`** *(str)* — Text inserted directly before `baseline_name`, with no separator, in the synthesized `title` and `description` when set.
- **`benchmark`** *(str)* — Benchmark identifier (e.g. `"recommended"`); stored as `parent_values` and used to extend the synthesized description when equal to `"recommended"`.
- **`os_type`** *(str)* — Operating-system family (e.g. `"macOS"`).
- **`os_version`** *(float)* — Operating-system version (e.g. `15.0`).
- **`baseline_dict`** *(dict[str, Any])* — Additional baseline metadata merged into the constructor; `title` and `description` are filled in if absent.
- **`language`** *(str)* — Language code for loaded section descriptions. Defaults to `"en"`.

**Returns**

- **`Baseline`** — The newly constructed and written baseline.

**Side Effects**

- Writes the generated baseline to `output_file`. Reads every `*.y*ml` file in `config["sections_dir"]` to resolve section descriptions.


#### Methods

##### to_dataframe

```python
to_dataframe() -> pd.DataFrame
```

Flatten the baseline's rules into a `pandas.DataFrame`.

Each rule contributes one row. The nested `references` mapping
is unpacked so each reference namespace (`nist`, `disa`, etc.)
becomes its own column.

**Returns**

- **`pd.DataFrame`** — One row per rule across all profiles, with rule fields and unpacked references as columns.

##### to_yaml

```python
to_yaml(output_path: Path) -> None
```

Serialize this baseline to YAML in canonical key order.

The serialized document orders top-level keys as `title`,
`description`, `authors`, `parent_values`, `platform`,
`profile` (any other keys are dropped), and orders profiles by
`_PROFILE_ORDER` (unknown sections sort to the end). Within each
profile, `rules` is reduced to a sorted list of rule IDs and
`description` is removed. Fields whose value is `None` (such
as an author's `organization`) are omitted.

**Args**

- **`output_path`** *(Path)* — Destination YAML file.

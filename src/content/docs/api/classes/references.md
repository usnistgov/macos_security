---
title: mscp.classes.references
description: "Reference models for macOS security rules."
sidebar:
  order: 1
  label: references
tableOfContents:
  maxHeadingLevel: 5
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/classes/</span><strong>references.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/classes/references.py">View on GitHub</a></div>

Reference models for macOS security rules.

Defines the per-framework reference submodels (NIST, DISA, CIS, BSI, BZK,
HHS, custom) and the top-level `References` container that groups them.


## Classes

### NistReferences

```python
class NistReferences(BaseModelWithAccessors)
```

NIST reference identifiers for a rule.

Each list is sorted in ascending order on construction to keep the
serialized output stable.

**Attributes**

- **`cce`** — CCE (Common Configuration Enumeration) identifiers, e.g. `["CCE-94195-5"]`.
- **`nist_800_53r5`** — NIST SP 800-53 Rev. 5 control identifiers. Stored under the Python-friendly attribute name; rule YAML files use the key `800-53r5`, which `Macsecurityrule.load_rules` renames on load. No alias is defined, so the field is serialized as `nist_800_53r5`.
- **`nist_800_171r3`** — NIST SP 800-171 Rev. 3 control identifiers. Rule YAML files use the key `800-171r3`, renamed on load in the same way; serialized as `nist_800_171r3`.


#### Constructor

##### __init__

```python
__init__(**data: Any) -> None
```

Construct from kwargs and sort all reference lists.


### DisaReferences

```python
class DisaReferences(BaseModelWithAccessors)
```

DISA reference identifiers for a rule.

Each list is sorted in ascending order on construction.

**Attributes**

- **`cci`** — CCI (Control Correlation Identifier) identifiers.
- **`srg`** — Security Requirements Guide identifiers.
- **`disa_stig`** — DISA STIG rule identifiers.
- **`cmmc`** — CMMC practice identifiers.
- **`sfr`** — Security Functional Requirement identifiers.


#### Constructor

##### __init__

```python
__init__(**data: Any) -> None
```

Construct from kwargs and sort all reference lists.


### CisReferences

```python
class CisReferences(BaseModelWithAccessors)
```

CIS reference identifiers for a rule.

Each list is sorted in ascending order on construction.

**Attributes**

- **`benchmark`** — CIS Benchmark recommendation identifiers (e.g. `["1.2.3"]`).
- **`controls_v8`** — CIS Controls v8 mappings.


#### Constructor

##### __init__

```python
__init__(**data: Any) -> None
```

Construct from kwargs and sort all reference lists.


### bsiReferences

```python
class bsiReferences(BaseModelWithAccessors)
```

BSI (Bundesamt für Sicherheit in der Informationstechnik) references.

**Attributes**

- **`indigo`** — BSI Indigo profile identifiers, sorted in ascending order on construction.


#### Constructor

##### __init__

```python
__init__(**data: Any) -> None
```

Construct from kwargs and sort the reference list.


### bzkReferences

```python
class bzkReferences(BaseModelWithAccessors)
```

BZK (Ministerie van Binnenlandse Zaken en Koninkrijksrelaties) references.

**Attributes**

- **`bio`** — BIO identifiers, sorted in ascending order on construction.


#### Constructor

##### __init__

```python
__init__(**data: Any) -> None
```

Construct from kwargs, coerce items to str, and sort the reference list.

BIO identifiers such as `8.27` are parsed as floats by the YAML
loader; they are coerced to strings here before Pydantic validates.


### hhsReferences

```python
class hhsReferences(BaseModelWithAccessors)
```

HHS reference identifiers for a rule.

**Attributes**

- **`hicp`** — HICP identifiers, sorted in ascending order on construction.


#### Constructor

##### __init__

```python
__init__(**data: Any) -> None
```

Construct from kwargs and sort the reference list.


### customReferences

```python
class customReferences(BaseModelWithAccessors)
```

Open-ended custom reference container.

Holds project- or deployment-specific reference identifiers that
don't fit the other reference namespaces. Permits arbitrary extra
fields (`extra="allow"`) so unknown reference types pass through
unchanged.

**Attributes**

- **`references`** — Free-form reference entries, sorted in ascending order on construction.


#### Constructor

##### __init__

```python
__init__(**data: Any) -> None
```

Construct from kwargs and sort the reference list.


### References

```python
class References(BaseModelWithAccessors)
```

Container for all reference namespaces attached to a rule.

`nist` is required (every rule has at least a NIST mapping); the rest
are optional. Extra fields are allowed so additional reference namespaces
can be loaded without code changes.

**Attributes**

- **`nist`** — NIST identifiers (CCE, 800-53r5, 800-171r3).
- **`disa`** — DISA identifiers, if applicable.
- **`cis`** — CIS identifiers, if applicable.
- **`bsi`** — BSI identifiers, if applicable.
- **`bzk`** — BZK identifiers, if applicable.
- **`hhs`** — HHS (HICP) identifiers, if applicable.
- **`custom_refs`** — Project-specific custom references, if any.


#### Methods

##### get_ref

```python
get_ref(
    key: str,
    *,
    default: Any=_SENTINEL,
    case_insensitive: bool=True,
    search_order: Iterable[str]=('nist', 'disa', 'cis', 'bsi', 'bzk'),
) -> Any
```

Look up a reference value by namespace-qualified or bare key.

Two lookup styles are supported:

- **Namespaced**: `"nist.cce"` reads the named field from a
  specific submodel and returns the value as stored (`None`
  when the field is unset).
- **Unqualified**: `"cce"` scans submodels in `search_order`
  and returns the first match (values are coerced to
  `list[str]`; an unset field gives `[]`).

Three legacy keys are translated when `key` is exactly one of
them (case-sensitive, with no namespace prefix):
`"800-53r5"` → `"nist_800_53r5"`,
`"800-171r3"` → `"nist_800_171r3"`,
`"cis"` → `"benchmark"`.

**Args**

- **`key`** — Field name to look up, optionally namespace-prefixed with `"."`.
- **`default`** — If supplied, returned when the key is missing instead of raising. Pass any value (including `None`) to opt in. A field that exists on a present submodel but is unset is not missing, so `default` is not returned for it.
- **`case_insensitive`** — If true (the default), field names are compared in lowercase.
- **`search_order`** — Submodel attribute names to scan in order for unqualified keys. The default scans `nist`, `disa`, `cis`, `bsi`, and `bzk` only; `hhs` and `custom_refs` are scanned only when listed here.

**Returns**

- The matched reference value. For unqualified lookups the value is coerced to `list[str]`.

**Raises**

- **`KeyError`** — If the key is not found and no `default` was given.

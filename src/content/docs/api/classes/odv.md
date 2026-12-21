---
title: mscp.classes.odv
description: "Organization Defined Value (ODV) models for macOS security rules."
sidebar:
  order: 1
  label: odv
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/classes/</span><strong>odv.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/classes/odv.py">View on GitHub</a></div>

Organization Defined Value (ODV) models for macOS security rules.

Defines `OdvHint` and `OdvValidation`, which describe the hint metadata
attached to a rule's `odv` block.  These models are used for validation
only — the `odv` field on `Macsecurityrule` remains a plain dict to
preserve dict-style access patterns used throughout the codebase.


## Classes

### OdvValidation

```python
class OdvValidation(BaseModelWithAccessors)
```

Constraints used to validate a user-supplied ODV value.

All fields are optional; only the constraints relevant to the rule's
`datatype` need to be present.

**Attributes**

- **`min`** — Minimum acceptable numeric value.
- **`max`** — Maximum acceptable numeric value.
- **`regex`** — Regular expression the value must match.
- **`enumValues`** — Discrete set of acceptable string values.


### OdvHint

```python
class OdvHint(BaseModelWithAccessors)
```

Metadata that describes an ODV and guides user input.

**Attributes**

- **`datatype`** — The expected data type for the ODV value (e.g. `"number"`, `"string"`, `"enum"`, `"regex"`).
- **`description`** — Human-readable description of the value and its purpose, shown during interactive tailoring.
- **`validation`** — Optional constraints used to validate the supplied value before it is accepted.

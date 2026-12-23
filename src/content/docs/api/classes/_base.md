---
title: mscp.classes._base
description: "Shared Pydantic base class with dict-style accessors."
sidebar:
  order: 1
  label: _base
tableOfContents:
  maxHeadingLevel: 5
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/classes/</span><strong>_base.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/classes/_base.py">View on GitHub</a></div>

Shared Pydantic base class with dict-style accessors.

A single definition consumed by the rule models (`macsecurityrule`,
`mobileconfig`, `references`, `enforcement_info`, and `odv`) to avoid
duplication and keep behavior consistent.


## Re-exports (`__all__`)

`BaseModelWithAccessors`

## Classes

### BaseModelWithAccessors

```python
class BaseModelWithAccessors(BaseModel)
```

Pydantic base class with dict-style accessors.

Adds `get` plus `__getitem__` / `__setitem__` so subclasses can be
treated either as Pydantic models or as plain dict-like objects.
Item access delegates to `getattr` / `setattr`, so any attribute
that exists on the instance (declared field or dynamic) is reachable.
Reading an unknown key raises `KeyError`. Writing a key that is not
a declared field is left to Pydantic, which raises `ValueError`
unless the model allows extra fields (`extra="allow"`) or the key
starts with an underscore; in those cases the value is stored.


#### Methods

##### get

```python
get(attr: str, default: Any=None) -> Any
```

Return the value of *attr*, or *default* if it is absent.

**Args**

- **`attr`** — Attribute name to read.
- **`default`** — Value returned when *attr* is absent. Defaults to `None`.

**Returns**

- The attribute value, or *default* if no such attribute exists.

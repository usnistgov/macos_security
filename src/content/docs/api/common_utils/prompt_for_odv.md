---
title: mscp.common_utils.prompt_for_odv
description: "Interactive prompt for Organization-Defined Values (ODVs)."
sidebar:
  order: 1
  label: prompt_for_odv
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/common_utils/</span><strong>prompt_for_odv.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/common_utils/prompt_for_odv.py">View on GitHub</a></div>

Interactive prompt for Organization-Defined Values (ODVs).

Used by `Macsecurityrule.odv_query` when tailoring a baseline. Reads an
`odv_hint` dict (datatype and validation rules), prompts
the user, validates the response against the rules, and re-prompts on
failure.


## Functions

### prompt_for_odv

```python
prompt_for_odv(
    prompt: str,
    odv_hint: Dict[str, Any],
    default: Optional[Any]=None,
) -> Any
```

Prompt the user for an 'organization defined value' (ODV) using a single hint dict
that defines datatype, description, and validation rules. Reprompts until valid.

**Args**

- **`prompt`** *(str)* — The prompt shown to the user.
- **`odv_hint`** *(dict)* — Hint metadata containing: - 'datatype' (str): one of 'number', 'string', 'enum', 'regex' (a missing or empty value is treated as 'string') - 'description' (str): guidance text; not read or shown by this function - 'validation' (dict): rule set keyed by datatype: * number: {'min': <int>, 'max': <int>} (both optional) * regex:  {'regex': <str>} (required for datatype='regex') * enum:   {'enumValues': [<str>, ...]} (required for datatype='enum') * string: {'regex': <str>} (optional; applied to raw input)
- **`default`** *(Any, optional)* — Value used when user hits Enter; will be validated. Converted to int for datatype='number', otherwise returned unchanged.

**Returns**

- **`Any`** — The validated value (coerced according to the datatype).

Behavior:
    - Values are first coerced according to 'datatype'.
    - Regex rules then apply to the raw text (if present).
    - Range/membership rules apply after coercion.
    - If default is provided, it is validated before being returned.
    - If 'validation' is missing or empty, no rules are checked, including
      the 'regex' and 'enumValues' rules marked as required above.
    - With an unsupported datatype, every typed value is rejected with the
      "must be a valid integer" message; only a default can be returned.

---
title: mscp.classes.mobileconfig
description: "Configuration profile (mobileconfig) model and XML rendering utilities."
sidebar:
  order: 1
  label: mobileconfig
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/classes/</span><strong>mobileconfig.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/classes/mobileconfig.py">View on GitHub</a></div>

Configuration profile (mobileconfig) model and XML rendering utilities.


## Classes

### Mobileconfigpayload

```python
class Mobileconfigpayload(BaseModelWithAccessors)
```

A single payload inside a configuration profile.

Configuration profiles ship one or more payloads (each identified by a
`PayloadType` such as `"com.apple.screensaver"`). This model holds
the payload type plus its content as a list of key-value dicts.

**Attributes**

- **`payload_type`** — The `PayloadType` value (e.g. `"com.apple.screensaver"`).
- **`payload_content`** — One or more dicts of preference settings to apply within the payload.


## Functions

### create_value_element

```python
create_value_element(value: Any) -> etree._Element
```

Create a plist XML element from a Python value.

Maps Python types to their plist XML equivalents:
`bool` → `<true>`/`<false>`, `int` → `<integer>`,
`float` → `<real>`, `str` → `<string>`,
`list` → `<array>` with each item converted recursively,
`dict` → `<dict>` rendered recursively.

**Args**

- **`value`** — The value to convert.

**Returns**

- The corresponding XML element.

**Raises**

- **`ValueError`** — If `value` is not one of the supported types.


### format_payload

```python
format_payload(
    payload_type: str,
    payload_content: list[dict] | dict,
    jinja_filter: bool=False,
) -> str
```

Render a single payload as XML, optionally wrapped for AsciiDoc.

Builds a `<Payload>` XML tree from `payload_content` (each dict
becomes a sequence of `<key>` / value-element pairs) and
pretty-prints it. Unless `jinja_filter` is set, the output is
wrapped in an AsciiDoc `[source,xml]` block delimited by `----`.

**Args**

- **`payload_type`** — The `PayloadType` value. Passed for symmetry with `Mobileconfigpayload`; the rendered XML always uses a `<Payload>` root regardless of this value.
- **`payload_content`** — The payload's content section. Lists of dicts are unpacked into the root element; bare dicts are not currently rendered (use a single-element list instead).
- **`jinja_filter`** — If true, omit the AsciiDoc source-block wrappers and emit only the XML. Defaults to `False`.

**Returns**

- The rendered payload, ready to splice into generated guidance.


### mobileconfig_info_to_xml

```python
mobileconfig_info_to_xml(mobileconfig_info: list[dict[str, Any]]) -> str
```

Render a list of payloads as raw XML.

Convenience wrapper around `format_payload` with `jinja_filter=True`
so callers (typically Jinja templates) get XML without the AsciiDoc
source-block delimiters.

**Args**

- **`mobileconfig_info`** — Payload dicts with at least `payload_type` and `payload_content` keys (matches `Mobileconfigpayload.model_dump()`).

**Returns**

- Concatenated XML for every payload, or the empty string if `mobileconfig_info` is empty.

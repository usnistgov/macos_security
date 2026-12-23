---
title: mscp.common_utils.customization
description: "Loader for per-rule customization YAML overrides."
sidebar:
  order: 1
  label: customization
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/common_utils/</span><strong>customization.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/common_utils/customization.py">View on GitHub</a></div>

Loader for per-rule customization YAML overrides.

Customization files live in the custom rules directory
(`config["custom"]["rules_dir"]`) and only contain the keys the user
wants to override. `collect_overrides` walks a
directory tree, gathers them, and returns a flat
`rule_id → override_dict` mapping consumed by `Macsecurityrule.load_rules`.


## Functions

### collect_overrides

```python
collect_overrides(override_location: Path) -> dict[str, Any]
```

Collects all custom override yaml files from the provided overrides location.
Files that fail to load are logged and skipped; no exception is raised.

**Args**

- **`override_location`** *(Path)* — The path to the folder containing the overrides to process.

**Returns**

- dict[str, Any]: Dictionary of discovered custom overrides data.

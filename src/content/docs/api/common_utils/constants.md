---
title: mscp.common_utils.constants
description: "Top-level string, platform-list, and platform-map constants used across mSCP."
sidebar:
  order: 1
  label: constants
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/common_utils/</span><strong>constants.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/common_utils/constants.py">View on GitHub</a></div>

Top-level string, platform-list, and platform-map constants used across mSCP.


## Constants

### SCHEMA_PATH

```python
SCHEMA_PATH = 'schema/mscp_rule.json'
```

Repo-relative path to the rule JSON Schema used by `validate_yaml_file`.

### APPLE_OS

```python
APPLE_OS = ['macos', 'ios', 'visionos']
```

Apple platforms mSCP targets.

### NIX_OS

```python
NIX_OS = ['macos', 'ubuntu', 'redhat']
```

Platforms whose tooling expects POSIX-style commands.

### PLATFORM_MAP

```python
PLATFORM_MAP = {
    'macos': 'macOS',
    'ios': 'iOS',
    'visionos': 'visionOS',
    'ubuntu': 'Ubuntu',
    'redhat': 'Red Hat',
}
```

Platform map for identifiers

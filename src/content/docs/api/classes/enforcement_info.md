---
title: mscp.classes.enforcement_info
description: "Enforcement models for a rule's check, fix, and default state."
sidebar:
  order: 1
  label: enforcement_info
tableOfContents:
  maxHeadingLevel: 5
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/classes/</span><strong>enforcement_info.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/classes/enforcement_info.py">View on GitHub</a></div>

Enforcement models for a rule's check, fix, and default state.

Defines `EnforcementInfo` and the models it is built from: `ShellCheck`
and its expected `ResultDef`, `ShellFix`, and `DefaultStateShell`. Together
they describe the shell commands used to audit a setting, remediate it,
and restore it to its default.


## Constants

### ODV

```python
ODV = Literal['$ODV']
```

## Classes

### ResultDef

```python
class ResultDef(BaseModelWithAccessors)
```

Expected result definition for a shell-based compliance check.

Holds the anticipated output value or exit code of a check command in
one of its typed fields.  Only one field should be populated at a
time; the others remain `None`.

**Attributes**

- **`string`** — Expected string output of the check command.
- **`integer`** — Expected integer output, or `"$ODV"` for an ODV placeholder.
- **`boolean`** — Expected boolean output of the check command.
- **`exit_code`** — Expected exit code of the check command.


### ShellCheck

```python
class ShellCheck(BaseModelWithAccessors)
```

Shell command configuration for evaluating a rule's compliance state.

Encapsulates the command(s) used to audit whether a macOS configuration
setting is in the desired state.

**Attributes**

- **`shell`** — Shell command(s) to evaluate the state of a configuration.
- **`result`** — Expected result indicating a passing/compliant state.
- **`additional_info`** — Human-readable notes supplementing the check command.


#### Methods

##### validate_shell_or_additional_info

```python
validate_shell_or_additional_info() -> 'ShellCheck'
```

*Decorators:* `@model_validator(mode='after')`

Require a check command or a note, and a result for any command.

**Returns**

- **`ShellCheck`** — The validated model.

**Raises**

- **`ValueError`** — If both `shell` and `additional_info` are empty, or if `shell` is set without a `result`.


### ShellFix

```python
class ShellFix(BaseModelWithAccessors)
```

Shell command configuration for remediating a failing compliance check.

Holds the command(s) used to bring a non-compliant configuration setting
into the desired state.

**Attributes**

- **`shell`** — Shell command(s) to fix the configuration if the check fails.
- **`additional_info`** — Human-readable notes supplementing the fix command.


#### Methods

##### validate_shell_or_additional_info

```python
validate_shell_or_additional_info() -> 'ShellFix'
```

*Decorators:* `@model_validator(mode='after')`

Require a fix command or a note.

**Returns**

- **`ShellFix`** — The validated model.

**Raises**

- **`ValueError`** — If both `shell` and `additional_info` are empty.


### DefaultStateShell

```python
class DefaultStateShell(BaseModelWithAccessors)
```

Shell command configuration for restoring a setting to its factory default.

Used to document how to undo a rule's enforcement and return the system
to the out-of-box macOS state.

**Attributes**

- **`shell`** — Shell command(s) to restore the system to factory default state.
- **`note`** — Human-readable notes supplementing the default-state command.


#### Methods

##### validate_shell_or_note

```python
validate_shell_or_note() -> 'DefaultStateShell'
```

*Decorators:* `@model_validator(mode='after')`

Require a default-state command or a note.

**Returns**

- **`DefaultStateShell`** — The validated model.

**Raises**

- **`ValueError`** — If both `shell` and `note` are empty.


### EnforcementInfo

```python
class EnforcementInfo(BaseModelWithAccessors)
```

Enforcement details for a macOS security rule.

Aggregates the check, fix, and default-state shell commands that together
describe how to audit, remediate, and revert a security configuration.
Unknown fields are rejected (`extra="forbid"`).

**Attributes**

- **`check`** — Shell-based audit command and expected result for the rule.
- **`fix`** — Shell-based remediation command applied when the check fails.
- **`default_state`** — Shell-based command to restore the system to its factory default configuration for this setting.

---
title: mSCP 2.0 API Reference
description: "mSCP — macOS Security Compliance Project."
sidebar:
  order: 0
  label: Overview
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/</span><strong>__init__.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/__init__.py">View on GitHub</a></div>

mSCP — macOS Security Compliance Project.

Top-level package for the mSCP toolchain. Re-exports the domain models
(`Baseline`, `Macsecurityrule`, `Payload`, `LoguruFormatter`,
`RuleLibrary`), the command-line entry point `parse_cli`, the generator
entry points (`baseline`, `guidance`, `mapping`, `translation`), and the
file / config helpers used throughout the codebase.

The package's `loguru` logger is disabled by default; callers that want
mSCP log output should enable it (typically via `set_logger`).


## Modules

| Module | Description |
| --- | --- |
| [`classes`](classes/) | Domain models for mSCP. |
| [`common_utils`](common_utils/) | Shared cross-cutting helpers used throughout mSCP. |

## Re-exports (`__all__`)

| Name | Defined in | Description |
| --- | --- | --- |
| [`Baseline`](classes/baseline/#baseline) | `classes.baseline` | An mSCP baseline document. |
| [`Macsecurityrule`](classes/macsecurityrule/#macsecurityrule) | `classes.macsecurityrule` | A macOS security rule. |
| [`LoguruFormatter`](classes/loguruformatter/#loguruformatter) | `classes.loguruformatter` | Format `loguru` records with a self-widening location column. |
| [`Payload`](classes/payload/#payload) | `classes.payload` | A macOS configuration profile payload. |
| [`RuleLibrary`](classes/rule_library/#rulelibrary) | `classes.rule_library` | An ordered, indexed collection of `Macsecurityrule` objects. |
| [`config`](common_utils/config/) | `common_utils.config` |  |
| [`append_text`](common_utils/file_handling/#append_text) | `common_utils.file_handling` | Append text to a file, creating the file if it does not exist. |
| [`create_csv`](common_utils/file_handling/#create_csv) | `common_utils.file_handling` | Creates a CSV file at the specified file path with the given data. |
| [`create_plist`](common_utils/file_handling/#create_plist) | `common_utils.file_handling` | Creates a plist file at the specified file path with the given data. |
| [`create_yaml`](common_utils/file_handling/#create_yaml) | `common_utils.file_handling` | Create YAML file. |
| [`make_dir`](common_utils/file_handling/#make_dir) | `common_utils.file_handling` | Creates a directory at the specified folder path if it does not already exist. |
| [`open_csv`](common_utils/file_handling/#open_csv) | `common_utils.file_handling` | Return a dict mapping column header -> list of column values for any number of columns. |
| [`open_file`](common_utils/file_handling/#open_file) | `common_utils.file_handling` | Attempts to open a file and read its contents with error checking and logging. |
| [`open_plist`](common_utils/file_handling/#open_plist) | `common_utils.file_handling` | Attempts to open a plist file and read its contents with error checking and logging. |
| [`open_yaml`](common_utils/file_handling/#open_yaml) | `common_utils.file_handling` | Attempts to open a yaml file and read its contents with error checking and logging. |
| [`remove_dir`](common_utils/file_handling/#remove_dir) | `common_utils.file_handling` | Remove a directory and all its contents. |
| [`remove_dir_contents`](common_utils/file_handling/#remove_dir_contents) | `common_utils.file_handling` | Remove the contents of a directory without removing the directory itself. |
| [`remove_file`](common_utils/file_handling/#remove_file) | `common_utils.file_handling` | Remove the specified file if it exists. |
| [`run_command`](common_utils/run_command/#run_command) | `common_utils.run_command` | Run a shell command and return `(stdout, error)`. |
| [`baseline`](https://github.com/usnistgov/macos_security/blob/main/src/mscp/generate/baseline.py) | `generate.baseline` | Baseline YAML generation for the macOS Security Compliance Project. |
| [`guidance`](https://github.com/usnistgov/macos_security/blob/main/src/mscp/generate/guidance.py) | `generate.guidance` | Main guidance document orchestration for the macOS Security Compliance Project. |
| [`mapping`](https://github.com/usnistgov/macos_security/blob/main/src/mscp/generate/mapping.py) | `generate.mapping` | Control-framework mapping and custom baseline generation for mSCP. |
| [`parse_cli`](https://github.com/usnistgov/macos_security/blob/main/src/mscp/cli.py) | `cli` | Build the mSCP argument parser, parse `sys.argv`, and dispatch. |
| [`validate_yaml_file`](common_utils/validate_rules/#validate_yaml_file) | `common_utils.validate_rules` | Validate every rule YAML against `schema/mscp_rule.json`. |
| [`set_logger`](common_utils/logging_config/#set_logger) | `common_utils.logging_config` | Configure the global `loguru` logger and return it. |
| [`translation`](https://github.com/usnistgov/macos_security/blob/main/src/mscp/generate/translation.py) | `generate.translation` | Localization template and compiled message-object generation for mSCP. |

---
title: mscp.common_utils
description: "Shared cross-cutting helpers used throughout mSCP."
sidebar:
  order: 0
  label: Overview
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/common_utils/</span><strong>__init__.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/common_utils/__init__.py">View on GitHub</a></div>

Shared cross-cutting helpers used throughout mSCP.

Re-exports the loguru logger (`logger`) and its setup function
(`set_logger`), file I/O helpers (`open_file`, `open_yaml`,
`open_plist`, `open_csv`, `open_text`, `create_file`, `create_yaml`,
`create_json`, `create_plist`, `create_csv`, `create_text`,
`append_text`, `make_dir`, `remove_file`, `remove_dir`,
`remove_dir_contents`), the configuration dict and its helpers
(`config`, `CONFIG_PATH`, `set_custom_dir`, `ensure_custom_dirs`,
`search_paths`), shared constants (`SCHEMA_PATH`, `APPLE_OS`, `NIX_OS`,
`PLATFORM_MAP`), the customization loader (`collect_overrides`),
input validation utilities (`sanitize_input`, `prompt_for_odv`,
`validate_yaml_file`, `validate_rule_folder_structure`), localization
helpers (`get_supported_languages`), version metadata accessors
(`get_version_data`, `get_mscp_data`, `mscp_data`), the shell-command
runner (`run_command`), and the spinner decorator
(`conditional_inject_spinner`).


## Modules

| Module | Description |
| --- | --- |
| [`config`](config/) | Project configuration loader. |
| [`constants`](constants/) | Top-level string, platform-list, and platform-map constants used across mSCP. |
| [`customization`](customization/) | Loader for per-rule customization YAML overrides. |
| [`file_handling`](file_handling/) | File and directory helpers shared across mSCP. |
| [`localization`](localization/) | Localisation glue for `gettext` and YAML. |
| [`logger_instance`](logger_instance/) | Singleton `loguru` logger used throughout mSCP. |
| [`logging_config`](logging_config/) | `loguru` configuration for the mSCP CLI. |
| [`mscp_data`](mscp_data/) | Loader for the mSCP project metadata file. |
| [`prompt_for_odv`](prompt_for_odv/) | Interactive prompt for Organization-Defined Values (ODVs). |
| [`run_command`](run_command/) | Logged subprocess wrapper used across mSCP. |
| [`sanitize_input`](sanitize_input/) | Validated `input()` wrapper used for interactive CLI prompts. |
| [`spinner_utils`](spinner_utils/) | Verbosity-aware wrapper around `yaspin`'s `inject_spinner`. |
| [`validate_rules`](validate_rules/) | Schema and folder-structure validators for rule YAML files. |
| [`version_data`](version_data/) | Lookup helper for per-OS / per-version metadata. |

## Re-exports (`__all__`)

| Name | Defined in | Description |
| --- | --- | --- |
| [`append_text`](file_handling/#append_text) | `common_utils.file_handling` | Append text to a file, creating the file if it does not exist. |
| [`create_csv`](file_handling/#create_csv) | `common_utils.file_handling` | Creates a CSV file at the specified file path with the given data. |
| [`create_file`](file_handling/#create_file) | `common_utils.file_handling` | Attempts to create a file with error checking and logging. |
| [`create_json`](file_handling/#create_json) | `common_utils.file_handling` | Creates a JSON file at the specified file path with the given data. |
| [`create_plist`](file_handling/#create_plist) | `common_utils.file_handling` | Creates a plist file at the specified file path with the given data. |
| [`create_text`](file_handling/#create_text) | `common_utils.file_handling` | Write the supplied data to a file. |
| [`create_yaml`](file_handling/#create_yaml) | `common_utils.file_handling` | Create YAML file. |
| [`make_dir`](file_handling/#make_dir) | `common_utils.file_handling` | Creates a directory at the specified folder path if it does not already exist. |
| [`open_csv`](file_handling/#open_csv) | `common_utils.file_handling` | Return a dict mapping column header -> list of column values for any number of columns. |
| [`open_file`](file_handling/#open_file) | `common_utils.file_handling` | Attempts to open a file and read its contents with error checking and logging. |
| [`open_plist`](file_handling/#open_plist) | `common_utils.file_handling` | Attempts to open a plist file and read its contents with error checking and logging. |
| [`open_text`](file_handling/#open_text) | `common_utils.file_handling` | Attempts to open a text file and read it's contents with error checking and logging |
| [`open_yaml`](file_handling/#open_yaml) | `common_utils.file_handling` | Attempts to open a yaml file and read its contents with error checking and logging. |
| [`remove_dir`](file_handling/#remove_dir) | `common_utils.file_handling` | Remove a directory and all its contents. |
| [`remove_dir_contents`](file_handling/#remove_dir_contents) | `common_utils.file_handling` | Remove the contents of a directory without removing the directory itself. |
| [`remove_file`](file_handling/#remove_file) | `common_utils.file_handling` | Remove the specified file if it exists. |
| [`run_command`](run_command/#run_command) | `common_utils.run_command` | Run a shell command and return `(stdout, error)`. |
| [`sanitize_input`](sanitize_input/#sanitize_input) | `common_utils.sanitize_input` | Prompts the user for input, casts it to the specified type, validates it, and returns the validated input. |
| [`prompt_for_odv`](prompt_for_odv/#prompt_for_odv) | `common_utils.prompt_for_odv` | Prompt the user for an 'organization defined value' (ODV) using a single hint dict that defines datatype, description, and validation rules. |
| [`get_version_data`](version_data/#get_version_data) | `common_utils.version_data` | Return the metadata entry for an OS / version pair. |
| [`mscp_data`](mscp_data/) | `common_utils.mscp_data` |  |
| [`get_mscp_data`](mscp_data/#get_mscp_data) | `common_utils.mscp_data` | Read and return the project metadata dict from disk. |
| [`set_logger`](logging_config/#set_logger) | `common_utils.logging_config` | Configure the global `loguru` logger and return it. |
| [`config`](config/) | `common_utils.config` |  |
| [`set_custom_dir`](config/#set_custom_dir) | `common_utils.config` | Rebase every `config["custom"][...]` entry onto a new directory. |
| [`ensure_custom_dirs`](config/#ensure_custom_dirs) | `common_utils.config` | Create the custom directory tree on disk if it isn't already there. |
| [`search_paths`](config/#search_paths) | `common_utils.config` | Return an ordered list of directories for *dir_key*, custom first. |
| [`CONFIG_PATH`](config/#config_path) | `common_utils.config` |  |
| [`SCHEMA_PATH`](constants/#schema_path) | `common_utils.constants` | Repo-relative path to the rule JSON Schema used by `validate_yaml_file`. |
| [`APPLE_OS`](constants/#apple_os) | `common_utils.constants` | Apple platforms mSCP targets. |
| [`NIX_OS`](constants/#nix_os) | `common_utils.constants` | Platforms whose tooling expects POSIX-style commands. |
| [`PLATFORM_MAP`](constants/#platform_map) | `common_utils.constants` | Platform map for identifiers |
| [`validate_yaml_file`](validate_rules/#validate_yaml_file) | `common_utils.validate_rules` | Validate every rule YAML against `schema/mscp_rule.json`. |
| [`logger`](logger_instance/) | `common_utils.logger_instance` |  |
| [`get_supported_languages`](localization/#get_supported_languages) | `common_utils.localization` | Retrieve supported languages. |
| [`collect_overrides`](customization/#collect_overrides) | `common_utils.customization` | Collects all custom override yaml files from the provided overrides location. |
| [`validate_rule_folder_structure`](validate_rules/#validate_rule_folder_structure) | `common_utils.validate_rules` | Argparse 'type' validator: - Ensures PATH exists and is a directory. |
| [`conditional_inject_spinner`](spinner_utils/#conditional_inject_spinner) | `common_utils.spinner_utils` | Decorator factory that injects a `yaspin` spinner only when quiet. |

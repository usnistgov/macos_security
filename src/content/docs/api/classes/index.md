---
title: mscp.classes
description: "Domain models for mSCP."
sidebar:
  order: 0
  label: Overview
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/classes/</span><strong>__init__.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/classes/__init__.py">View on GitHub</a></div>

Domain models for mSCP.

Re-exports the public model classes and helpers used throughout mSCP:

- `Baseline`, `Profile`, `Author` — baseline document, its sections, and
  its authors.
- `LegacyBaseline`, `LegacyProfile` — parser and migrator for pre-2.0
  baseline files and its profile sections.
- `Macsecurityrule`, `Sectionmap` — security rule model and its section
  enumeration.
- `resolve_enforcement_info` — function that resolves a rule's
  enforcement info for one OS version.
- `Payload` — configuration profile payload model.
- `RuleLibrary` — ordered, indexed collection of `Macsecurityrule` objects.


## Modules

| Module | Description |
| --- | --- |
| [`baseline`](baseline/) | Baseline document model. |
| [`enforcement_info`](enforcement_info/) | Enforcement models for a rule's check, fix, and default state. |
| [`legacy_baseline`](legacy_baseline/) | Legacy baseline format support and migration to the current format. |
| [`loguruformatter`](loguruformatter/) | Custom log formatting for `loguru`. |
| [`macsecurityrule`](macsecurityrule/) | macOS security rule model. |
| [`mobileconfig`](mobileconfig/) | Configuration profile (mobileconfig) model and XML rendering utilities. |
| [`odv`](odv/) | Organization Defined Value (ODV) models for macOS security rules. |
| [`payload`](payload/) | Configuration profile payload model. |
| [`references`](references/) | Reference models for macOS security rules. |
| [`rule_library`](rule_library/) | Collection class for Macsecurityrule objects. |

## Re-exports (`__all__`)

| Name | Defined in | Description |
| --- | --- | --- |
| [`Baseline`](baseline/#baseline) | `classes.baseline` | An mSCP baseline document. |
| [`LegacyBaseline`](legacy_baseline/#legacybaseline) | `classes.legacy_baseline` | Parser and migrator for pre-2.0 mSCP baseline YAML files. |
| [`LegacyProfile`](legacy_baseline/#legacyprofile) | `classes.legacy_baseline` | A profile section as stored in the legacy format. |
| [`Macsecurityrule`](macsecurityrule/#macsecurityrule) | `classes.macsecurityrule` | A macOS security rule. |
| [`Payload`](payload/#payload) | `classes.payload` | A macOS configuration profile payload. |
| [`Author`](baseline/#author) | `classes.baseline` | One author or owning organization of a baseline. |
| [`Profile`](baseline/#profile) | `classes.baseline` | A named section of a baseline grouping related rules. |
| [`RuleLibrary`](rule_library/#rulelibrary) | `classes.rule_library` | An ordered, indexed collection of `Macsecurityrule` objects. |
| [`Sectionmap`](macsecurityrule/#sectionmap) | `classes.macsecurityrule` | Mapping from rule directory names to canonical section filenames. |
| [`resolve_enforcement_info`](macsecurityrule/#resolve_enforcement_info) | `classes.macsecurityrule` | Resolve the enforcement_info that applies to a specific OS version. |

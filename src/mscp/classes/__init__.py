# classes/__init__.py
"""Domain models for mSCP.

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
"""

from .baseline import Author, Baseline, Profile
from .legacy_baseline import LegacyBaseline, LegacyProfile

# from .filehandler import FileHandler
from .macsecurityrule import Macsecurityrule, Sectionmap, resolve_enforcement_info
from .payload import Payload
from .rule_library import RuleLibrary

__all__ = [
    "Baseline",
    "LegacyBaseline",
    "LegacyProfile",
    "Macsecurityrule",
    "Payload",
    "Author",
    "Profile",
    "RuleLibrary",
    "Sectionmap",
    "resolve_enforcement_info",
]

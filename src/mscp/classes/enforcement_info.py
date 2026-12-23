"""Enforcement models for a rule's check, fix, and default state.

Defines `EnforcementInfo` and the models it is built from: `ShellCheck`
and its expected `ResultDef`, `ShellFix`, and `DefaultStateShell`. Together
they describe the shell commands used to audit a setting, remediate it,
and restore it to its default.
"""

from typing import Optional, Union, Literal
from pydantic import Field, ConfigDict, model_validator

from ._base import BaseModelWithAccessors

ODV = Literal["$ODV"]


class ResultDef(BaseModelWithAccessors):
    """Expected result definition for a shell-based compliance check.

    Holds the anticipated output value or exit code of a check command in
    one of its typed fields.  Only one field should be populated at a
    time; the others remain ``None``.

    Attributes:
        string: Expected string output of the check command.
        integer: Expected integer output, or ``"$ODV"`` for an ODV placeholder.
        boolean: Expected boolean output of the check command.
        exit_code: Expected exit code of the check command.
    """

    model_config = ConfigDict(extra="ignore")

    string: Optional[str] = None
    integer: Optional[Union[int, ODV]] = None
    boolean: Optional[bool] = None
    exit_code: Optional[int] = None


class ShellCheck(BaseModelWithAccessors):
    """Shell command configuration for evaluating a rule's compliance state.

    Encapsulates the command(s) used to audit whether a macOS configuration
    setting is in the desired state.

    Attributes:
        shell: Shell command(s) to evaluate the state of a configuration.
        result: Expected result indicating a passing/compliant state.
        additional_info: Human-readable notes supplementing the check command.
    """

    model_config = ConfigDict(extra="ignore")

    shell: str = Field(
        "", description="Shell command(s) to evaluate the state of a configuration."
    )
    result: Optional[ResultDef] = None
    additional_info: Optional[str] = ""

    @model_validator(mode="after")
    def validate_shell_or_additional_info(self) -> "ShellCheck":
        """Require a check command or a note, and a result for any command.

        Returns:
            ShellCheck: The validated model.

        Raises:
            ValueError: If both ``shell`` and ``additional_info`` are empty,
                or if ``shell`` is set without a ``result``.
        """
        if not self.shell and not self.additional_info:
            raise ValueError("either 'shell' or 'additional_info' must be provided")
        if self.shell and self.result is None:
            raise ValueError("'result' is required when 'shell' is provided")
        return self


class ShellFix(BaseModelWithAccessors):
    """Shell command configuration for remediating a failing compliance check.

    Holds the command(s) used to bring a non-compliant configuration setting
    into the desired state.

    Attributes:
        shell: Shell command(s) to fix the configuration if the check fails.
        additional_info: Human-readable notes supplementing the fix command.
    """

    model_config = ConfigDict(extra="ignore")

    shell: Optional[str] = Field(
        "",
        description="Shell command(s) to fix the configuration if the check command fails.",
    )
    additional_info: Optional[str] = ""

    @model_validator(mode="after")
    def validate_shell_or_additional_info(self) -> "ShellFix":
        """Require a fix command or a note.

        Returns:
            ShellFix: The validated model.

        Raises:
            ValueError: If both ``shell`` and ``additional_info`` are empty.
        """
        if not self.shell and not self.additional_info:
            raise ValueError("either 'shell' or 'additional_info' must be provided")
        return self


class DefaultStateShell(BaseModelWithAccessors):
    """Shell command configuration for restoring a setting to its factory default.

    Used to document how to undo a rule's enforcement and return the system
    to the out-of-box macOS state.

    Attributes:
        shell: Shell command(s) to restore the system to factory default state.
        note: Human-readable notes supplementing the default-state command.
    """

    model_config = ConfigDict(extra="ignore")

    shell: Optional[str] = Field(
        "",
        description="Shell command(s) to restore the system to a default factory state.",
    )
    note: Optional[str] = ""

    @model_validator(mode="after")
    def validate_shell_or_note(self) -> "DefaultStateShell":
        """Require a default-state command or a note.

        Returns:
            DefaultStateShell: The validated model.

        Raises:
            ValueError: If both ``shell`` and ``note`` are empty.
        """
        if not self.shell and not self.note:
            raise ValueError("either 'shell' or 'note' must be provided")
        return self


class EnforcementInfo(BaseModelWithAccessors):
    """Enforcement details for a macOS security rule.

    Aggregates the check, fix, and default-state shell commands that together
    describe how to audit, remediate, and revert a security configuration.
    Unknown fields are rejected (``extra="forbid"``).

    Attributes:
        check: Shell-based audit command and expected result for the rule.
        fix: Shell-based remediation command applied when the check fails.
        default_state: Shell-based command to restore the system to its
            factory default configuration for this setting.
    """

    model_config = ConfigDict(extra="forbid")

    check: Optional[ShellCheck] = None
    fix: Optional[ShellFix] = None
    default_state: Optional[DefaultStateShell] = None

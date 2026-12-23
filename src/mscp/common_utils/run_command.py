# mscp/common_utils/run_command.py
"""Logged subprocess wrapper used across mSCP.

`run_command` runs a shell command via `subprocess.run` after splitting
it with `shlex.split`, logs the invocation, and returns
``(stdout, error)`` tuples so callers don't have to catch
`CalledProcessError` or `OSError`.
"""

# Standard python modules
import shlex
import subprocess

# Local python modules
from .logger_instance import logger


def run_command(
    command: str, capture_output: bool = True, text: bool = True, check: bool = True
) -> tuple[str | None, str | None]:
    """Run a shell command and return ``(stdout, error)``.

    The command string is split with `shlex.split` (so simple quoting
    works but shell features like pipes do not). `CalledProcessError`
    and `OSError` from `subprocess.run` are caught and surfaced via the
    second tuple element instead of being raised; other exceptions
    propagate.

    Args:
        command (str): Shell command to execute.
        capture_output (bool): Forwarded to `subprocess.run`. When false,
            stdout / stderr go to the parent's streams, and ``text``
            must also be false (see Raises). Defaults to ``True``.
        text (bool): Forwarded to `subprocess.run`; when false the return
            tuple's first element is always ``None``. Defaults to
            ``True``.
        check (bool): Forwarded to `subprocess.run`. When true (default),
            non-zero exits become a `CalledProcessError` that this
            function turns into a non-`None` second tuple element.
            When false, a non-zero exit is treated as success.

    Returns:
        tuple[str | None, str | None]: ``(stdout, None)`` on success,
            with leading and trailing whitespace stripped from stdout;
            ``(None, error_message)`` on failure. With ``text=False`` the
            successful tuple is ``(None, None)``.

    Raises:
        ValueError: If `shlex.split` cannot parse `command` (for
            example an unbalanced quote).
        IndexError: If `command` is empty.
        AttributeError: If ``capture_output`` is false while ``text``
            is true, because no stdout was captured.
    """
    args = shlex.split(command)
    try:
        logger.info("Executing command: {}", command)

        result = subprocess.run(
            args, capture_output=capture_output, text=text, check=check
        )

        logger.success("Command executed successfully: {}", command)
        if text:
            logger.debug("Command output: {}", result.stdout.strip())

            return result.stdout.strip(), None
        else:
            return None, None

    except subprocess.CalledProcessError as e:
        logger.error(
            "Command '{}' failed with return code {}: {}",
            command,
            e.returncode,
            e.stderr,
        )

        return None, f"Command failed: {e.stderr}"

    except OSError as e:
        logger.error("OS error when running command: {}", command)
        logger.error("OS error when running command: {}, Error: {}", command, str(e))

        return None, f"OS error occurred: {str(e)}"

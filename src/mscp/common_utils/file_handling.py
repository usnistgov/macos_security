# mscp/common_utils/file_handling.py
"""File and directory helpers shared across mSCP.

Provides readers (`open_file` and the format-specific `open_*` functions)
and writers (`create_file` and the `create_*` functions) for YAML, CSV,
plist/mobileconfig, JSON, and plain text, dispatching on the file suffix.
Also includes helpers for creating, appending to, and removing files and
directories.
"""

# Standard python modules
import csv
import json
import plistlib
from pathlib import Path
from typing import Any, Iterable

# Additional python modules
import gettext
import yaml

# Local python modules
from .logger_instance import logger


ENCODING: str = "utf-8"

# Prefer the libyaml-backed C loader when available (roughly 10x faster than
# the pure-Python parser); fall back gracefully if PyYAML was built without it.
_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


class MyDumper(yaml.Dumper):
    """
    YAML dumper that indents list items under their parent key.

    PyYAML's default dumper writes block sequences flush with the parent
    key. This dumper always indents them, which matches the layout of the
    mSCP rule and baseline YAML files.
    """

    def increase_indent(self, flow=False, indentless=False):
        """
        Increases the indent level, always indenting block sequences.

        Args:
            flow (bool, optional): Whether the dumper is writing in flow style. Defaults to False.
            indentless (bool, optional): Ignored; block sequences are always indented. Defaults to False.
        """
        return super(MyDumper, self).increase_indent(flow, False)


def _str_presenter(dumper, data):
    """configures yaml for dumping multiline strings
    Ref: https://stackoverflow.com/questions/8640959/how-can-i-control-what-scalar-form-pyyaml-uses-for-my-data"""
    clean_data = data.replace(" \n", "\n")
    if clean_data.count("\n") > 0:  # check for multiline string
        return dumper.represent_scalar("tag:yaml.org,2002:str", clean_data, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", clean_data)


yaml.add_representer(str, _str_presenter)
yaml.representer.SafeRepresenter.add_representer(str, _str_presenter)


def open_file(file_path: Path, language: str = "en") -> Any:
    """
    Attempts to open a file and read its contents with error checking and logging.

    Args:
        file_path (Path): The path to the file to be opened.
        language (str, optional): Language code for localization (e.g., "de", "fr"). Only used for YAML files. Defaults to "en".

    Returns:
        Any: The content of the file if successful. YAML, CSV, plist/mobileconfig, and JSON files are parsed; any other file is returned as a str.

    Raises:
        FileNotFoundError: If the file does not exist.
        PermissionError: If there are insufficient permissions to access the file.
        IOError: If an I/O error occurs during file operations.
        Exception: For any other unexpected errors.
    """

    match file_path.suffix:
        case ".yaml" | ".yml":
            return open_yaml(file_path, language=language)
        case ".csv":
            return open_csv(file_path)
        case ".plist" | ".mobileconfig":
            return open_plist(file_path)
        case ".json":
            return open_json(file_path)
        case _:
            return open_text(file_path)


def open_text(file_path: Path) -> str:
    """
    Attempts to open a text file and read it's contents with error checking and logging

    Args:
        file_path (Path): The path to the file to be opened.

    Returns:
        str: The content of the file if successful.
    """

    try:
        logger.debug(f"Attempting to open text file: {file_path}")
        return file_path.read_text(encoding=ENCODING)

    except Exception as e:
        logger.error(
            f"An error occurred while opening the file: {file_path}. Error: {e}"
        )
        raise


def open_yaml(
    file_path: Path,
    language: str = None,
) -> dict[str, Any]:
    """
    Attempts to open a yaml file and read its contents with error checking and logging.
    Supports automatic gettext localization for specified yaml fields defined in
    the "fields_to_translate" list.

    Args:
        file_path (Path): The path to the file to be opened.
        language (str): Language code for localization (e.g., "de", "fr"). Must be provided; the default of None raises an error.

    Returns:
        dict[str, Any]: The content of the file if successful, or an empty dict if the file holds a list or a plain string instead of a mapping.

    Raises:
        AttributeError: If language is None.
        TypeError: If the file is empty, holds a single number, boolean, or null value, or holds a list that includes one of the "fields_to_translate" names.
        yaml.YAMLError: If the file is not valid YAML.
        Exception: For any other error, such as FileNotFoundError.
    """
    # set up localization for all yaml files
    domain: str = "messages"
    localedir: str = str(Path(__file__).parent.parent / "data" / "locales")

    t = gettext.translation(
        domain,
        localedir=localedir,
        languages=[language],
        fallback=True,
    )
    t.install()
    _ = t.gettext

    try:
        logger.debug("Attempting to open YAML: {}", file_path)

        fields_to_translate = ["name", "description", "title", "discussion"]

        data = yaml.load(file_path.read_text(encoding=ENCODING), Loader=_YAML_LOADER)

        for field in data:
            if field in fields_to_translate:
                data[field] = _(data[field])

        return data if isinstance(data, dict) else {}

    except (
        yaml.YAMLError,
        Exception,
    ) as e:
        logger.error(
            "An error occurred while opening the file: {}. Error: {}", file_path, e
        )
        raise


def _dedupe_headers(headers: Iterable[str]) -> list[str]:
    """
    Strip each header name and rename repeated names by appending '_2', '_3', ... to the later ones.
    A renamed header is not checked against the other headers, so 'A', 'A', 'A_2' becomes 'A', 'A_2', 'A_2'.
    """
    seen: dict[str, int] = {}
    unique: list[str] = []
    for h in headers:
        key = (h or "").strip()
        if key in seen:
            seen[key] += 1
            key = f"{key}_{seen[key]}"
        else:
            seen[key] = 1
        unique.append(key)
    return unique


def open_csv(file_path: Path, *, dedupe=True) -> dict[str, list[str]]:
    """
    Return a dict mapping column header -> list of column values for any number of columns.
    - The header row is also read as a data row, so the first value in every list is that column's header text from the file.
    - Empty/missing cells become "".
    - Whitespace around headers and values is stripped.
    - If `dedupe=True`, duplicate headers are renamed: 'Header', 'Header_2', ...
    - Columns whose headers are still identical after that share one key.

    Args:
        file_path (Path): The path to the CSV file to be opened.
        dedupe (bool, optional): If True, duplicate headers are renamed. Defaults to True.

    Returns:
        dict[str, list[str]]: A mapping of each column header to the list of values in that column, starting with the header text.

    Raises:
        ValueError: If the file is empty or its header row is empty.
    """
    with file_path.open("r", newline="", encoding="utf-8-sig") as f:
        # First pass: read headers
        peek = f.readline()
        if not peek:
            raise ValueError("CSV file is empty; no headers found.")
        f.seek(0)

        reader = csv.reader(f)
        raw_headers = next(reader, None)
        if not raw_headers:
            raise ValueError("CSV has no header row (first row is empty).")

        headers = [h.strip() for h in raw_headers]
        if dedupe:
            headers = _dedupe_headers(headers)

        # Prepare accumulator
        data: dict[str, list[str]] = {h: [] for h in headers}

        # Second pass as DictReader to align keys/values by header
        f.seek(0)
        dict_reader = csv.DictReader(f)
        # Replace DictReader.fieldnames with our processed headers to keep trimming/deduping
        dict_reader.fieldnames = headers  # type: ignore[attr-defined]

        for row in dict_reader:
            # DictReader will set missing cells to None; extras go under key None.
            for h in headers:
                val = row.get(h)
                data[h].append((val or "").strip())

            # If a row has more values than headers, DictReader stores them under key None
            # We ignore them, but you could capture them by uncommenting below:
            # extras = row.get(None)
            # if extras:
            #     data.setdefault("__EXTRA__", []).extend([v.strip() for v in extras])

    return data


def open_plist(file_path: Path) -> dict[str, dict[str, bool]] | None:
    """
    Attempts to open a plist file and read its contents with error checking and logging.

    This function uses the `plistlib` module to parse the contents of a plist file.
    It includes error handling for various exceptions such as invalid file format,
    file not found, permission issues, and other I/O errors. Errors are logged
    appropriately before being raised.

    Args:
        file_path (Path): The path to the plist file to be opened.

    Returns:
        dict[str, dict[str, bool]] | None: The parsed content of the plist file as a dictionary
        if successful.

    Raises:
        plistlib.InvalidFileException: If the file is not a valid plist.
        FileNotFoundError: If the file does not exist.
        PermissionError: If there are insufficient permissions to read the file.
        IOError: If an I/O error occurs while accessing the file.
        Exception: For any other unexpected errors.
    """

    try:
        logger.debug("Attempting to open plist: {}", file_path)

        with file_path.open("rb") as file:
            return plistlib.load(file)
    except plistlib.InvalidFileException as e:
        logger.error(
            "An error occurred while processing the file: {}. Error: {}", file_path, e
        )
        raise

    except Exception as e:
        logger.error(
            "An error occurred while opening the file: {}. Error: {}", file_path, e
        )
        raise


def open_json(file_path: Path) -> dict[str, Any]:
    """
    Opens a JSON file and returns its contents as a dictionary.

    Args:
        file_path (Path): The path to the JSON file to be opened.

    Returns:
        dict[str, Any]: The contents of the JSON file as a dictionary.

    Raises:
        FileNotFoundError: If the file does not exist.
        PermissionError: If there is insufficient permission to read the file.
        IOError: If an I/O error occurs while reading the file.
        Exception: For any other exceptions that may occur during file handling.

    Logs:
        Logs debug information when attempting to open the file.
        Logs an error message if an exception occurs during file handling.
    """

    try:
        logger.debug("Attempting to open JSON: {}", file_path)

        with file_path.open("r") as file:
            return json.load(file)

    except Exception as e:
        logger.error(
            "An error occurred while opening the file: {}. Error: {}", file_path, e
        )
        raise


def create_file(file_path: Path, data: Any, append: bool = False) -> None:
    """
    Attempts to create a file with error checking and logging.

    Args:
        file_path (Path): The path to the file to be created.
        data (Any): The data to write to the file. The expected type depends on the file suffix.
        append (bool, optional): Passed to the format-specific writer. Only plist and mobileconfig files use it; every other format overwrites the file. Defaults to False.

    Returns:
        None: The function writes directly to the file and does not return a value.

    Raises:
        FileNotFoundError: If the parent directory of the file does not exist.
        PermissionError: If there are insufficient permissions to access the file.
        IOError: If an I/O error occurs during file operations.
        Exception: For any other unexpected errors.
    """
    match file_path.suffix:
        case ".yaml" | ".yml":
            create_yaml(file_path, data, append)
        case ".csv":
            create_csv(file_path, data, append)
        case ".plist" | ".mobileconfig":
            create_plist(file_path, data, append)
        case ".json":
            create_json(file_path, data, append)
        case _:
            create_text(file_path, data, append)


def create_yaml(file_path: Path, data: dict[str, Any], append: bool = False) -> None:
    """
    Create YAML file.

    Args:
        file_path (Path): The path to the file that the data will be added to.
        data (dict): The data that will be added to the file. Keys are written in their existing order.
        append (bool, optional): Currently unused; the file is always overwritten. Defaults to False.

    Returns:
        None: The function writes directly to the file and does not return a value.
    """
    try:
        logger.debug("Attempting to create YAML: {}", file_path)

        if not file_path.exists():
            file_path.touch()

        file_path.write_text(
            yaml.dump(
                dict(data),
                default_flow_style=False,
                sort_keys=False,
                explicit_start=True,
                indent=2,
                allow_unicode=True,
                Dumper=MyDumper,
                width=float("inf"),
            ),
            encoding=ENCODING,
        )

        logger.success("Created YAML: {}", file_path)

    except yaml.YAMLError as e:
        logger.error(
            "An error occurred while processing the file: {}. Error: {}", file_path, e
        )
        raise

    except Exception as e:
        logger.error(
            "An error occurred while opening the file: {}. Error: {}", file_path, e
        )
        raise


def create_text(file_path: Path, data: str, append: bool = False) -> None:
    """
    Write the supplied data to a file.

    Args:
        file_path (Path): The path to the file to which data will be written.
        data (str): The data to write to the file.
        append (bool, optional): Currently unused; the file is always overwritten. Defaults to False.

    Returns:
        None: The function writes directly to the file and does not return a value.
    """
    try:
        file_path.write_text(data, encoding=ENCODING)
    except IOError as e:
        logger.error(
            "An error occurred while opening the file: {}. Error: {}", file_path, e
        )
        raise


def create_plist(file_path: Path, data: dict[str, Any], append: bool = False) -> None:
    """
    Creates a plist file at the specified file path with the given data.

    Args:
        file_path (Path): The path where the plist file will be created.
        data (dict[str, Any]): The data to be written to the plist file.
        append (bool, optional): If True and the file already exists, its contents are merged into `data` before writing. Existing values win when a key is in both, and `data` is modified in place. Defaults to False.

    Raises:
        Exception: If an error occurs while writing to the file, it logs the error and re-raises the exception.
    """
    # if append is set, attempt to open an existing file to retain the contents
    if append and file_path.exists():
        with file_path.open("rb") as file:
            existing_settings_dict = plistlib.load(file)
            data.update(existing_settings_dict)
    try:
        with file_path.open("wb") as file:
            plistlib.dump(data, file)
    except Exception as e:
        logger.error(
            "An error occurred while processing the file: {}. Error: {}", file_path, e
        )
        raise


def create_json(file_path: Path, data: dict[str, Any], append: bool = False) -> None:
    """
    Creates a JSON file at the specified file path with the given data.

    Args:
        file_path (Path): The path where the JSON file will be created.
        data (dict[str, Any]): The data to be written to the JSON file.
        append (bool, optional): Currently unused; the file is always overwritten. Defaults to False.

    Raises:
        Exception: If an error occurs while writing to the file, it logs the error and re-raises the exception.
    """
    try:
        file_path.write_text(json.dumps(data, indent=4))
    except Exception as e:
        logger.error(
            "An error occurred while processing the file: {}. Error: {}", file_path, e
        )
        raise


def create_csv(
    file_path: Path, data: list[dict[str, Any]], append: bool = False
) -> None:
    """
    Creates a CSV file at the specified file path with the given data.

    Args:
        file_path (Path): The path where the CSV file will be created.
        data (list[dict[str, Any]]): The data to be written to the CSV file.
        append (bool, optional): Currently unused; the file is always overwritten. Defaults to False.

    Raises:
        Exception: If an error occurs while writing to the file, it logs the error and re-raises the exception.
    """
    try:
        with file_path.open("w", newline="", encoding=ENCODING) as file:
            writer = csv.DictWriter(file, fieldnames=data[0].keys())
            writer.writeheader()
            writer.writerows(data)
    except Exception as e:
        logger.error(
            "An error occurred while processing the file: {}. Error: {}", file_path, e
        )
        raise


def make_dir(folder_path: Path) -> None:
    """
    Creates a directory at the specified folder path if it does not already exist.

    Args:
        folder_path (Path): The path of the folder to be created.

    Raises:
        OSError: If the directory creation fails.

    Logs:
        Success message if the directory is created successfully.
        Error message if the directory creation fails.
        Debug message with the error details if the directory creation fails.
    """
    if not folder_path.exists():
        try:
            folder_path.mkdir(parents=True)
            logger.success("Created folder: {}", folder_path)
        except OSError as e:
            logger.error("Creation of {} failed.", folder_path)
            logger.debug("Error message: {}", str(e))
            raise


def append_text(
    file_path: Path, text: str, encoding: str = ENCODING, errors=None, newline=None
) -> None:
    """
    Append text to a file, creating the file if it does not exist.

    Args:
        file_path (Path): The path to the file to which text will be appended.
        text (str): The text to append to the file. A newline is written after it.
        encoding (str, optional): The encoding used to write the text. Defaults to 'utf-8'.
        errors (str, optional): Specifies how encoding/decoding errors are handled. Defaults to None, which behaves like 'strict'.
        newline (str, optional): Specifies how newlines are handled. Defaults to None.

    Returns:
        None: The function writes directly to the file and does not return a value.
    """
    try:
        logger.debug(f"Appending to file: {file_path}")
        with file_path.open(
            mode="a", encoding=encoding, errors=errors, newline=newline
        ) as f:
            f.write(f"{text}\n")
            logger.success("Appended to file: {}", file_path)

    except Exception as e:
        logger.error(f"Error occurred: {e}")
        raise


def remove_dir(folder_path: Path) -> None:
    """
    Remove a directory and all its contents.

    This function removes the specified directory and all its files and subdirectories.
    It logs the process of removal and handles any errors that may occur.

    Args:
        folder_path (Path): The path to the directory to be removed.

    Raises:
        OSError: If an error occurs during the removal process.
    """
    if folder_path.exists():
        try:
            logger.debug("Removing folder: {}", folder_path)
            for root, dirs, files in folder_path.walk(top_down=False):
                for name in files:
                    (root / name).unlink()
                for name in dirs:
                    (root / name).rmdir()

            folder_path.rmdir()
            logger.success("Removed folder: {}", folder_path)

        except OSError as e:
            logger.error("Removal of {} failed.", folder_path)
            logger.debug("Error message: {}", str(e))
            raise


def remove_dir_contents(folder_path: Path) -> None:
    """
    Remove the contents of a directory without removing the directory itself.

    This function removes all files and subdirectories within the specified directory.
    It logs the process of removal and handles any errors that may occur.

    Args:
        folder_path (Path): The path to the directory whose contents will be removed.

    Raises:
        OSError: If an error occurs during the removal process.
    """
    if folder_path.exists():
        try:
            logger.debug("Removing contents of folder: {}", folder_path)
            for root, dirs, files in folder_path.walk(top_down=False):
                for name in files:
                    (root / name).unlink()
                for name in dirs:
                    (root / name).rmdir()

            logger.success("Removed contents of folder: {}", folder_path)

        except OSError as e:
            logger.error("Removal of {} failed.", folder_path)
            logger.debug("Error message: {}", str(e))
            raise


def remove_file(file_path: Path) -> None:
    """
    Remove the specified file if it exists.

    Args:
        file_path (Path): The path to the file to be removed.

    Raises:
        OSError: If an error occurs while removing the file.

    Logs:
        Success: When the file is successfully removed.
        Warning: If the file disappears between the existence check and the removal. Nothing is logged if the file is already missing when called.
        Error: If an error occurs while removing the file.
    """
    if file_path.exists():
        try:
            file_path.unlink()
            logger.success("Removed file: {}", file_path)

        except FileNotFoundError:
            logger.warning("File Name not found: {}", file_path)

        except OSError as e:
            logger.error(
                "An error occurred while removing the file: {}. Error: {}", file_path, e
            )
            raise

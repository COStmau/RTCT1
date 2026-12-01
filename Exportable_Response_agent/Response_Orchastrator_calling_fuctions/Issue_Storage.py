import json
import os
from datetime import datetime
from pathlib import Path

from Exportable_Response_agent.Logging_Config import response_logger


# Default local storage location
BASE_PATH = Path(__file__).resolve().parent.parent

DATA_DIRECTORY = Path(
    os.getenv(
        "RESPONSE_AGENT_DATA_DIR",
        str(BASE_PATH / "Data")
    )
)

ISSUE_FILE = DATA_DIRECTORY / "current_issues.json"


def serialize_datetime(obj):
    """
    Converts datetime objects into JSON-compatible objects.
    """

    if isinstance(obj, datetime):
        return {
            "__datetime__": obj.isoformat()
        }

    raise TypeError(
        f"Cannot serialize object of type {type(obj)}"
    )


def deserialize_datetime(obj):
    """
    Converts stored datetime objects back into Python
    datetime objects.
    """

    if set(obj) == {"__datetime__"}:
        return datetime.fromisoformat(obj["__datetime__"])

    return obj


def save_current_issues(issues):
    """
    Saves the current active issues to persistent storage.

    Returns:
        (True, None)  - Save successful
        (None, error) - Save failed
    """

    try:
        DATA_DIRECTORY.mkdir(
            parents=True,
            exist_ok=True
        )

        temporary_file = ISSUE_FILE.with_suffix(".tmp")

        # Write to temporary file first
        with open(temporary_file, "w", encoding="utf-8") as file:
            json.dump(
                issues,
                file,
                indent=4,
                default=serialize_datetime,
                allow_nan=False
            )

            file.flush()
            os.fsync(file.fileno())

        # Replace original file only after successful write
        os.replace(temporary_file, ISSUE_FILE)

        return True, None

    except Exception as e:
        response_logger.error(
            "Failed to save current issues: %s", e
        )

        return None, str(e)


def load_current_issues():
    """
    Loads previously saved active issues.

    Returns:
        (issues, None) - Load successful
        ({}, None)     - No saved issues exist
        (None, error)  - Load failed
    """

    try:
        # First startup
        if not ISSUE_FILE.exists():
            response_logger.info(
                "No saved issues found"
            )

            return {}, None

        with open(ISSUE_FILE, "r", encoding="utf-8") as file:
            issues = json.load(
                file,
                object_hook=deserialize_datetime
            )

        if not isinstance(issues, dict):
            return None, "Invalid saved issues format"

        response_logger.info(
            "Restored %s saved issues", len(issues)
        )

        return issues, None

    except Exception as e:
        response_logger.error(
            "Failed to load current issues: %s", e
        )

        return None, str(e)
"""Local SmartMail analysis service."""

from pathlib import Path

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parent.parent
PROJECT_ENV_FILE = PROJECT_ROOT / ".env"


def load_project_environment() -> None:
    """Load project configuration without overriding process environment."""
    load_dotenv(dotenv_path=PROJECT_ENV_FILE, override=False)


# The package initializes before its backend submodules, including database.py.
load_project_environment()

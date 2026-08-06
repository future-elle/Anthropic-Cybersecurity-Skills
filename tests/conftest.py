"""Shared pytest fixtures and a loader for the repository's standalone scripts.

Neither ``tools/`` nor ``skills/*/scripts/`` are importable packages: the file
names contain hyphens and the directories have no ``__init__.py``.  Tests load
them by path through :func:`load_script`, which executes the module in an
isolated namespace and caches the result for the session.
"""
import importlib.util
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent

_CACHE: dict = {}


def load_script(relative_path: str):
    """Import a repository script by path and return the module object."""
    if relative_path in _CACHE:
        return _CACHE[relative_path]

    path = REPO_ROOT / relative_path
    if not path.is_file():
        raise FileNotFoundError(f"script not found: {path}")

    module_name = "repo_script_" + relative_path.replace("/", "_").replace("-", "_").removesuffix(".py")
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    _CACHE[relative_path] = module
    return module


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def validator():
    """The repo-wide SKILL.md validator (``tools/validate-skill.py``)."""
    return load_script("tools/validate-skill.py")


@pytest.fixture(scope="session")
def pia_agent():
    """Privacy Impact Assessment engine module."""
    return load_script("skills/performing-privacy-impact-assessment/scripts/agent.py")


@pytest.fixture(scope="session")
def browser_isolation_agent():
    """Browser isolation policy engine module."""
    return load_script("skills/implementing-browser-isolation-for-zero-trust/scripts/agent.py")


@pytest.fixture(scope="session")
def iso27001_process():
    """ISO 27001 compliance manager module."""
    return load_script(
        "skills/implementing-iso-27001-information-security-management/scripts/process.py"
    )


@pytest.fixture
def skill_dir(tmp_path):
    """Factory creating a temporary skill directory with the given SKILL.md body."""

    def _make(content: str, name: str = "sample-skill") -> str:
        directory = tmp_path / name
        directory.mkdir()
        (directory / "SKILL.md").write_text(content, encoding="utf-8")
        return str(directory)

    return _make

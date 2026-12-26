"""Project configuration: everything system-specific lives in projects/<name>.toml."""
import tomllib
from dataclasses import dataclass
from pathlib import Path

PROJECTS = Path(__file__).resolve().parents[2] / "projects"


class FixbenchError(Exception):
    """An expected failure, shown to the user without a traceback."""


@dataclass(frozen=True)
class Project:
    name: str
    database: dict
    skip_rows: frozenset[str]
    rules: dict[str, dict[str, str]]  # table -> column -> action


def load(name: str, root: Path = PROJECTS) -> Project:
    path = root / f"{name}.toml"
    if not name.replace("-", "").replace("_", "").isalnum() or not path.is_file():
        raise FixbenchError(f"No project config named {name!r} in {root}")
    raw = tomllib.loads(path.read_text())
    rules = {t: dict(cols) for t, cols in raw["data"].get("mask", {}).items()}
    for table, cols in raw["data"].get("keep", {}).items():
        for col in cols:
            if col in rules.setdefault(table, {}):
                raise FixbenchError(f"{table}.{col} is listed under both keep and mask")
            rules[table][col] = "keep"
    return Project(name, raw["database"], frozenset(raw["data"].get("skip_rows", [])), rules)

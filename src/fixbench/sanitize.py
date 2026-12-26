"""Data-removal rules. Every text column needs one; a column without a rule blocks the copy."""
import hashlib
import json
import re

ACTIONS = {"keep", "null", "shape", "json_text", "hash", "path"}
SPOKEN_KEYS = {
    "word", "words", "text", "transcript", "transcription", "quote", "quotes", "answer",
    "name", "display_name", "full_name", "email", "topic", "title", "heard", "said",
}
_LETTER = re.compile(r"[^\W\d_]|@")  # @ too, so masked emails no longer look like emails
_DATE = re.compile(r"^\d{4}-\d\d-\d\d([T ][\d:.]+(Z|[+-]\d\d:?\d\d)?)?$")
_TOKEN = re.compile(r"(?<=/)[A-Za-z0-9_\-.]{20,}(?=/|$)")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]*\w")


def shape(text: str) -> str:
    """Hide the content but keep length, spacing and punctuation."""
    return re.sub(r"\d", "0", _LETTER.sub("x", text))


def _walk(node, key=""):
    if isinstance(node, dict):
        return {k: _walk(v, k) for k, v in node.items()}
    if isinstance(node, list):
        return [_walk(v, key) for v in node]
    if isinstance(node, str) and not _DATE.match(node):
        if key.lower() in SPOKEN_KEYS or "@" in node or re.search(r"\s", node):
            return shape(node)
    return node


def apply(action: str, value, row_id):
    if value is None or action == "keep":
        return value
    if action == "null":
        return None
    if action == "shape":
        return shape(value)
    if action == "hash":
        return hashlib.sha256(value.encode()).hexdigest()[:32]
    if action == "path":
        return _TOKEN.sub(":token", value.split("?")[0])
    if action == "json_text":
        try:
            return json.dumps(_walk(json.loads(value)), ensure_ascii=False)
        except ValueError:
            return shape(value)
    if action.startswith("template:"):
        return action.removeprefix("template:").replace("{id}", str(row_id))
    raise ValueError(f"unknown action {action!r}")


def problems(columns: dict[str, dict[str, bool]], skip_rows, rules) -> list[str]:
    """Compare the live schema (table -> text column -> nullable) with the rules."""
    out = []
    for table, cols in columns.items():
        if table in skip_rows:
            continue
        for col, nullable in cols.items():
            action = rules.get(table, {}).get(col)
            if action is None:
                out.append(f"{table}.{col}: no rule")
            elif action not in ACTIONS and not action.startswith("template:"):
                out.append(f"{table}.{col}: unknown action {action!r}")
            elif action == "null" and not nullable:
                out.append(f"{table}.{col}: cannot be null")
    for table, cols in rules.items():
        for col in cols:
            if col not in columns.get(table, {}):
                out.append(f"{table}.{col}: rule for a text column that does not exist")
    out += [f"{t}: listed in skip_rows but does not exist" for t in skip_rows if t not in columns]
    return sorted(out)


class LeakScanner:
    """Looks for known personal values, and any real-looking email, in outgoing data."""

    def __init__(self, known: set[str]):
        known = {k for k in known if k and len(k) >= 4}
        self._known = re.compile(
            "|".join(rf"(?<!\w){re.escape(k)}(?!\w)" for k in sorted(known, key=len, reverse=True)),
            re.IGNORECASE,
        ) if known else None

    def hits(self, line: str) -> int:
        emails = sum(not e.lower().endswith("@example.test") for e in EMAIL.findall(line))
        return emails + (len(self._known.findall(line)) if self._known else 0)

# Fixbench

Reproduce production bugs against a sanitized, throwaway copy of the production database.

**Status:** early. Making and querying copies works. Running the app against a copy, reproducing bugs in a browser and diagnosing them are planned.

## How a copy is made

1. The data rules are compared with the live schema. A text column without a rule stops the copy.
2. One consistent snapshot is read into an in-memory quarantine database. Rows in `skip_rows` tables are never read.
3. Personal data is masked there, then scanned for known names and real-looking emails.
4. Only clean data moves to the copy. If the scan finds anything, the copy is discarded.

Fixbench only reads from the source, but give it a `SELECT`-only account anyway. Rules cover text columns only: review numeric and date columns yourself. The leak scan is a safety net and does not replace careful rules.

## Requirements

macOS (passwords are read from Keychain), Docker, [uv](https://docs.astral.sh/uv/) and `cloudflared`. The source must be MySQL or MariaDB behind a Cloudflare tunnel. Views and generated columns are not supported yet.

## Use

```bash
uv sync
cp projects/example.toml projects/shop.toml     # then edit it
security add-generic-password -U -s fixbench/shop/prod-db -a fixbench_ro -w   # prompts for the password

uv run fixbench check shop       # compare rules with the live schema, reads no rows
uv run fixbench clone shop       # make a copy
uv run fixbench list
uv run fixbench query <copy> "select count(*) from users"   # read-only
uv run fixbench destroy <copy>
```

Real project configs are git-ignored because they describe private systems.

## Tests

```bash
uv run pytest
```

"""Make a sanitized copy: source -> in-memory quarantine -> clean -> scan -> copy."""
import contextlib
import json
import os
import secrets
import subprocess
import time
from datetime import datetime

import pymysql
from pymysql.constants import CLIENT

from . import access, sanitize
from .config import Project, FixbenchError

LABEL = "fixbench.copy"
DUMP = "--single-transaction --quick --skip-lock-tables --skip-add-locks --no-tablespaces --skip-comments"


def docker(*args, env=None, check=True) -> str:
    r = subprocess.run(["docker", *args], capture_output=True, text=True, env={**os.environ, **(env or {})})
    if check and r.returncode:
        raise FixbenchError(f"docker {args[0]} failed: {r.stderr.strip()[-600:]}")
    return r.stdout.strip()


def text_columns(conn, schema: str) -> dict[str, dict[str, bool]]:
    with conn.cursor() as c:
        c.execute("SELECT table_name, column_name, is_nullable, data_type FROM information_schema.columns "
                  "WHERE table_schema=%s", (schema,))
        out: dict[str, dict[str, bool]] = {}
        for table, col, nullable, kind in c.fetchall():
            cols = out.setdefault(table, {})
            if "char" in kind or "text" in kind or "blob" in kind or "binary" in kind or kind == "json":
                cols[col] = nullable == "YES"
    return out


def check(p: Project) -> list[str]:
    with access.open_route(p.database["access"]) as port:
        return _check(p, port, _password(p))


def _password(p):
    return access.secret(p.database["secret"], p.database["user"])


def _check(p, port, password):
    db = p.database
    conn = pymysql.connect(host="127.0.0.1", port=port, user=db["user"], password=password,
                           database=db["name"], connect_timeout=20)
    with contextlib.closing(conn):
        with conn.cursor() as c:
            c.execute("SET SESSION TRANSACTION READ ONLY")
        return sanitize.problems(text_columns(conn, db["name"]), p.skip_rows, p.rules)


def _start(name, image, password, schema, project, temporary):
    args = ["run", "-d", "--name", name, "-e", "MARIADB_ROOT_PASSWORD", "-e", f"MARIADB_DATABASE={schema}",
            "-p", "127.0.0.1::3306"]
    if temporary:
        args += ["--rm", "--tmpfs", "/var/lib/mysql"]
    else:
        args += ["--label", f"{LABEL}={project}"]
    docker(*args, image, env={"MARIADB_ROOT_PASSWORD": password})


def _remove(name):
    docker("rm", "-f", "-v", name, check=False)


def _connect(name, password, schema):
    port = int(docker("port", name, "3306/tcp").splitlines()[0].rsplit(":", 1)[1])
    deadline = time.monotonic() + 60
    while True:
        try:
            return pymysql.connect(host="127.0.0.1", port=port, user="root", password=password,
                                   database=schema, connect_timeout=5, autocommit=False)
        except pymysql.err.OperationalError:
            if time.monotonic() > deadline:
                raise FixbenchError(f"{name} did not become ready within 60 seconds")
            time.sleep(0.3)


def _import(p, port, target, password):
    """Copy one consistent snapshot, batching statements because each round trip is slow."""
    db = p.database
    raw = {k: v for k, v in pymysql.converters.conversions.items() if not isinstance(k, int)}
    src = pymysql.connect(host="127.0.0.1", port=port, user=db["user"], password=password, database=db["name"],
                          connect_timeout=20, conv=raw, client_flag=CLIENT.MULTI_STATEMENTS)
    with contextlib.closing(src), src.cursor() as s, target.cursor() as t:
        s.execute("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ;"
                  "START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY;"
                  "SELECT table_name, table_type FROM information_schema.tables WHERE table_schema=DATABASE();"
                  "SELECT table_name FROM information_schema.columns WHERE table_schema=DATABASE() "
                  "AND extra LIKE '%GENERATED%'")
        s.nextset()
        s.nextset()
        found = s.fetchall()
        s.nextset()
        generated = s.fetchall()
        odd = [n for n, kind in found if kind != "BASE TABLE"] + [g[0] for g in generated]
        if odd:
            raise FixbenchError("Views and generated columns are not supported yet: " + ", ".join(odd))
        tables = sorted(n for n, _ in found)
        t.execute("SET SESSION foreign_key_checks=0, unique_checks=0, "
                  "sql_mode='NO_AUTO_VALUE_ON_ZERO', time_zone='+00:00'")
        for ddl in _batch(s, [f"SHOW CREATE TABLE `{n}`" for n in tables]):
            t.execute(ddl[1][0][1])
        wanted = [n for n in tables if n not in p.skip_rows]
        s.execute("SET SESSION time_zone='+00:00'")
        for name, (cols, rows) in zip(wanted, _batch(s, [f"SELECT * FROM `{n}`" for n in wanted])):
            if rows:
                t.executemany(f"INSERT INTO `{name}` ({', '.join(f'`{c}`' for c in cols)}) "
                              f"VALUES ({', '.join(['%s'] * len(cols))})", rows)
    target.commit()


def _batch(cursor, statements):
    """Send statements together and yield (column names, rows) for each."""
    cursor.execute("; ".join(statements))
    for i in range(len(statements)):
        if i and not cursor.nextset():
            raise FixbenchError("The source database returned fewer results than expected")
        yield [d[0] for d in cursor.description], cursor.fetchall()


def _known_values(conn, p) -> set[str]:
    """Real values of columns the config marks as identifying, for the leak scan."""
    found = set()
    with conn.cursor() as c:
        for ref in p.database.get("identity_columns", []):
            table, col = ref.split(".")
            c.execute(f"SELECT DISTINCT `{col}` FROM `{table}` WHERE `{col}` IS NOT NULL")
            found |= {str(r[0]).strip() for r in c.fetchall()}
    return found


def _sanitize(conn, p) -> int:
    changed = 0
    with conn.cursor() as c:
        c.execute("SET SESSION foreign_key_checks=0")
        for table, cols in p.rules.items():
            active = {k: a for k, a in cols.items() if a != "keep"}
            if table in p.skip_rows or not active:
                continue
            c.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=DATABASE() "
                      "AND table_name=%s AND column_key='PRI' ORDER BY ordinal_position", (table,))
            pk = [r[0] for r in c.fetchall()]
            if not pk:
                raise FixbenchError(f"{table} has no primary key, so its rows cannot be cleaned")
            # Assigning a column explicitly also stops ON UPDATE timestamps from moving.
            c.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=DATABASE() "
                      "AND table_name=%s AND extra LIKE '%%on update%%'", (table,))
            stamps = [r[0] for r in c.fetchall()]
            names = list(active)
            c.execute("SELECT %s FROM `%s`" % (", ".join(f"`{x}`" for x in pk + names), table))
            updates = []
            for row in c.fetchall():
                key, old = row[:len(pk)], row[len(pk):]
                new = tuple(sanitize.apply(active[n], v, key[0]) for n, v in zip(names, old))
                if new != old:
                    updates.append(new + key)
            if updates:
                sets = [f"`{n}`=%s" for n in names] + [f"`{s}`=`{s}`" for s in stamps]
                c.executemany(f"UPDATE `{table}` SET {', '.join(sets)} WHERE "
                              + " AND ".join(f"`{k}`=%s" for k in pk), updates)
                changed += len(updates)
    conn.commit()
    return changed


def _scan_columns(conn, scanner):
    """Scan the cleaned data column by column, so a leak can be named exactly."""
    leaks = []
    with conn.cursor() as c:
        for table, cols in text_columns(conn, conn.db.decode() if isinstance(conn.db, bytes) else conn.db).items():
            for col in cols:
                c.execute(f"SELECT `{col}` FROM `{table}` WHERE `{col}` IS NOT NULL")
                n = sum(bool(scanner.hits(str(r[0]))) for r in c.fetchall())
                if n:
                    leaks.append(f"{table}.{col} ({n} rows)")
    if leaks:
        raise FixbenchError("Leak scan found personal data, copy discarded: " + ", ".join(leaks))


def _transfer(src, dst, src_pw, dst_pw, schema, scanner):
    out = subprocess.Popen(["docker", "exec", "-e", "MYSQL_PWD", src, "mariadb-dump", "-uroot",
                            *DUMP.split(), schema], stdout=subprocess.PIPE, env={**os.environ, "MYSQL_PWD": src_pw})
    into = subprocess.Popen(["docker", "exec", "-i", "-e", "MYSQL_PWD", dst, "mariadb", "-uroot", schema],
                            stdin=subprocess.PIPE, env={**os.environ, "MYSQL_PWD": dst_pw})
    leaks: dict[str, int] = {}
    table = "?"
    for raw in out.stdout:
        line = raw.decode("utf-8", "replace")
        if line.startswith("INSERT INTO `"):
            table = line.split("`", 2)[1]
        n = scanner.hits(line)
        if n:
            leaks[table] = leaks.get(table, 0) + n
        into.stdin.write(raw)
    into.stdin.close()
    if out.wait() or into.wait():
        raise FixbenchError("Moving the cleaned data into the copy failed")
    if leaks:
        raise FixbenchError("Leak scan found personal data, copy discarded: "
                          + ", ".join(f"{t} ({n})" for t, n in sorted(leaks.items())))


def create(p: Project, log=print) -> str:
    db, password = p.database, _password(p)
    stamp = datetime.now().strftime("%m%d-%H%M%S")
    copy, quarantine = f"fixbench-{p.name}-{stamp}", f"fixbench-quarantine-{p.name}-{stamp}"
    pw, qpw, reader = (secrets.token_urlsafe(24) for _ in range(3))
    done = False
    try:
        with access.open_route(db["access"]) as port:
            issues = _check(p, port, password)
            if issues:
                raise FixbenchError("Data rules do not match the live schema:\n  " + "\n  ".join(issues))
            log("Rules cover every text column. Starting databases.")
            _start(quarantine, db["image"], qpw, db["name"], p.name, temporary=True)
            _start(copy, db["image"], pw, db["name"], p.name, temporary=False)
            q = _connect(quarantine, qpw, db["name"])
            log("Reading the source database.")
            _import(p, port, q, password)
        with contextlib.closing(q):
            scanner = sanitize.LeakScanner(_known_values(q, p))
            log(f"Cleaned {_sanitize(q, p)} rows in quarantine.")
            _scan_columns(q, scanner)
        with contextlib.closing(_connect(copy, pw, db["name"])) as conn:
            _transfer(quarantine, copy, qpw, pw, db["name"], scanner)
            with conn.cursor() as c:
                c.execute("CREATE USER 'investigator'@'%%' IDENTIFIED BY %s", (reader,))
                c.execute(f"GRANT SELECT ON `{db['name']}`.* TO 'investigator'@'%'")
        log("Leak scan passed.")
        done = True
        return copy
    finally:
        _remove(quarantine)
        if not done:
            _remove(copy)


def copies() -> list[str]:
    return docker("ps", "-a", "--filter", f"label={LABEL}", "--format", "{{.Names}}").splitlines()


def _env(name) -> dict:
    if name not in copies():
        raise FixbenchError(f"No copy named {name!r}")
    return dict(e.split("=", 1) for e in json.loads(docker("inspect", "-f", "{{json .Config.Env}}", name)))


def query(name: str, sql: str) -> str:
    """Run SQL on a copy as a user that can only read."""
    env = _env(name)
    with contextlib.closing(_connect(name, env["MARIADB_ROOT_PASSWORD"], env["MARIADB_DATABASE"])) as conn:
        with conn.cursor() as c:
            fresh = secrets.token_urlsafe(24)
            c.execute("ALTER USER 'investigator'@'%%' IDENTIFIED BY %s", (fresh,))
    return docker("exec", "-e", "MYSQL_PWD", name, "mariadb", "-uinvestigator", "-h127.0.0.1", "-t",
                  env["MARIADB_DATABASE"], "-e", sql, env={"MYSQL_PWD": fresh})


def destroy(name: str) -> None:
    _env(name)
    _remove(name)

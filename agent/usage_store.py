"""Daily totals for each program, kept in a small SQLite file on this PC."""
import pathlib
import sqlite3

COLUMNS = ("cpu", "ram_time", "run_time", "ram_peak", "io", "net_in", "net_out", "screen")

def connect(path):
    pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute(f"""CREATE TABLE IF NOT EXISTS usage(day TEXT, app TEXT,
        {', '.join(c + ' REAL NOT NULL DEFAULT 0' for c in COLUMNS)},
        PRIMARY KEY(day, app))""")
    con.execute("CREATE TABLE IF NOT EXISTS days(day TEXT PRIMARY KEY, recorded REAL)")
    return con

def add(con, usage, recorded):
    """usage: {(day, app): {column: amount}}; recorded: {day: seconds}."""
    changes = ", ".join(f"{c}=MAX({c}, excluded.{c})" if c == "ram_peak"
                        else f"{c}={c}+excluded.{c}" for c in COLUMNS)
    with con:
        con.executemany(
            f"INSERT INTO usage VALUES(?,?{',?' * len(COLUMNS)}) "
            f"ON CONFLICT(day, app) DO UPDATE SET {changes}",
            [(day, app, *(u.get(c, 0) for c in COLUMNS)) for (day, app), u in usage.items()])
        con.executemany("INSERT INTO days VALUES(?,?) ON CONFLICT(day) DO UPDATE "
                        "SET recorded=recorded+excluded.recorded", list(recorded.items()))

def periods(con, monthly):
    """Recorded days (2027-01-31) or months (2027-01), newest first."""
    return [r[0] for r in con.execute(
        "SELECT DISTINCT substr(day, 1, ?) AS p FROM days ORDER BY p DESC",
        (7 if monthly else 10,))]

def report(con, period):
    """Totals for one day or month: (seconds recorded, [one dict per program])."""
    size = len(period)
    recorded = con.execute("SELECT COALESCE(SUM(recorded), 0) FROM days "
                           "WHERE substr(day, 1, ?)=?", (size, period)).fetchone()[0]
    rows = con.execute("""SELECT app, SUM(cpu) AS cpu, MAX(ram_peak) AS ram_peak,
        COALESCE(SUM(ram_time) / NULLIF(SUM(run_time), 0), 0) AS ram,
        SUM(run_time) AS running, SUM(io) AS io, SUM(net_in) AS net_in,
        SUM(net_out) AS net_out, SUM(net_in + net_out) AS traffic, SUM(screen) AS screen
        FROM usage WHERE substr(day, 1, ?)=? GROUP BY app""", (size, period)).fetchall()
    return recorded, [dict(r) for r in rows]

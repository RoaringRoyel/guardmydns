import asyncio, json, os, secrets, sqlite3, threading, time
from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI, Header, HTTPException, WebSocket
from common import DnsEvent, connect, consume
from models import decide

TOKEN = os.environ["API_TOKEN"]
DB = os.getenv("DB_PATH", "/data/dnsguard_v2.db")
RETENTION_DAYS = float(os.getenv("RETENTION_DAYS", "30"))
r = connect()

def db():
    con = sqlite3.connect(DB, timeout=10)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db() as con:
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("""CREATE TABLE IF NOT EXISTS alerts(
            event_id TEXT PRIMARY KEY, ts REAL, qname TEXT, severity TEXT,
            findings TEXT, event TEXT, ae_score REAL, rf_score REAL,
            explanation TEXT)""")

def row_for(item, severity):
    e = item["event"]
    return (e["event_id"], e["ts"], e["qname"], severity,
            json.dumps(item["findings"]), json.dumps(e), item.get("ae_score"),
            item.get("rf_score"), json.dumps(item.get("explanation", {})))

def store_findings():
    """Rules and signatures. Never overwrites a model verdict."""
    for raw in consume(connect(), "dns.findings", "api"):
        item = json.loads(raw)
        severity = decide(item["findings"], False, False)
        with db() as con:
            con.execute("INSERT OR IGNORE INTO alerts VALUES(?,?,?,?,?,?,?,?,?)",
                        row_for(item, severity))

def store_verdicts():
    for raw in consume(connect(), "dns.verdicts", "api"):
        item = json.loads(raw)
        with db() as con:
            con.execute("""INSERT INTO alerts VALUES(?,?,?,?,?,?,?,?,?)
                ON CONFLICT(event_id) DO UPDATE SET severity=excluded.severity,
                ae_score=excluded.ae_score, rf_score=excluded.rf_score,
                explanation=excluded.explanation""",
                        row_for(item, item["severity"]))

def purge():
    while True:
        with db() as con:
            con.execute("DELETE FROM alerts WHERE ts < ?",
                        (time.time() - RETENTION_DAYS * 86400,))
        time.sleep(3600)

@asynccontextmanager
async def lifespan(app):
    init_db()
    for target in (store_findings, store_verdicts, purge):
        threading.Thread(target=target, daemon=True).start()
    yield

app = FastAPI(lifespan=lifespan)

def auth(x_api_token: str = Header("")):
    if not secrets.compare_digest(x_api_token.encode(), TOKEN.encode()):
        raise HTTPException(401)

@app.get("/health")
def health():
    r.ping()
    return {"status": "ok"}

@app.post("/events", dependencies=[Depends(auth)])
def ingest(events: list[DnsEvent]):
    if len(events) > 500:
        raise HTTPException(413)
    pipe = r.pipeline()
    for e in events:
        pipe.xadd("dns.events", {"data": e.model_dump_json()}, maxlen=100000)
    pipe.execute()
    return {"accepted": len(events)}

@app.get("/alerts", dependencies=[Depends(auth)])
def alerts(limit: int = 100):
    with db() as con:
        rows = con.execute("SELECT * FROM alerts ORDER BY ts DESC LIMIT ?",
                           (max(1, min(limit, 1000)),)).fetchall()
    return [dict(x) for x in rows]

@app.get("/traffic", dependencies=[Depends(auth)])
def traffic(limit: int = 200):
    """The newest DNS replies, each with its alert severity (None = no alert)."""
    rows = r.xrevrange("dns.replies", count=max(1, min(limit, 500)))
    items = [json.loads(fields["data"]) for _, fields in rows]
    ids = [i["event"]["event_id"] for i in items]
    severity = {}
    if ids:
        with db() as con:
            marks = ",".join("?" * len(ids))
            severity = dict(con.execute(
                f"SELECT event_id, severity FROM alerts WHERE event_id IN ({marks})", ids))
    return [i["event"] | {"severity": severity.get(i["event"]["event_id"])} for i in items]

@app.websocket("/ws")
async def ws(sock: WebSocket):
    if not secrets.compare_digest(sock.headers.get("x-api-token", "").encode(),
                                  TOKEN.encode()):
        await sock.close(code=1008)
        return
    await sock.accept()
    with db() as con:
        seen = con.execute("SELECT COALESCE(MAX(rowid),0) FROM alerts").fetchone()[0]
    while True:
        with db() as con:
            rows = con.execute("SELECT rowid, * FROM alerts WHERE rowid>? ORDER BY rowid",
                               (seen,)).fetchall()
        for row in rows:
            seen = row["rowid"]
            await sock.send_json(dict(row))
        await asyncio.sleep(1)

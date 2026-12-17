import sqlite3
from pathlib import Path
from datetime import datetime, timezone

DATA_DIR = Path(".data")
DB_PATH = DATA_DIR / "osint_platform.db"

def connect():
    DATA_DIR.mkdir(exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    return con

def init_db():
    with connect() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS cases(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            objective TEXT DEFAULT '',
            scope TEXT DEFAULT '',
            status TEXT DEFAULT 'Open',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS evidence(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            evidence_type TEXT NOT NULL,
            title TEXT NOT NULL,
            source_url TEXT DEFAULT '',
            observed_at TEXT NOT NULL,
            excerpt TEXT DEFAULT '',
            content_hash TEXT DEFAULT '',
            notes TEXT DEFAULT '',
            source_status TEXT DEFAULT 'Unverified',
            FOREIGN KEY(case_id) REFERENCES cases(id)
        );
        CREATE TABLE IF NOT EXISTS findings(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            claim TEXT NOT NULL,
            assessment TEXT DEFAULT '',
            confidence TEXT DEFAULT 'Low',
            status TEXT DEFAULT 'Unverified',
            evidence_ids TEXT DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER,
            action TEXT NOT NULL,
            details TEXT DEFAULT '',
            created_at TEXT NOT NULL
        );
        """)
        c.commit()

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def log(case_id, action, details=""):
    with connect() as c:
        c.execute("INSERT INTO audit(case_id,action,details,created_at) VALUES(?,?,?,?)",
                  (case_id, action, details[:4000], now()))
        c.commit()

def create_case(name, objective="", scope=""):
    with connect() as c:
        cur = c.execute("INSERT INTO cases(name,objective,scope,created_at) VALUES(?,?,?,?)",
                        (name.strip(), objective.strip(), scope.strip(), now()))
        cid = cur.lastrowid
        c.commit()
    log(cid, "case_created", name)
    return cid

def list_cases():
    with connect() as c:
        return c.execute("SELECT * FROM cases ORDER BY id DESC").fetchall()

def get_case(cid):
    with connect() as c:
        return c.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()

def update_case_status(cid, status):
    with connect() as c:
        c.execute("UPDATE cases SET status=? WHERE id=?", (status, cid))
        c.commit()
    log(cid, "case_status_changed", status)

def add_evidence(cid, evidence_type, title, source_url="", excerpt="", notes="", source_status="Unverified", content_hash=""):
    with connect() as c:
        cur = c.execute("""INSERT INTO evidence
        (case_id,evidence_type,title,source_url,observed_at,excerpt,content_hash,notes,source_status)
        VALUES(?,?,?,?,?,?,?,?,?)""",
        (cid,evidence_type,title,source_url,now(),excerpt[:12000],content_hash,notes[:4000],source_status))
        eid = cur.lastrowid
        c.commit()
    log(cid, "evidence_added", f"#{eid} {evidence_type}: {title}")
    return eid

def list_evidence(cid):
    with connect() as c:
        return c.execute("SELECT * FROM evidence WHERE case_id=? ORDER BY id DESC", (cid,)).fetchall()

def add_finding(cid, claim, assessment="", confidence="Low", status="Unverified", evidence_ids=""):
    with connect() as c:
        cur = c.execute("""INSERT INTO findings
        (case_id,claim,assessment,confidence,status,evidence_ids,created_at)
        VALUES(?,?,?,?,?,?,?)""",
        (cid,claim.strip(),assessment.strip(),confidence,status,evidence_ids,now()))
        fid = cur.lastrowid
        c.commit()
    log(cid, "finding_added", f"#{fid} {claim[:300]}")
    return fid

def list_findings(cid):
    with connect() as c:
        return c.execute("SELECT * FROM findings WHERE case_id=? ORDER BY id DESC", (cid,)).fetchall()

def list_audit(cid):
    with connect() as c:
        return c.execute("SELECT * FROM audit WHERE case_id=? ORDER BY id DESC LIMIT 500", (cid,)).fetchall()

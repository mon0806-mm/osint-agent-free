import os
import sqlite3
from functools import lru_cache
from pathlib import Path
from datetime import datetime, timezone

DATA_DIR = Path(".data")
DB_PATH = DATA_DIR / "osint_platform.db"


def _setting(name):
    value = os.environ.get(name)
    if value:
        return value
    try:
        import streamlit as st
        return st.secrets.get(name)
    except Exception:
        return None


def _supabase_credentials():
    url = _setting("SUPABASE_URL")
    key = _setting("SUPABASE_SECRET_KEY") or _setting("SUPABASE_SERVICE_ROLE_KEY")
    if bool(url) != bool(key):
        raise RuntimeError(
            "Supabase configuration is incomplete. Set both SUPABASE_URL and "
            "SUPABASE_SECRET_KEY in Streamlit secrets. The app will not silently "
            "switch to temporary SQLite storage."
        )
    return url, key


def storage_mode():
    url, key = _supabase_credentials()
    return "supabase" if url and key else "sqlite"


@lru_cache(maxsize=1)
def _supabase_client():
    url, key = _supabase_credentials()
    if not url or not key:
        raise RuntimeError("Supabase credentials are not configured.")
    from supabase import create_client
    return create_client(url, key)


def connect():
    if storage_mode() == "supabase":
        raise RuntimeError("SQLite connection requested while Supabase storage is active.")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    return con


def init_db():
    if storage_mode() == "supabase":
        # Fail fast if the schema has not been installed or the service is unavailable.
        _supabase_client().table("cases").select("id").limit(1).execute()
        return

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
            case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
            evidence_type TEXT NOT NULL,
            title TEXT NOT NULL,
            source_url TEXT DEFAULT '',
            observed_at TEXT NOT NULL,
            excerpt TEXT DEFAULT '',
            content_hash TEXT DEFAULT '',
            notes TEXT DEFAULT '',
            source_status TEXT DEFAULT 'Unverified'
        );
        CREATE TABLE IF NOT EXISTS findings(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
            claim TEXT NOT NULL,
            assessment TEXT DEFAULT '',
            confidence TEXT DEFAULT 'Low',
            status TEXT DEFAULT 'Unverified',
            evidence_ids TEXT DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER REFERENCES cases(id) ON DELETE RESTRICT,
            action TEXT NOT NULL,
            details TEXT DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TRIGGER IF NOT EXISTS prevent_case_delete
        BEFORE DELETE ON cases BEGIN
            SELECT RAISE(ABORT, 'Case deletion is disabled to protect investigation records.');
        END;
        CREATE TRIGGER IF NOT EXISTS prevent_evidence_delete
        BEFORE DELETE ON evidence BEGIN
            SELECT RAISE(ABORT, 'Evidence deletion is disabled to preserve provenance.');
        END;
        CREATE TRIGGER IF NOT EXISTS prevent_finding_delete
        BEFORE DELETE ON findings BEGIN
            SELECT RAISE(ABORT, 'Finding deletion is disabled to preserve the record.');
        END;
        CREATE TRIGGER IF NOT EXISTS prevent_audit_mutation
        BEFORE UPDATE ON audit BEGIN
            SELECT RAISE(ABORT, 'Audit records are append-only.');
        END;
        CREATE TRIGGER IF NOT EXISTS prevent_audit_delete
        BEFORE DELETE ON audit BEGIN
            SELECT RAISE(ABORT, 'Audit records are append-only.');
        END;
        """)
        c.commit()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _rows(response):
    return response.data or []


def log(case_id, action, details=""):
    payload = {
        "case_id": case_id,
        "action": action,
        "details": details[:4000],
        "created_at": now(),
    }
    if storage_mode() == "supabase":
        _supabase_client().table("audit").insert(payload).execute()
        return
    with connect() as c:
        c.execute(
            "INSERT INTO audit(case_id,action,details,created_at) VALUES(?,?,?,?)",
            (case_id, action, details[:4000], payload["created_at"]),
        )
        c.commit()


def create_case(name, objective="", scope=""):
    created_at = now()
    if storage_mode() == "supabase":
        response = _supabase_client().table("cases").insert({
            "name": name.strip(),
            "objective": objective.strip(),
            "scope": scope.strip(),
            "status": "Open",
            "created_at": created_at,
        }).select("id").single().execute()
        cid = response.data["id"]
    else:
        with connect() as c:
            cur = c.execute(
                "INSERT INTO cases(name,objective,scope,created_at) VALUES(?,?,?,?)",
                (name.strip(), objective.strip(), scope.strip(), created_at),
            )
            cid = cur.lastrowid
            c.commit()
    log(cid, "case_created", name)
    return cid


def list_cases():
    if storage_mode() == "supabase":
        return _rows(_supabase_client().table("cases").select("*").order("id", desc=True).execute())
    with connect() as c:
        return c.execute("SELECT * FROM cases ORDER BY id DESC").fetchall()


def get_case(cid):
    if storage_mode() == "supabase":
        rows = _rows(_supabase_client().table("cases").select("*").eq("id", cid).limit(1).execute())
        return rows[0] if rows else None
    with connect() as c:
        return c.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()


def update_case_status(cid, status):
    if storage_mode() == "supabase":
        _supabase_client().table("cases").update({"status": status}).eq("id", cid).execute()
    else:
        with connect() as c:
            c.execute("UPDATE cases SET status=? WHERE id=?", (status, cid))
            c.commit()
    log(cid, "case_status_changed", status)


def add_evidence(cid, evidence_type, title, source_url="", excerpt="", notes="",
                 source_status="Unverified", content_hash=""):
    observed_at = now()
    payload = {
        "case_id": cid,
        "evidence_type": evidence_type,
        "title": title,
        "source_url": source_url,
        "observed_at": observed_at,
        "excerpt": excerpt[:12000],
        "content_hash": content_hash,
        "notes": notes[:4000],
        "source_status": source_status,
    }
    if storage_mode() == "supabase":
        response = _supabase_client().table("evidence").insert(payload).select("id").single().execute()
        eid = response.data["id"]
    else:
        with connect() as c:
            cur = c.execute(
                """INSERT INTO evidence
                (case_id,evidence_type,title,source_url,observed_at,excerpt,content_hash,notes,source_status)
                VALUES(?,?,?,?,?,?,?,?,?)""",
                (cid, evidence_type, title, source_url, observed_at, excerpt[:12000],
                 content_hash, notes[:4000], source_status),
            )
            eid = cur.lastrowid
            c.commit()
    log(cid, "evidence_added", f"#{eid} {evidence_type}: {title}")
    return eid


def list_evidence(cid):
    if storage_mode() == "supabase":
        return _rows(_supabase_client().table("evidence").select("*").eq("case_id", cid).order("id", desc=True).execute())
    with connect() as c:
        return c.execute("SELECT * FROM evidence WHERE case_id=? ORDER BY id DESC", (cid,)).fetchall()


def add_finding(cid, claim, assessment="", confidence="Low", status="Unverified", evidence_ids=""):
    created_at = now()
    payload = {
        "case_id": cid,
        "claim": claim.strip(),
        "assessment": assessment.strip(),
        "confidence": confidence,
        "status": status,
        "evidence_ids": evidence_ids,
        "created_at": created_at,
    }
    if storage_mode() == "supabase":
        response = _supabase_client().table("findings").insert(payload).select("id").single().execute()
        fid = response.data["id"]
    else:
        with connect() as c:
            cur = c.execute(
                """INSERT INTO findings
                (case_id,claim,assessment,confidence,status,evidence_ids,created_at)
                VALUES(?,?,?,?,?,?,?)""",
                (cid, claim.strip(), assessment.strip(), confidence, status, evidence_ids, created_at),
            )
            fid = cur.lastrowid
            c.commit()
    log(cid, "finding_added", f"#{fid} {claim[:300]}")
    return fid


def list_findings(cid):
    if storage_mode() == "supabase":
        return _rows(_supabase_client().table("findings").select("*").eq("case_id", cid).order("id", desc=True).execute())
    with connect() as c:
        return c.execute("SELECT * FROM findings WHERE case_id=? ORDER BY id DESC", (cid,)).fetchall()


def list_audit(cid):
    if storage_mode() == "supabase":
        return _rows(
            _supabase_client().table("audit").select("*").eq("case_id", cid)
            .order("id", desc=True).limit(500).execute()
        )
    with connect() as c:
        return c.execute("SELECT * FROM audit WHERE case_id=? ORDER BY id DESC LIMIT 500", (cid,)).fetchall()

import sqlite3
import json
import os
from datetime import datetime, timezone

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "incidents.db")


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_conn()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            finding_id      TEXT UNIQUE,
            source          TEXT,
            severity        TEXT,
            title           TEXT,
            raw_finding     TEXT,
            ai_summary      TEXT,
            ai_risk_score   INTEGER,
            ai_false_positive INTEGER DEFAULT 0,
            ai_recommendation TEXT,
            created_at      TEXT,
            reviewed        INTEGER DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()


def save_incident(finding_id, source, severity, title, raw_finding, ai_result):
    conn = get_conn()
    try:
        conn.execute("""
            INSERT OR IGNORE INTO incidents
            (finding_id, source, severity, title, raw_finding, ai_summary,
             ai_risk_score, ai_false_positive, ai_recommendation, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            finding_id,
            source,
            severity,
            title,
            json.dumps(raw_finding),
            ai_result.get("summary", ""),
            ai_result.get("risk_score", 0),
            1 if ai_result.get("false_positive", False) else 0,
            ai_result.get("recommendation", ""),
            datetime.now(timezone.utc).isoformat(),
        ))
        conn.commit()
    finally:
        conn.close()


def get_recent_incidents(limit=50):
    conn = get_conn()
    rows = conn.execute("""
        SELECT * FROM incidents
        ORDER BY created_at DESC
        LIMIT ?
    """, (limit,)).fetchall()
    conn.close()
    return rows


def get_stats():
    conn = get_conn()
    stats = {}

    stats["total"] = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    stats["false_positives"] = conn.execute(
        "SELECT COUNT(*) FROM incidents WHERE ai_false_positive = 1"
    ).fetchone()[0]
    stats["by_severity"] = {
        row["severity"]: row["cnt"]
        for row in conn.execute(
            "SELECT severity, COUNT(*) as cnt FROM incidents GROUP BY severity"
        ).fetchall()
    }
    stats["by_source"] = {
        row["source"]: row["cnt"]
        for row in conn.execute(
            "SELECT source, COUNT(*) as cnt FROM incidents GROUP BY source"
        ).fetchall()
    }
    stats["avg_risk_score"] = conn.execute(
        "SELECT ROUND(AVG(ai_risk_score), 1) FROM incidents WHERE ai_false_positive = 0"
    ).fetchone()[0]

    conn.close()
    return stats

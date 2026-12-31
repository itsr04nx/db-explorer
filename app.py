#!/usr/bin/env python3
"""homelab-db-explorer: Firm-Wide Multi-Node Database Autodiscovery, Explorer & DBA Control Plane.

Discovers live SQLite, PostgreSQL, Redis, and BoltDB stores across cluster nodes
(a1, micro-1, micro-2), maps each database to its attached Docker/systemd/user
service, inspects files/WAL/schemas/sizes, browses paginated tables & keys,
and executes audited read-only or explicitly authorized DBA commands.
"""

from __future__ import annotations

import base64
import csv
import datetime
import hashlib
import io
import json
import logging
import os
import re
import shlex
import shutil
import sqlite3
import struct
import subprocess
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("homelab-db-explorer")

HOST = os.getenv("DB_EXPLORER_BIND", "0.0.0.0")
PORT = int(os.getenv("DB_EXPLORER_PORT", "17174"))
DATA_DIR = os.getenv("DB_EXPLORER_DATA_DIR", "/home/ubuntu/Workspace/db-explorer/data")
EXPLORER_DB = os.path.join(DATA_DIR, "db_explorer.db")
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
DIST_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dist")  # Vite build; served when present, legacy static/ is fallback/rollback
TRUSTED_PEERS = {"127.0.0.1", "::1", "172.18.0.4", "172.30.0.2", "172.18.0.1", "172.30.0.1"}

NODES = [
    {"id": "a1", "label": "a1 (a1-agent)", "ssh": None, "tailscale": "100.72.142.64", "arch": "aarch64"},
    {"id": "micro-1", "label": "micro-1", "ssh": "ubuntu@micro-1", "tailscale": "100.100.224.19", "arch": "x86_64"},
    {"id": "micro-2", "label": "micro-2", "ssh": "ubuntu@micro-2", "tailscale": "100.107.161.3", "arch": "x86_64"},
]

IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$-]*$")
CACHE_LOCK = threading.Lock()
SCAN_CACHE: Dict[str, Any] = {"scanned_at": None, "nodes": [], "databases": [], "summary": {}}
DB_MAP: Dict[str, Dict[str, Any]] = {}

LLDAP_DB_PATH = os.getenv("LLDAP_DB_PATH", "/home/ubuntu/Workspace/authelia/data/lldap/users.db")
PORTAL_ICONS_DIR = os.getenv("PORTAL_ICONS_DIR", "/home/ubuntu/Workspace/authelia/nginx/portal/icons")

FAVICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect width="64" height="64" rx="14" fill="#2563eb"/>
  <ellipse cx="32" cy="19" rx="17" ry="6.5" fill="#ffffff"/>
  <path d="M15 19v10c0 3.6 7.6 6.5 17 6.5s17-2.9 17-6.5V19" stroke="#ffffff" stroke-width="3.2" fill="none"/>
  <path d="M15 29v10c0 3.6 7.6 6.5 17 6.5s17-2.9 17-6.5V29" stroke="#dbeafe" stroke-width="3.2" fill="none"/>
  <path d="M15 39v8c0 3.6 7.6 6.5 17 6.5s17-2.9 17-6.5v-8" stroke="#bfdbfe" stroke-width="3.2" fill="none"/>
</svg>"""

BUILTIN_ICONS = {
    "jobs.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect width="64" height="64" rx="14" fill="#0f766e"/>
  <circle cx="32" cy="32" r="18" stroke="#ffffff" stroke-width="4"/>
  <polyline points="32 21 32 32 40 36" stroke="#ffffff" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>
</svg>""",
    "ai-gateway.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect width="64" height="64" rx="14" fill="#2563eb"/>
  <path d="M32 14l15 8.5v17L32 48l-15-8.5v-17L32 14z" stroke="#ffffff" stroke-width="3.5" fill="rgba(255,255,255,0.12)"/>
  <circle cx="32" cy="31" r="6" fill="#ffffff"/>
</svg>""",
    "server-arm.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" fill="none">
  <rect x="4" y="6" width="40" height="16" rx="4" fill="#eff6ff" stroke="#2563eb" stroke-width="2.5"/>
  <rect x="4" y="26" width="40" height="16" rx="4" fill="#eff6ff" stroke="#2563eb" stroke-width="2.5"/>
  <circle cx="12" cy="14" r="2.5" fill="#16a34a"/><circle cx="12" cy="34" r="2.5" fill="#16a34a"/>
  <line x1="20" y1="14" x2="36" y2="14" stroke="#2563eb" stroke-width="2.5" stroke-linecap="round"/>
  <line x1="20" y1="34" x2="36" y2="34" stroke="#2563eb" stroke-width="2.5" stroke-linecap="round"/>
</svg>""",
    "server-x86.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" fill="none">
  <rect x="4" y="6" width="40" height="16" rx="4" fill="#f5f3ff" stroke="#7c3aed" stroke-width="2.5"/>
  <rect x="4" y="26" width="40" height="16" rx="4" fill="#f5f3ff" stroke="#7c3aed" stroke-width="2.5"/>
  <circle cx="12" cy="14" r="2.5" fill="#16a34a"/><circle cx="12" cy="34" r="2.5" fill="#16a34a"/>
  <line x1="20" y1="14" x2="36" y2="14" stroke="#7c3aed" stroke-width="2.5" stroke-linecap="round"/>
  <line x1="20" y1="34" x2="36" y2="34" stroke="#7c3aed" stroke-width="2.5" stroke-linecap="round"/>
</svg>""",
}


def _decode_lldap_attr(raw: Any) -> bytes:
    if raw is None:
        return b""
    b = bytes(raw) if isinstance(raw, (bytes, bytearray, memoryview)) else str(raw).encode("utf-8")
    if len(b) >= 8:
        ln = struct.unpack("<Q", b[:8])[0]
        if ln == len(b) - 8:
            return b[8:]
    return b


def get_lldap_user_profile(user_id: str, hdr_groups: List[str], hdr_name: str = "", hdr_email: str = "") -> Dict[str, Any]:
    prof = {
        "user": user_id,
        "first_name": "",
        "last_name": "",
        "full_name": hdr_name or user_id,
        "email": hdr_email or f"{user_id}@rohan.run.place",
        "persona": "",
        "role": "",
        "groups": hdr_groups,
        "has_avatar": False,
        "avatar_url": f"/api/avatar/{urllib.parse.quote(user_id)}",
    }
    if user_id == "local-admin":
        prof["full_name"] = hdr_name or user_id
        prof["role"] = " · ".join(hdr_groups) if hdr_groups else ""
        return prof

    specific_groups: List[str] = []
    if os.path.isfile(LLDAP_DB_PATH):
        try:
            conn = sqlite3.connect(f"file:{LLDAP_DB_PATH}?mode=ro", uri=True, timeout=2.0)
            row = conn.execute("SELECT email, display_name FROM users WHERE user_id=?", (user_id,)).fetchone()
            if row:
                prof["email"] = row[0] or prof["email"]
                disp = row[1] or user_id
                attrs = {}
                for aname, aval in conn.execute(
                    "SELECT user_attribute_name, user_attribute_value FROM user_attributes WHERE user_attribute_user_id=?",
                    (user_id,),
                ):
                    dec = _decode_lldap_attr(aval)
                    if aname == "avatar":
                        prof["has_avatar"] = len(dec) > 0
                    else:
                        attrs[aname] = dec.decode("utf-8", errors="ignore").strip()
                fn = attrs.get("first_name", "").strip()
                ln = attrs.get("last_name", "").strip()
                prof["first_name"] = fn
                prof["last_name"] = ln
                prof["full_name"] = f"{fn} {ln}".strip() or disp
                # Derive group list dynamically from LLDAP ordered by group specificity (fewest members first)
                grp_rows = conn.execute(
                    """
                    SELECT g.display_name
                    FROM memberships m
                    JOIN groups g ON g.group_id = m.group_id
                    WHERE m.user_id = ?
                    ORDER BY (SELECT count(*) FROM memberships m2 WHERE m2.group_id = g.group_id) ASC, g.group_id ASC
                    """,
                    (user_id,),
                ).fetchall()
                db_groups = [r[0] for r in grp_rows]
                if db_groups:
                    prof["groups"] = db_groups
                    specific_groups = [g for g in db_groups if not g.startswith("lldap_") and g != "users"]
                role_attr = attrs.get("role", "").strip()
                persona = attrs.get("persona", "").strip()
                if persona:
                    prof["persona"] = persona
                if role_attr:
                    prof["role"] = role_attr
                elif persona:
                    prof["role"] = persona.split("—")[0].split(" - ")[0].strip()
            conn.close()
        except Exception:
            pass

    if not prof["role"]:
        src = specific_groups or [g for g in prof["groups"] if not g.startswith("lldap_") and g != "users"] or prof["groups"]
        if len(src) > 3:
            prof["role"] = f"{' · '.join(src[:3])} (+{len(src) - 3})"
        elif src:
            prof["role"] = " · ".join(src)
    return prof


def get_lldap_avatar_bytes(user_id: str) -> Tuple[bytes, str]:
    if os.path.isfile(LLDAP_DB_PATH) and user_id != "local-admin":
        try:
            conn = sqlite3.connect(f"file:{LLDAP_DB_PATH}?mode=ro", uri=True, timeout=2.0)
            row = conn.execute(
                "SELECT user_attribute_value FROM user_attributes WHERE user_attribute_user_id=? AND user_attribute_name='avatar'",
                (user_id,),
            ).fetchone()
            conn.close()
            if row and row[0]:
                data = _decode_lldap_attr(row[0])
                if data[:3] == b"\xff\xd8\xff":
                    return data, "image/jpeg"
                if data[:8] == b"\x89PNG\r\n\x1a\n":
                    return data, "image/png"
        except Exception:
            pass
    parts = [p[0].upper() for p in re.split(r"[\s._-]+", user_id or "DB") if p]
    initials = "".join(parts[:2]) or "DB"
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
      <rect width="64" height="64" rx="16" fill="#2563eb"/>
      <text x="32" y="40" text-anchor="middle" fill="#ffffff" font-family="sans-serif" font-size="24" font-weight="700">{initials}</text>
    </svg>'''
    return svg.encode("utf-8"), "image/svg+xml"


def fmt_bytes(num: Optional[int]) -> str:
    if num is None:
        return "—"
    val = float(num)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(val) < 1024.0 or unit == "TiB":
            return f"{int(val)} B" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{num} B"


def _db_id(node_id: str, engine: str, target: str) -> str:
    digest = hashlib.sha1(f"{node_id}:{engine}:{target}".encode("utf-8")).hexdigest()[:12]
    return f"{node_id}-{engine}-{digest}"


def init_explorer_db() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(EXPLORER_DB)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS query_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            actor TEXT NOT NULL,
            db_id TEXT NOT NULL,
            db_name TEXT NOT NULL,
            node TEXT NOT NULL,
            engine TEXT NOT NULL,
            command TEXT NOT NULL,
            mode TEXT NOT NULL,
            status TEXT NOT NULL,
            rows_affected INTEGER DEFAULT 0,
            duration_ms REAL DEFAULT 0,
            error TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS saved_queries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            created_by TEXT NOT NULL,
            title TEXT NOT NULL,
            engine TEXT NOT NULL,
            db_id TEXT,
            command TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            actor TEXT NOT NULL,
            total_dbs INTEGER NOT NULL,
            total_bytes INTEGER NOT NULL,
            duration_ms REAL NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def record_audit(
    actor: str,
    db_meta: Dict[str, Any],
    command: str,
    mode: str,
    status: str,
    rows_affected: int = 0,
    duration_ms: float = 0.0,
    error: str = "",
) -> None:
    try:
        conn = sqlite3.connect(EXPLORER_DB, timeout=5)
        conn.execute(
            """
            INSERT INTO query_audit
            (ts, actor, db_id, db_name, node, engine, command, mode, status, rows_affected, duration_ms, error)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                datetime.datetime.now(datetime.timezone.utc).isoformat(),
                actor,
                db_meta.get("id", ""),
                db_meta.get("name", ""),
                db_meta.get("node", ""),
                db_meta.get("engine", ""),
                command[:4000],
                mode,
                status,
                rows_affected,
                round(duration_ms, 2),
                error[:1000] if error else "",
            ),
        )
        conn.commit()
        conn.close()
    except Exception as exc:
        log.warning("Audit log write failed: %s", exc)


# ---------------------------------------------------------------------------
# Unified Node Probe & Remote Execution Helpers (Runs identically on a1/micro)
# ---------------------------------------------------------------------------

NODE_PROBE_SCRIPT = r"""
import glob, json, os, shutil, sqlite3, subprocess

def get_containers():
    out = []
    try:
        ids = subprocess.check_output(["docker", "ps", "-a", "--format", "{{.ID}}"], text=True, stderr=subprocess.DEVNULL).splitlines()
        if not ids:
            return out
        raw = subprocess.check_output(["docker", "inspect", *ids], text=True, stderr=subprocess.DEVNULL)
        for item in json.loads(raw):
            name = (item.get("Name") or "").lstrip("/")
            cfg = item.get("Config") or {}
            st = item.get("State") or {}
            mounts = []
            for m in (item.get("Mounts") or []):
                mounts.append({
                    "type": m.get("Type", ""),
                    "source": os.path.realpath(m.get("Source", "")) if m.get("Source") else "",
                    "dest": m.get("Destination", ""),
                    "name": m.get("Name", ""),
                })
            ports = sorted(list(((item.get("NetworkSettings") or {}).get("Ports") or {}).keys()))
            out.append({
                "name": name,
                "image": cfg.get("Image", ""),
                "running": bool(st.get("Running")),
                "status": st.get("Status", ""),
                "mounts": mounts,
                "ports": ports,
            })
    except Exception:
        pass
    return out

def get_host_stats():
    du = shutil.disk_usage("/")
    mem_total = 0
    mem_avail = 0
    try:
        for line in open("/proc/meminfo"):
            if line.startswith("MemTotal:"):
                mem_total = int(line.split()[1]) * 1024
            elif line.startswith("MemAvailable:"):
                mem_avail = int(line.split()[1]) * 1024
    except Exception:
        pass
    return {
        "hostname": os.uname().nodename,
        "arch": os.uname().machine,
        "cpus": os.cpu_count() or 1,
        "mem_total_bytes": mem_total,
        "mem_avail_bytes": mem_avail,
        "disk_total_bytes": du.total,
        "disk_free_bytes": du.free,
        "disk_used_bytes": du.used,
    }

def classify_file(path):
    try:
        with open(path, "rb") as fh:
            hdr = fh.read(32)
        if hdr.startswith(b"SQLite format 3\x00"):
            return "sqlite"
    except Exception:
        pass
    if path.endswith("portainer.db") or "/portainer/" in path:
        return "boltdb"
    return "unknown"

def inspect_sqlite(path):
    info = {"table_count": None, "journal_mode": None, "page_size": None, "page_count": None, "freelist_count": None, "error": ""}
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=1.5)
        try:
            info["journal_mode"] = conn.execute("PRAGMA journal_mode").fetchone()[0]
        except Exception:
            pass
        try:
            info["page_size"] = conn.execute("PRAGMA page_size").fetchone()[0]
            info["page_count"] = conn.execute("PRAGMA page_count").fetchone()[0]
            info["freelist_count"] = conn.execute("PRAGMA freelist_count").fetchone()[0]
        except Exception:
            pass
        try:
            info["table_count"] = conn.execute("SELECT count(*) FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%'").fetchone()[0]
        except Exception as exc:
            info["error"] = str(exc)
        conn.close()
    except Exception as exc:
        info["error"] = str(exc)
    return info

roots = [
    "/home/ubuntu/Workspace",
    "/home/ubuntu/ai-gateway",
    "/home/ubuntu/mailpit",
    "/var/lib/firm-mail-bridge",
    "/var/lib/docker/volumes",
    "/var/lib/ocarun",
    "/var/lib/fwupd",
    "/var/lib/PackageKit",
]
for hdir in glob.glob("/home/*") + glob.glob("/var/lib/docker/volumes/*/_data"):
    oc = os.path.join(hdir, ".local", "share", "opencode")
    if os.path.isdir(oc):
        roots.append(oc)

skip_dirs = {
    "node_modules", ".git", "__pycache__", "Frozen-Archives", "snapshots",
    "file-sync", "artifacts", "proot-repo", "projects", "workspaces", "music",
}
seen_real = set()
files = []

for root in roots:
    if not os.path.isdir(root):
        continue
    is_vol = root == "/var/lib/docker/volumes"
    for cur, dirs, names in os.walk(root):
        if is_vol:
            rel = os.path.relpath(cur, root)
            depth = 0 if rel == "." else len(rel.split(os.sep))
            if depth >= 3:
                dirs[:] = []
            else:
                dirs[:] = [d for d in dirs if d not in skip_dirs and not d.startswith(".")]
        else:
            dirs[:] = [d for d in dirs if d not in skip_dirs and not d.startswith(".cache")]
        for fn in names:
            low = fn.lower()
            if not (low.endswith(".db") or low.endswith(".sqlite") or low.endswith(".sqlite3")):
                continue
            if ".bak" in low or "-wal" in low or "-shm" in low or "-journal" in low:
                continue
            full = os.path.join(cur, fn)
            real = os.path.realpath(full)
            if real in seen_real or not os.path.isfile(real):
                continue
            seen_real.add(real)
            try:
                st = os.stat(real)
            except Exception:
                continue
            wal_bytes = os.path.getsize(real + "-wal") if os.path.isfile(real + "-wal") else 0
            shm_bytes = os.path.getsize(real + "-shm") if os.path.isfile(real + "-shm") else 0
            kind = classify_file(real)
            sq = inspect_sqlite(real) if kind == "sqlite" else {}
            files.append({
                "path": full,
                "real_path": real,
                "filename": fn,
                "kind": kind,
                "main_bytes": st.st_size,
                "wal_bytes": wal_bytes,
                "shm_bytes": shm_bytes,
                "total_bytes": st.st_size + wal_bytes + shm_bytes,
                "mtime": st.st_mtime,
                "uid": st.st_uid,
                "gid": st.st_gid,
                "sqlite": sq,
            })

procs = subprocess.getoutput("ps -eo user,pid,args | grep -iE 'postgres.* -D |redis-server' | grep -v grep")
print(json.dumps({
    "host": get_host_stats(),
    "containers": get_containers(),
    "files": files,
    "procs": procs.splitlines(),
}))
"""


def run_node_python(node_id: str, script: str, stdin_payload: Optional[str] = None, timeout: int = 20) -> str:
    node = next((n for n in NODES if n["id"] == node_id), None)
    if not node:
        raise RuntimeError(f"Unknown node {node_id}")
    b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
    wrapper = (
        f"import base64, io, sys; "
        f"sys.stdin = io.StringIO({json.dumps(stdin_payload or '')}); "
        f"exec(compile(base64.b64decode({b64!r}).decode('utf-8'), '<node_exec>', 'exec'))"
    )
    cmd = (
        ["python3", "-"]
        if node["ssh"] is None
        else ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", node["ssh"], "sudo", "-n", "python3", "-"]
    )
    p = subprocess.run(cmd, input=wrapper, text=True, capture_output=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError((p.stderr or p.stdout or f"Exit {p.returncode}").strip())
    return p.stdout


def probe_node(node_cfg: Dict[str, Any]) -> Dict[str, Any]:
    if node_cfg["ssh"] is None:
        p = subprocess.run(["python3", "-"], input=NODE_PROBE_SCRIPT, text=True, capture_output=True, timeout=25)
    else:
        p = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", node_cfg["ssh"], "sudo", "-n", "python3", "-"],
            input=NODE_PROBE_SCRIPT,
            text=True,
            capture_output=True,
            timeout=25,
        )
    if p.returncode != 0:
        raise RuntimeError((p.stderr or p.stdout or f"SSH exit {p.returncode}").strip())
    return json.loads(p.stdout)


def _paperclip_pg_pass() -> str:
    cfg_path = "/home/ubuntu/Workspace/paperclip/data/instances/default/config.json"
    if os.path.exists(cfg_path):
        try:
            d = json.load(open(cfg_path, "r", encoding="utf-8"))
            pw = (d.get("database") or {}).get("embeddedPostgresPassword")
            if pw:
                return pw
        except Exception:
            pass
    return "paperclip"


def run_paperclip_pg_js(database: str, sql: str, params_json: str = "[]") -> Dict[str, Any]:
    pw = _paperclip_pg_pass()
    js = f"""
const pg = require('/app/node_modules/.pnpm/pg@8.18.0/node_modules/pg');
const client = new pg.Client({{
  host: '127.0.0.1',
  port: 54329,
  user: 'paperclip',
  password: {json.dumps(pw)},
  database: {json.dumps(database)},
  statement_timeout: 12000,
}});
(async () => {{
  try {{
    await client.connect();
    const t0 = Date.now();
    const res = await client.query({json.dumps(sql)}, {params_json});
    const out = {{
      command: res.command || 'OK',
      rowCount: res.rowCount ?? (res.rows ? res.rows.length : 0),
      fields: (res.fields || []).map(f => f.name),
      rows: res.rows || [],
      duration_ms: Date.now() - t0,
    }};
    console.log(JSON.stringify(out));
    await client.end();
  }} catch (err) {{
    console.error(err.message || String(err));
    try {{ await client.end(); }} catch (_) {{}}
    process.exit(1);
  }}
}})();
"""
    p = subprocess.run(["docker", "exec", "-i", "paperclip", "node", "-"], input=js, text=True, capture_output=True, timeout=20)
    if p.returncode != 0:
        raise RuntimeError((p.stderr or p.stdout or "Postgres query error").strip())
    return json.loads(p.stdout)


def run_redis_cli(container: str, args: List[str]) -> str:
    p = subprocess.run(["docker", "exec", container, "redis-cli", *args], text=True, capture_output=True, timeout=10)
    if p.returncode != 0:
        raise RuntimeError((p.stderr or p.stdout or "Redis error").strip())
    return p.stdout


def _dir_size_bytes(path: str) -> int:
    total = 0
    if not os.path.isdir(path):
        return 0
    for r, _, fs in os.walk(path):
        for fn in fs:
            try:
                total += os.path.getsize(os.path.join(r, fn))
            except Exception:
                pass
    return total


def _service_url_hint(svc: str) -> str:
    urls = {
        "uptime-kuma": "https://status.rohan.run.place",
        "paperclip": "https://paperclip.rohan.run.place",
        "lldap": "https://user.rohan.run.place",
        "authelia": "https://auth.rohan.run.place",
        "authelia-redis": "https://auth.rohan.run.place",
        "snappymail": "https://mail.rohan.run.place",
        "portainer": "https://portainer.rohan.run.place",
        "adguard": "https://firewall.rohan.run.place",
        "browser-gateway": "https://myapps.rohan.run.place",
        "homelab-jobs": "https://jobs.rohan.run.place",
        "homelab-db-explorer": "https://db.rohan.run.place",
        "ai-gateway": "https://ai.rohan.run.place",
        "ai-gateway-ai-gateway": "https://ai.rohan.run.place",
        "mailpit": "https://mailpit.rohan.run.place",
        "koel": "https://koel.rohan.run.place",
        "ff-rohan": "https://browser.rohan.run.place",
        "opencode": "https://opencode-host.rohan.run.place",
    }
    return urls.get(svc, "")


def attribute_service(node_id: str, path: str, containers: List[Dict[str, Any]]) -> Dict[str, Any]:
    real = os.path.realpath(path) if node_id == "a1" else path
    if "/authelia/data/lldap/" in real:
        return {"service": "lldap", "service_kind": "docker", "service_image": "nitnelave/lldap:latest", "service_status": "active", "container_mount": "/data", "url": _service_url_hint("lldap")}
    if "/authelia/data/mailpit/" in real:
        return {"service": "mailpit-legacy-a1", "service_kind": "archive", "service_image": "migrated -> micro-1", "service_status": "archived", "container_mount": "", "url": "https://mailpit.rohan.run.place"}
    best = None
    best_len = -1
    for c in containers:
        for m in c.get("mounts") or []:
            src = m.get("source") or ""
            if src and (real == src or real.startswith(src + "/")) and len(src) > best_len:
                best = (c, m)
                best_len = len(src)
    if best:
        c, m = best
        return {
            "service": c["name"],
            "service_kind": "docker",
            "service_image": c["image"],
            "service_status": c["status"],
            "container_mount": m.get("dest", ""),
            "url": _service_url_hint(c["name"]),
        }

    # Host / systemd / workspace / user attribution
    if "/var/lib/firm-mail-bridge/" in path:
        return {"service": "homelab-agent-mail-bridge", "service_kind": "systemd", "service_image": "homelab-agent-mail-bridge.service", "service_status": "active", "container_mount": "", "url": "https://paperclip.rohan.run.place"}
    if "/Workspace/jobs/" in path:
        return {"service": "homelab-jobs", "service_kind": "systemd", "service_image": "homelab-jobs.service", "service_status": "active", "container_mount": "", "url": "https://jobs.rohan.run.place"}
    if "/Workspace/db-explorer/" in path:
        return {"service": "homelab-db-explorer", "service_kind": "systemd", "service_image": "homelab-db-explorer.service", "service_status": "active", "container_mount": "", "url": "https://db.rohan.run.place"}
    if "/authelia/data/mailpit/" in path:
        return {"service": "mailpit-legacy-a1", "service_kind": "archive", "service_image": "migrated -> micro-1", "service_status": "archived", "container_mount": "", "url": "https://mailpit.rohan.run.place"}
    if "/.local/share/opencode/" in path:
        parts = path.split("/")
        owner = parts[2] if len(parts) > 2 and parts[1] == "home" else "host"
        return {"service": f"opencode ({owner})", "service_kind": "host-agent", "service_image": f"OpenCode DB · user={owner}", "service_status": "active", "container_mount": "", "url": "https://opencode-host.rohan.run.place"}
    if "/var/lib/ocarun/" in path or "/var/lib/fwupd/" in path or "/var/lib/PackageKit/" in path:
        pkg = path.split("/")[3] if len(path.split("/")) > 3 else "system"
        return {"service": f"system-{pkg}", "service_kind": "os-daemon", "service_image": "Ubuntu / OCI host daemon", "service_status": "system", "container_mount": "", "url": ""}
    parent = os.path.basename(os.path.dirname(path))
    return {"service": parent or "host", "service_kind": "host", "service_image": "Host SQLite file", "service_status": "host", "container_mount": "", "url": ""}


def scan_cluster(actor: str = "system") -> Dict[str, Any]:
    t0 = time.time()
    node_results: List[Dict[str, Any]] = []
    discovered: List[Dict[str, Any]] = []

    for n in NODES:
        nid = n["id"]
        try:
            pdata = probe_node(n)
            containers = pdata.get("containers") or []
            host_info = pdata.get("host") or {}
            node_results.append({
                "id": nid,
                "label": n["label"],
                "tailscale": n["tailscale"],
                "arch": n["arch"],
                "status": "online",
                "host": host_info,
                "containers": len(containers),
                "error": "",
            })
        except Exception as exc:
            node_results.append({
                "id": nid,
                "label": n["label"],
                "tailscale": n["tailscale"],
                "arch": n["arch"],
                "status": "error",
                "host": {},
                "containers": 0,
                "error": str(exc),
            })
            continue

        # 1. File-based DBs (SQLite + BoltDB)
        for f in pdata.get("files") or []:
            kind = f.get("kind", "unknown")
            if kind == "unknown":
                continue
            attr = attribute_service(nid, f["path"], containers)
            sq = f.get("sqlite") or {}
            status = "healthy"
            if sq.get("error"):
                status = "locked" if "lock" in sq["error"].lower() else "warning"
            elif kind == "boltdb":
                status = "boltdb"
            elif f.get("wal_bytes", 0) > max(10 * 1024 * 1024, f.get("main_bytes", 0) * 0.5):
                status = "wal-heavy"

            display_name = f"{attr['service']} / {f['filename']}"
            discovered.append({
                "id": _db_id(nid, kind, f["real_path"]),
                "name": display_name,
                "db_name": f["filename"],
                "node": nid,
                "engine": "SQLite 3" if kind == "sqlite" else "BoltDB",
                "engine_key": kind,
                "service": attr["service"],
                "service_kind": attr["service_kind"],
                "service_image": attr["service_image"],
                "service_status": attr["service_status"],
                "url": attr["url"],
                "path": f["real_path"],
                "container_mount": attr["container_mount"],
                "main_bytes": f["main_bytes"],
                "wal_bytes": f["wal_bytes"],
                "shm_bytes": f["shm_bytes"],
                "total_bytes": f["total_bytes"],
                "total_human": fmt_bytes(f["total_bytes"]),
                "wal_human": fmt_bytes(f["wal_bytes"]) if f["wal_bytes"] else "0 B",
                "objects_count": sq.get("table_count"),
                "objects_label": "tables/views" if kind == "sqlite" else "buckets",
                "journal_mode": sq.get("journal_mode") or ("bolt" if kind == "boltdb" else "—"),
                "mtime": datetime.datetime.fromtimestamp(f["mtime"], datetime.timezone.utc).isoformat() if f.get("mtime") else "",
                "status": status,
                "queryable": kind == "sqlite",
                "meta": sq,
            })

        # 2. Live PostgreSQL instances (Paperclip embedded PG on a1)
        if nid == "a1":
            for c in containers:
                if c["name"] == "paperclip" and c["running"]:
                    try:
                        pg_dbs = run_paperclip_pg_js(
                            "paperclip",
                            """
                            SELECT d.datname,
                                   pg_database_size(d.datname) AS size_bytes,
                                   COALESCE(s.numbackends, 0) AS backends,
                                   COALESCE(s.xact_commit, 0) AS commits,
                                   COALESCE(s.blks_hit, 0) AS blks_hit,
                                   COALESCE(s.blks_read, 0) AS blks_read
                            FROM pg_database d
                            LEFT JOIN pg_stat_database s ON s.datname = d.datname
                            WHERE NOT d.datistemplate
                            ORDER BY pg_database_size(d.datname) DESC
                            """,
                        )
                        pg_data_dir = "/home/ubuntu/Workspace/paperclip/data/instances/default/db"
                        pg_wal_bytes = _dir_size_bytes(os.path.join(pg_data_dir, "pg_wal"))
                        for r in pg_dbs.get("rows") or []:
                            dname = r["datname"]
                            tbl_res = run_paperclip_pg_js(
                                dname,
                                "SELECT count(*)::int AS cnt FROM information_schema.tables WHERE table_schema='public'",
                            )
                            tcnt = (tbl_res.get("rows") or [{}])[0].get("cnt", 0)
                            sz = int(r["size_bytes"] or 0)
                            discovered.append({
                                "id": _db_id("a1", "postgres", f"paperclip:54329/{dname}"),
                                "name": f"paperclip / {dname}",
                                "db_name": dname,
                                "node": "a1",
                                "engine": "PostgreSQL 18",
                                "engine_key": "postgres",
                                "service": "paperclip",
                                "service_kind": "docker",
                                "service_image": c["image"],
                                "service_status": c["status"],
                                "url": _service_url_hint("paperclip"),
                                "path": f"127.0.0.1:54329/{dname} ({pg_data_dir})",
                                "container_mount": "/paperclip/instances/default/db",
                                "main_bytes": sz,
                                "wal_bytes": pg_wal_bytes,
                                "shm_bytes": 0,
                                "total_bytes": sz + pg_wal_bytes,
                                "total_human": fmt_bytes(sz + pg_wal_bytes),
                                "wal_human": fmt_bytes(pg_wal_bytes),
                                "objects_count": tcnt,
                                "objects_label": "tables",
                                "journal_mode": f"pg_wal ({int(r['backends'] or 0)} conn)",
                                "mtime": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                                "status": "healthy",
                                "queryable": True,
                                "meta": {
                                    "container": "paperclip",
                                    "host": "127.0.0.1",
                                    "port": 54329,
                                    "database": dname,
                                    "backends": int(r["backends"] or 0),
                                    "commits": int(r["commits"] or 0),
                                    "pg_data_dir": pg_data_dir,
                                },
                            })
                    except Exception as exc:
                        log.warning("Postgres discovery error: %s", exc)

                if c["name"] == "authelia-redis" and c["running"]:
                    try:
                        info_raw = run_redis_cli("authelia-redis", ["INFO"])
                        kv: Dict[str, str] = {}
                        for line in info_raw.splitlines():
                            if ":" in line and not line.startswith("#"):
                                k, v = line.split(":", 1)
                                kv[k.strip()] = v.strip()
                        used_mem = int(kv.get("used_memory") or 0)
                        max_mem = int(kv.get("maxmemory") or 0)
                        total_keys = 0
                        dbs_found = []
                        for k, v in sorted(kv.items()):
                            if re.match(r"^db\d+$", k):
                                dinfo = dict(part.split("=", 1) for part in v.split(",") if "=" in part)
                                kc = int(dinfo.get("keys") or 0)
                                total_keys += kc
                                dbs_found.append(f"{k}:{kc}")
                        discovered.append({
                            "id": _db_id("a1", "redis", "authelia-redis:6379"),
                            "name": "authelia-redis / db0",
                            "db_name": "db0",
                            "node": "a1",
                            "engine": f"Redis {kv.get('redis_version', '7')}",
                            "engine_key": "redis",
                            "service": "authelia-redis",
                            "service_kind": "docker",
                            "service_image": c["image"],
                            "service_status": c["status"],
                            "url": _service_url_hint("authelia"),
                            "path": "172.18.0.5:6379 (in-memory)",
                            "container_mount": "/data",
                            "main_bytes": used_mem,
                            "wal_bytes": 0,
                            "shm_bytes": 0,
                            "total_bytes": used_mem,
                            "total_human": fmt_bytes(used_mem),
                            "wal_human": f"cap {fmt_bytes(max_mem)}" if max_mem else "no cap",
                            "objects_count": total_keys,
                            "objects_label": "keys",
                            "journal_mode": kv.get("maxmemory_policy", "allkeys-lru"),
                            "mtime": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                            "status": "healthy",
                            "queryable": True,
                            "meta": {
                                "container": "authelia-redis",
                                "version": kv.get("redis_version", ""),
                                "used_memory_human": kv.get("used_memory_human", ""),
                                "maxmemory_human": kv.get("maxmemory_human", ""),
                                "connected_clients": int(kv.get("connected_clients") or 0),
                                "uptime_days": int(kv.get("uptime_in_days") or 0),
                                "keyspaces": dbs_found,
                            },
                        })
                    except Exception as exc:
                        log.warning("Redis discovery error: %s", exc)

    discovered.sort(key=lambda d: (-int(d.get("total_bytes") or 0), d["node"], d["name"]))

    by_engine: Dict[str, int] = {}
    by_node: Dict[str, int] = {}
    total_bytes = 0
    total_wal = 0
    total_objects = 0
    for d in discovered:
        by_engine[d["engine_key"]] = by_engine.get(d["engine_key"], 0) + 1
        by_node[d["node"]] = by_node.get(d["node"], 0) + 1
        total_bytes += int(d.get("total_bytes") or 0)
        total_wal += int(d.get("wal_bytes") or 0)
        total_objects += int(d.get("objects_count") or 0)

    duration_ms = round((time.time() - t0) * 1000.0, 1)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    snapshot = {
        "scanned_at": now_iso,
        "scan_ms": duration_ms,
        "nodes": node_results,
        "databases": discovered,
        "summary": {
            "total_dbs": len(discovered),
            "nodes_online": sum(1 for n in node_results if n["status"] == "online"),
            "nodes_total": len(node_results),
            "total_bytes": total_bytes,
            "total_human": fmt_bytes(total_bytes),
            "wal_bytes": total_wal,
            "wal_human": fmt_bytes(total_wal),
            "total_objects": total_objects,
            "by_engine": by_engine,
            "by_node": by_node,
        },
    }

    with CACHE_LOCK:
        SCAN_CACHE.clear()
        SCAN_CACHE.update(snapshot)
        DB_MAP.clear()
        for d in discovered:
            DB_MAP[d["id"]] = d

    try:
        conn = sqlite3.connect(EXPLORER_DB, timeout=5)
        conn.execute(
            "INSERT INTO scan_history (ts, actor, total_dbs, total_bytes, duration_ms) VALUES (?,?,?,?,?)",
            (now_iso, actor, len(discovered), total_bytes, duration_ms),
        )
        conn.commit()
        conn.close()
    except Exception:
        pass
    return snapshot


def get_db_or_404(db_id: str) -> Dict[str, Any]:
    with CACHE_LOCK:
        if not DB_MAP:
            pass
        else:
            d = DB_MAP.get(db_id)
            if d:
                return d
    scan_cluster("auto")
    with CACHE_LOCK:
        d = DB_MAP.get(db_id)
        if not d:
            raise KeyError(f"Database '{db_id}' not found")
        return d


# ---------------------------------------------------------------------------
# Engine Operations: Overview, Schema/Objects, Browse, Query, Maintenance
# ---------------------------------------------------------------------------

def _sqlite_exec_script(node_id: str, path: str, mode: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    script = r"""
import json, sqlite3, sys, time
req = json.loads(sys.stdin.read())
path = req["path"]
action = req["action"]
ro = req.get("read_only", True)
uri = f"file:{path}?mode=ro" if ro else f"file:{path}"
conn = sqlite3.connect(uri, uri=True, timeout=5.0)
conn.row_factory = sqlite3.Row
if ro:
    conn.execute("PRAGMA query_only = ON")

t0 = time.time()
if action == "overview":
    pragmas = {}
    for p in ("journal_mode","page_size","page_count","freelist_count","auto_vacuum","cache_size","synchronous","schema_version","user_version","encoding"):
        try:
            pragmas[p] = conn.execute(f"PRAGMA {p}").fetchone()[0]
        except Exception as e:
            pragmas[p] = str(e)
    print(json.dumps({"pragmas": pragmas}))
elif action == "objects":
    rows = conn.execute(
        "SELECT name, type, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ).fetchall()
    tables, views, indexes = [], [], []
    # Optional dbstat sizes
    size_map = {}
    try:
        for sr in conn.execute("SELECT name, sum(pgsize) AS bytes FROM dbstat GROUP BY name"):
            size_map[sr["name"]] = int(sr["bytes"] or 0)
    except Exception:
        pass
    for r in rows:
        tname, ttype, tbl_name, sql_ddl = r["name"], r["type"], r["tbl_name"], r["sql"] or ""
        if ttype in ("table", "view"):
            rc = None
            try:
                rc = conn.execute(f'SELECT count(*) FROM "{tname}"').fetchone()[0]
            except Exception:
                pass
            cols = []
            try:
                for cr in conn.execute(f'PRAGMA table_info("{tname}")'):
                    cols.append({"name": cr[1], "type": cr[2] or "ANY", "notnull": bool(cr[3]), "default": cr[4], "pk": bool(cr[5])})
            except Exception:
                pass
            entry = {"name": tname, "type": ttype, "rows": rc, "bytes": size_map.get(tname), "columns": cols, "ddl": sql_ddl}
            if ttype == "table":
                tables.append(entry)
            else:
                views.append(entry)
        elif ttype == "index":
            indexes.append({"name": tname, "table": tbl_name, "ddl": sql_ddl})
    print(json.dumps({"tables": tables, "views": views, "indexes": indexes}))
elif action == "browse":
    tbl = req["table"]
    page = max(1, int(req.get("page", 1)))
    ps = min(200, max(1, int(req.get("page_size", 50))))
    sort = req.get("sort") or ""
    sdir = "DESC" if str(req.get("dir","asc")).upper() == "DESC" else "ASC"
    search = (req.get("search") or "").strip()
    cols = [c[1] for c in conn.execute(f'PRAGMA table_info("{tbl}")')]
    if not cols:
        raise RuntimeError(f"Table '{tbl}' not found")
    where_sql = ""
    params = []
    if search:
        likes = [f'CAST("{c}" AS TEXT) LIKE ?' for c in cols[:12]]
        where_sql = " WHERE " + " OR ".join(likes)
        params = [f"%{search}%"] * len(likes)
    total = conn.execute(f'SELECT count(*) FROM "{tbl}"{where_sql}', params).fetchone()[0]
    order_sql = f' ORDER BY "{sort}" {sdir}' if sort in cols else ""
    offset = (page - 1) * ps
    cur = conn.execute(f'SELECT * FROM "{tbl}"{where_sql}{order_sql} LIMIT ? OFFSET ?', [*params, ps, offset])
    raw_rows = cur.fetchall()
    out_rows = [[str(v) if isinstance(v, (bytes, bytearray)) else v for v in tuple(r)] for r in raw_rows]
    print(json.dumps({"columns": cols, "rows": out_rows, "total": total, "page": page, "page_size": ps, "duration_ms": round((time.time()-t0)*1000, 2)}))
elif action == "query":
    sql = req["sql"].strip()
    limit = min(500, int(req.get("limit", 500)))
    cur = conn.execute(sql)
    if cur.description is not None:
        cols = [d[0] for d in cur.description]
        fetched = cur.fetchmany(limit + 1)
        truncated = len(fetched) > limit
        fetched = fetched[:limit]
        out_rows = [[(f"<{len(v)} bytes blob>" if isinstance(v, (bytes, bytearray)) else v) for v in tuple(r)] for r in fetched]
        print(json.dumps({"columns": cols, "rows": out_rows, "row_count": len(out_rows), "truncated": truncated, "duration_ms": round((time.time()-t0)*1000, 2)}))
    else:
        if not ro:
            conn.commit()
        print(json.dumps({"columns": ["status","changes"], "rows": [["OK", cur.rowcount]], "row_count": max(0, cur.rowcount), "truncated": False, "duration_ms": round((time.time()-t0)*1000, 2)}))
elif action == "maintenance":
    op = req["op"]
    if op == "quick_check":
        res = [r[0] for r in conn.execute("PRAGMA quick_check").fetchall()]
        msg = ", ".join(res)
    elif op == "integrity_check":
        res = [r[0] for r in conn.execute("PRAGMA integrity_check").fetchall()]
        msg = ", ".join(res)
    elif op == "wal_checkpoint":
        row = tuple(conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone())
        msg = f"busy={row[0]}, log_frames={row[1]}, checkpointed={row[2]}"
    elif op == "analyze":
        conn.execute("ANALYZE")
        conn.commit()
        msg = "ANALYZE completed"
    elif op == "vacuum":
        conn.execute("VACUUM")
        conn.commit()
        msg = "VACUUM completed"
    else:
        raise RuntimeError(f"Unsupported op {op}")
    print(json.dumps({"message": msg, "duration_ms": round((time.time()-t0)*1000, 2)}))
conn.close()
"""
    payload_copy = dict(payload)
    payload_copy["path"] = path
    payload_copy["action"] = mode
    out = run_node_python(node_id, script, stdin_payload=json.dumps(payload_copy))
    return json.loads(out)


def is_read_only_sql(sql: str) -> bool:
    s = re.sub(r"/\*.*?\*/", " ", sql, flags=re.S)
    s = re.sub(r"--[^\n]*", " ", s)
    s = s.strip().rstrip(";").strip()
    if not s:
        return False
    # Reject multiple semicolon-separated statements in safe mode
    if ";" in s:
        return False
    first = s.split(None, 1)[0].upper()
    if first not in ("SELECT", "WITH", "EXPLAIN", "PRAGMA", "SHOW"):
        return False
    # Reject write PRAGMAs if value assigned
    if first == "PRAGMA" and "=" in s and "QUERY_ONLY" not in s.upper():
        return False
    # Reject destructive CTE keywords
    if first == "WITH" and re.search(r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|GRANT|REVOKE)\b", s, re.I):
        return False
    return True


def op_overview(db: Dict[str, Any]) -> Dict[str, Any]:
    eng = db["engine_key"]
    files = []
    if eng in ("sqlite", "boltdb"):
        files = [
            {"file": "Main DB", "path": db["path"], "bytes": db["main_bytes"], "human": fmt_bytes(db["main_bytes"])},
        ]
        if db.get("wal_bytes"):
            files.append({"file": "WAL Sidecar (-wal)", "path": db["path"] + "-wal", "bytes": db["wal_bytes"], "human": fmt_bytes(db["wal_bytes"])})
        if db.get("shm_bytes"):
            files.append({"file": "SHM Sidecar (-shm)", "path": db["path"] + "-shm", "bytes": db["shm_bytes"], "human": fmt_bytes(db["shm_bytes"])})
        diag = _sqlite_exec_script(db["node"], db["path"], "overview", {"read_only": True}) if eng == "sqlite" else {"pragmas": {"format": "bbolt / BoltDB (key-value binary store)"}}
        return {"db": db, "files": files, "diagnostics": diag.get("pragmas", diag)}

    if eng == "postgres":
        dname = db["meta"]["database"]
        st = run_paperclip_pg_js(
            dname,
            """
            SELECT current_database() AS database,
                   version() AS version,
                   pg_size_pretty(pg_database_size(current_database())) AS db_size,
                   (SELECT count(*)::int FROM pg_stat_activity WHERE datname = current_database()) AS connections,
                   (SELECT count(*)::int FROM information_schema.tables WHERE table_schema='public') AS public_tables,
                   (SELECT setting FROM pg_settings WHERE name='max_connections') AS max_connections,
                   (SELECT setting FROM pg_settings WHERE name='shared_buffers') AS shared_buffers
            """,
        )
        diag = (st.get("rows") or [{}])[0]
        files = [
            {"file": "PG Database", "path": f"/paperclip/instances/default/db ({dname})", "bytes": db["main_bytes"], "human": fmt_bytes(db["main_bytes"])},
            {"file": "WAL Directory (pg_wal)", "path": os.path.join(db["meta"]["pg_data_dir"], "pg_wal"), "bytes": db["wal_bytes"], "human": fmt_bytes(db["wal_bytes"])},
        ]
        return {"db": db, "files": files, "diagnostics": diag}

    if eng == "redis":
        info_raw = run_redis_cli("authelia-redis", ["INFO"])
        picked = {}
        wanted = {"redis_version","uptime_in_days","connected_clients","used_memory_human","used_memory_rss_human","maxmemory_human","maxmemory_policy","total_commands_processed","keyspace_hits","keyspace_misses","evicted_keys","expired_keys","db0"}
        for line in info_raw.splitlines():
            if ":" in line and not line.startswith("#"):
                k, v = line.split(":", 1)
                if k.strip() in wanted or k.strip().startswith("db"):
                    picked[k.strip()] = v.strip()
        files = [
            {"file": "In-Memory RAM Store", "path": "authelia-redis:6379", "bytes": db["main_bytes"], "human": fmt_bytes(db["main_bytes"])},
        ]
        return {"db": db, "files": files, "diagnostics": picked}

    return {"db": db, "files": [], "diagnostics": {}}


def op_objects(db: Dict[str, Any], pattern: str = "*", limit: int = 100) -> Dict[str, Any]:
    eng = db["engine_key"]
    if eng == "sqlite":
        return _sqlite_exec_script(db["node"], db["path"], "objects", {"read_only": True})
    if eng == "boltdb":
        return {"tables": [], "views": [], "indexes": [], "note": "BoltDB key-value file (inspect container via Portainer / host)."}
    if eng == "postgres":
        dname = db["meta"]["database"]
        tbl_res = run_paperclip_pg_js(
            dname,
            """
            SELECT c.relname AS name,
                   CASE c.relkind WHEN 'r' THEN 'table' WHEN 'p' THEN 'table' ELSE 'view' END AS type,
                   GREATEST(c.reltuples::bigint, 0) AS est_rows,
                   pg_total_relation_size(c.oid)::bigint AS total_bytes,
                   pg_indexes_size(c.oid)::bigint AS index_bytes
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relkind IN ('r','p','v','m')
            ORDER BY pg_total_relation_size(c.oid) DESC, c.relname
            """,
        )
        col_res = run_paperclip_pg_js(
            dname,
            """
            SELECT table_name, column_name, data_type, is_nullable, column_default
            FROM information_schema.columns
            WHERE table_schema = 'public'
            ORDER BY table_name, ordinal_position
            """,
        )
        idx_res = run_paperclip_pg_js(
            dname,
            "SELECT indexname AS name, tablename AS \"table\", indexdef AS ddl FROM pg_indexes WHERE schemaname='public' ORDER BY tablename, indexname",
        )
        cols_by_tbl: Dict[str, List[Dict[str, Any]]] = {}
        for c in col_res.get("rows") or []:
            cols_by_tbl.setdefault(c["table_name"], []).append({
                "name": c["column_name"],
                "type": c["data_type"],
                "notnull": c["is_nullable"] == "NO",
                "default": c["column_default"],
                "pk": False,
            })
        tables, views = [], []
        for r in tbl_res.get("rows") or []:
            entry = {
                "name": r["name"],
                "type": r["type"],
                "rows": int(r["est_rows"] or 0),
                "bytes": int(r["total_bytes"] or 0),
                "columns": cols_by_tbl.get(r["name"], []),
                "ddl": "",
            }
            if r["type"] == "table":
                tables.append(entry)
            else:
                views.append(entry)
        return {"tables": tables, "views": views, "indexes": idx_res.get("rows") or []}

    if eng == "redis":
        pat = (pattern or "*").strip() or "*"
        scan_out = run_redis_cli("authelia-redis", ["SCAN", "0", "MATCH", pat, "COUNT", str(min(250, max(20, limit * 2)))])
        lines = [l for l in scan_out.splitlines() if l.strip()]
        keys = lines[1:limit + 1] if len(lines) > 1 else []
        items = []
        for k in keys:
            ktype = run_redis_cli("authelia-redis", ["TYPE", k]).strip()
            ttl = run_redis_cli("authelia-redis", ["TTL", k]).strip()
            mem = run_redis_cli("authelia-redis", ["MEMORY", "USAGE", k]).strip()
            preview = ""
            if ktype == "string":
                preview = run_redis_cli("authelia-redis", ["GET", k]).strip()[:120]
            items.append({"key": k, "type": ktype, "ttl": ttl, "bytes": int(mem) if mem.isdigit() else None, "preview": preview})
        return {"keys": items, "pattern": pat}

    return {"tables": [], "views": [], "indexes": []}


def op_browse(db: Dict[str, Any], table: str, page: int, page_size: int, sort: str, sort_dir: str, search: str) -> Dict[str, Any]:
    if not IDENT_RE.match(table or ""):
        raise RuntimeError("Invalid table identifier")
    eng = db["engine_key"]
    if eng == "sqlite":
        return _sqlite_exec_script(
            db["node"],
            db["path"],
            "browse",
            {"read_only": True, "table": table, "page": page, "page_size": page_size, "sort": sort, "dir": sort_dir, "search": search},
        )
    if eng == "postgres":
        dname = db["meta"]["database"]
        col_res = run_paperclip_pg_js(
            dname,
            "SELECT column_name FROM information_schema.columns WHERE table_schema='public' AND table_name=$1 ORDER BY ordinal_position",
            json.dumps([table]),
        )
        cols = [r["column_name"] for r in (col_res.get("rows") or [])]
        if not cols:
            raise RuntimeError(f"Table '{table}' not found")
        where_sql = ""
        params: List[Any] = []
        if search.strip():
            likes = [f'CAST("{c}" AS TEXT) ILIKE $1' for c in cols[:12]]
            where_sql = " WHERE " + " OR ".join(likes)
            params = [f"%{search.strip()}%"]
        cnt_res = run_paperclip_pg_js(dname, f'SELECT count(*)::int AS cnt FROM "{table}"{where_sql}', json.dumps(params))
        total = int((cnt_res.get("rows") or [{}])[0].get("cnt") or 0)
        sdir = "DESC" if str(sort_dir).upper() == "DESC" else "ASC"
        order_sql = f' ORDER BY "{sort}" {sdir}' if sort in cols else ""
        ps = min(200, max(1, page_size))
        offset = (max(1, page) - 1) * ps
        p_idx1 = len(params) + 1
        p_idx2 = len(params) + 2
        row_res = run_paperclip_pg_js(
            dname,
            f'SELECT * FROM "{table}"{where_sql}{order_sql} LIMIT ${p_idx1} OFFSET ${p_idx2}',
            json.dumps([*params, ps, offset]),
        )
        out_rows = [[r.get(c) for c in cols] for r in (row_res.get("rows") or [])]
        return {"columns": cols, "rows": out_rows, "total": total, "page": page, "page_size": ps, "duration_ms": row_res.get("duration_ms", 0)}
    raise RuntimeError(f"Table browsing not supported for {db['engine']}")


def op_query(db: Dict[str, Any], command: str, allow_write: bool, actor: str) -> Dict[str, Any]:
    eng = db["engine_key"]
    cmd = (command or "").strip()
    if not cmd:
        raise RuntimeError("Command cannot be empty")
    mode = "write" if allow_write else "read"
    t0 = time.time()

    try:
        if eng == "sqlite":
            if not allow_write and not is_read_only_sql(cmd):
                raise RuntimeError("Safe Read-Only mode allows single SELECT / WITH / EXPLAIN / PRAGMA statements. Enable Write Mode to execute mutations.")
            res = _sqlite_exec_script(db["node"], db["path"], "query", {"read_only": not allow_write, "sql": cmd, "limit": 500})
            record_audit(actor, db, cmd, mode, "ok", res.get("row_count", 0), res.get("duration_ms", 0))
            return res

        if eng == "postgres":
            dname = db["meta"]["database"]
            if not allow_write and not is_read_only_sql(cmd):
                raise RuntimeError("Safe Read-Only mode allows single SELECT / WITH / EXPLAIN / SHOW statements. Enable Write Mode to execute mutations.")
            res = run_paperclip_pg_js(dname, cmd)
            fields = res.get("fields") or []
            raw_rows = res.get("rows") or []
            if fields:
                truncated = len(raw_rows) > 500
                raw_rows = raw_rows[:500]
                out_rows = [[r.get(f) for f in fields] for r in raw_rows]
                out = {"columns": fields, "rows": out_rows, "row_count": len(out_rows), "truncated": truncated, "duration_ms": res.get("duration_ms", 0)}
            else:
                out = {"columns": ["command", "rowCount"], "rows": [[res.get("command", "OK"), res.get("rowCount", 0)]], "row_count": int(res.get("rowCount") or 0), "truncated": False, "duration_ms": res.get("duration_ms", 0)}
            record_audit(actor, db, cmd, mode, "ok", out["row_count"], out["duration_ms"])
            return out

        if eng == "redis":
            tokens = shlex.split(cmd)
            if not tokens:
                raise RuntimeError("Empty Redis command")
            verb = tokens[0].upper()
            ro_verbs = {"PING", "INFO", "DBSIZE", "KEYS", "SCAN", "TYPE", "TTL", "PTTL", "GET", "MGET", "EXISTS", "HGETALL", "HKEYS", "HLEN", "HGET", "LRANGE", "LLEN", "SMEMBERS", "SCARD", "ZRANGE", "ZCARD", "MEMORY", "RANDOMKEY"}
            blocked_always = {"SHUTDOWN", "DEBUG", "SLAVEOF", "REPLICAOF", "SAVE", "FLUSHALL", "CONFIG"}
            if verb == "CONFIG" and len(tokens) > 1 and tokens[1].upper() == "GET":
                pass
            elif verb in blocked_always:
                raise RuntimeError(f"Redis command '{verb}' is restricted for cluster stability.")
            elif not allow_write and verb not in ro_verbs:
                raise RuntimeError(f"Safe Read-Only mode blocked '{verb}'. Enable Write Mode to run Redis mutations.")
            raw = run_redis_cli("authelia-redis", tokens)
            lines = raw.splitlines()[:500]
            dur = round((time.time() - t0) * 1000.0, 2)
            out = {"columns": ["line", "output"], "rows": [[i + 1, l] for i, l in enumerate(lines)], "row_count": len(lines), "truncated": len(raw.splitlines()) > 500, "duration_ms": dur}
            record_audit(actor, db, cmd, mode, "ok", out["row_count"], dur)
            return out

        raise RuntimeError(f"Query execution not supported for {db['engine']}")
    except Exception as exc:
        record_audit(actor, db, cmd, mode, "error", 0, (time.time() - t0) * 1000.0, str(exc))
        raise


def op_maintenance(db: Dict[str, Any], op: str, actor: str) -> Dict[str, Any]:
    eng = db["engine_key"]
    t0 = time.time()
    is_mut = op in ("wal_checkpoint", "analyze", "vacuum", "bgsave")
    try:
        if eng == "sqlite":
            ro = op in ("quick_check", "integrity_check")
            res = _sqlite_exec_script(db["node"], db["path"], "maintenance", {"read_only": ro, "op": op})
        elif eng == "postgres":
            dname = db["meta"]["database"]
            if op == "analyze":
                r = run_paperclip_pg_js(dname, "ANALYZE")
                res = {"message": f"ANALYZE completed in {r['duration_ms']} ms", "duration_ms": r["duration_ms"]}
            elif op == "stat_activity":
                r = run_paperclip_pg_js(dname, "SELECT pid, usename, state, wait_event, left(query,120) AS query FROM pg_stat_activity WHERE datname = current_database()")
                res = {"message": f"{len(r.get('rows') or [])} active/idle connections", "rows": r.get("rows") or [], "duration_ms": r["duration_ms"]}
            else:
                raise RuntimeError(f"Unsupported Postgres op {op}")
        elif eng == "redis":
            if op == "bgsave":
                msg = run_redis_cli("authelia-redis", ["BGSAVE"]).strip()
                res = {"message": msg, "duration_ms": round((time.time() - t0) * 1000, 2)}
            elif op == "dbsize":
                msg = run_redis_cli("authelia-redis", ["DBSIZE"]).strip()
                res = {"message": f"DBSIZE = {msg}", "duration_ms": round((time.time() - t0) * 1000, 2)}
            else:
                raise RuntimeError(f"Unsupported Redis op {op}")
        else:
            raise RuntimeError(f"Maintenance not supported for {db['engine']}")

        record_audit(actor, db, f"MAINT:{op}", "write" if is_mut else "read", "ok", 1, res.get("duration_ms", 0))
        if is_mut:
            scan_cluster(actor)
        return res
    except Exception as exc:
        record_audit(actor, db, f"MAINT:{op}", "write" if is_mut else "read", "error", 0, (time.time() - t0) * 1000.0, str(exc))
        raise


# ---------------------------------------------------------------------------
# HTTP Server
# ---------------------------------------------------------------------------


BACKUPS_LOCK = threading.Lock()
BACKUPS_CACHE: Dict[str, Any] = {"scanned_at": None, "backups": [], "jobs": [], "summary": {}, "ts": 0.0}


def load_lldap_directory_map() -> Dict[str, Dict[str, Any]]:
    """Return bulk LLDAP user metadata keyed by lowercase user_id for backup ownership attribution."""
    directory: Dict[str, Dict[str, Any]] = {}
    if not os.path.isfile(LLDAP_DB_PATH):
        return directory
    try:
        conn = sqlite3.connect(f"file:{LLDAP_DB_PATH}?mode=ro", uri=True, timeout=2.0)
        users = conn.execute("SELECT user_id, display_name, email FROM users").fetchall()
        attrs_rows = conn.execute(
            "SELECT user_attribute_user_id, user_attribute_name, user_attribute_value FROM user_attributes WHERE user_attribute_name IN ('first_name','last_name','role','persona')"
        ).fetchall()
        grp_rows = conn.execute(
            """
            SELECT m.user_id, g.display_name
            FROM memberships m
            JOIN groups g ON g.group_id = m.group_id
            ORDER BY (SELECT count(*) FROM memberships m2 WHERE m2.group_id = g.group_id) ASC, g.group_id ASC
            """
        ).fetchall()
        conn.close()

        attr_map: Dict[str, Dict[str, str]] = {}
        for uid, name, val in attrs_rows:
            dec = _decode_lldap_attr(val)
            if isinstance(dec, bytes):
                dec = dec.decode("utf-8", errors="ignore").strip()
            else:
                dec = str(dec or "").strip()
            attr_map.setdefault(uid, {})[name] = dec

        gmap: Dict[str, List[str]] = {}
        for uid, gname in grp_rows:
            gmap.setdefault(uid, []).append(gname)

        for uid, disp, email in users:
            a = attr_map.get(uid, {})
            fn = a.get("first_name", "").strip()
            ln = a.get("last_name", "").strip()
            full = f"{fn} {ln}".strip() or (disp or uid)
            groups = gmap.get(uid, [])
            role = a.get("role", "").strip()
            if not role and a.get("persona", ""):
                role = a["persona"].split("—")[0].split(" - ")[0].strip()
            if not role:
                spec = [g for g in groups if not g.startswith("lldap_") and g != "users"]
                role = " · ".join(spec[:2]) if spec else "Firm User"
            directory[uid.lower()] = {
                "user_id": uid,
                "full_name": full,
                "email": email or f"{uid}@rohan.run.place",
                "role": role,
                "avatar_url": f"/api/avatar/{urllib.parse.quote(uid)}",
            }
    except Exception:
        pass
    return directory


REMOTE_BACKUP_SCAN_A1 = """
import glob, json, os, subprocess, datetime

items = []
jobs = []

def add_file(path, cat, owner_hint, svc, fmt, retention="", meta=None):
    try:
        st = os.stat(path)
    except Exception:
        return
    items.append({
        "id": f"a1:{cat}:{path}",
        "node": "a1",
        "name": os.path.basename(path),
        "path": path,
        "category": cat,
        "owner_hint": owner_hint,
        "service": svc,
        "format": fmt,
        "size_bytes": int(st.st_size),
        "mtime": datetime.datetime.fromtimestamp(st.st_mtime, tz=datetime.timezone.utc).isoformat(),
        "retention": retention,
        "meta": meta or {},
    })

ws_dir = "/home/ubuntu/Backups/user-workspaces"
if os.path.isdir(ws_dir):
    for p in sorted(glob.glob(os.path.join(ws_dir, "*.tar.zst*")), reverse=True):
        bn = os.path.basename(p)
        if bn.endswith(".sha256"):
            continue
        owner = bn.split("_")[0].split(".")[0].lower()
        add_file(p, "workspace", owner, f"workspace-{owner}", "tar.zst", "Daily (14d retention)", {"encrypted": False})

sec_dir = "/home/ubuntu/Memory/Infra/secrets"
if os.path.isdir(sec_dir):
    manifest_summary = ""
    mp = os.path.join(sec_dir, "MANIFEST.txt")
    if os.path.isfile(mp):
        try:
            lines = open(mp, "r", encoding="utf-8", errors="replace").read().splitlines()
            manifest_summary = f"{len([l for l in lines if l.strip() and not l.startswith('#')])} tracked secret entries"
        except Exception:
            pass
    pub = ""
    pp = os.path.join(sec_dir, "age.pub")
    if os.path.isfile(pp):
        try:
            pub = open(pp, "r", encoding="utf-8", errors="replace").read().strip()
        except Exception:
            pass
    for fn, fmt, ret in [
        ("homelab-secrets.tar.gz.age", "age+tar.gz", "Manual + Git / Encrypted"),
        ("MANIFEST.txt", "manifest", "Tracked metadata"),
    ]:
        fp = os.path.join(sec_dir, fn)
        if os.path.isfile(fp):
            add_file(fp, "secrets", "rohan", "firm-secrets-vault", fmt, ret, {"encrypted": fn.endswith(".age"), "age_pub": pub, "summary": manifest_summary})

for pat, cat, svc, owner, ret in [
    ("/home/ubuntu/.cache/a1-brain/snapshots/*.db", "snapshot", "db-snapshots", "rohan", "Point-in-time snapshot"),
    ("/home/ubuntu/Backups/*.bak*", "config", "firm-memory", "rohan", "Pre-migration backup"),
    ("/home/ubuntu/Backups/archive/**/*", "archive", "firm-backups", "admin", "Archived"),
    ("/var/backups/*.gz", "system", "os-dpkg-apt", "admin", "OS 7-day rolling"),
]:
    for p in sorted(glob.glob(pat, recursive=True), reverse=True)[:40]:
        if os.path.isfile(p):
            ext = "gz" if p.endswith(".gz") else ("sqlite" if p.endswith(".db") else "bak")
            add_file(p, cat, owner, svc, ext, ret)

try:
    out = subprocess.check_output(
        ["docker", "exec", "paperclip", "sh", "-c", "ls -la --time-style=+%s /paperclip/instances/default/data/backups/*.sql.gz 2>/dev/null || true"],
        text=True, timeout=6
    )
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 7 and parts[-1].endswith(".sql.gz"):
            sz = int(parts[4]) if parts[4].isdigit() else 0
            ts = int(parts[5]) if parts[5].isdigit() else 0
            fpath = parts[-1]
            items.append({
                "id": f"a1:snapshot:docker:paperclip:{fpath}",
                "node": "a1",
                "name": os.path.basename(fpath),
                "path": f"docker://paperclip{fpath}",
                "category": "snapshot",
                "owner_hint": "svc-paperclip",
                "service": "paperclip",
                "format": "sql.gz",
                "size_bytes": sz,
                "mtime": datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).isoformat() if ts else "",
                "retention": "Automated Postgres dump",
                "meta": {"container": "paperclip", "inner_path": fpath},
            })
except Exception:
    pass

def read_timer(unit, job_title, category, script_path, allow_trigger=False):
    svc = unit.replace(".timer", ".service")
    props_t = {}
    props_s = {}
    try:
        for line in subprocess.check_output(["systemctl", "show", unit, "-p", "ActiveState,SubState,Description,NextElapseUSecRealtime,LastTriggerUSec,UnitFileState"], text=True, timeout=4).splitlines():
            if "=" in line:
                k, v = line.split("=", 1); props_t[k] = v
        for line in subprocess.check_output(["systemctl", "show", svc, "-p", "ActiveState,SubState,Result,ExecMainStartTimestamp"], text=True, timeout=4).splitlines():
            if "=" in line:
                k, v = line.split("=", 1); props_s[k] = v
    except Exception:
        return
    if not props_t:
        return
    jobs.append({
        "id": f"a1:{unit}",
        "node": "a1",
        "unit": unit,
        "service_unit": svc,
        "title": job_title,
        "category": category,
        "description": props_t.get("Description", job_title),
        "active_state": props_t.get("ActiveState", "unknown"),
        "unit_state": props_t.get("UnitFileState", ""),
        "last_run": props_s.get("ExecMainStartTimestamp") or props_t.get("LastTriggerUSec") or "n/a",
        "next_run": props_t.get("NextElapseUSecRealtime") or "n/a",
        "last_result": props_s.get("Result") or "unknown",
        "script": script_path,
        "triggerable": allow_trigger,
    })

read_timer("workspace-backup.timer", "User Workspaces Backup (Daily)", "workspace", "/usr/local/bin/backup-user-workspaces.sh", True)
read_timer("homelab-ai-gateway-log-archive.timer", "AI Gateway Frozen Log Archiver", "archive", "/usr/local/bin/archive-ai-gateway-logs.sh", True)
read_timer("dpkg-db-backup.timer", "System Package DB Backup", "system", "systemd dpkg-db-backup.service", False)

jobs.append({
    "id": "a1:firm-secrets-vault",
    "node": "a1",
    "unit": "Memory/Infra/scripts/secrets.sh",
    "service_unit": "",
    "title": "Encrypted Firm Secrets Vault (age)",
    "category": "secrets",
    "description": "Age-encrypted tarball of SSL certs, OAuth tokens, DB credentials, Authelia & LLDAP secrets",
    "active_state": "ready",
    "unit_state": "manual/on-change",
    "last_run": next((it["mtime"] for it in items if it["service"] == "firm-secrets-vault"), "n/a"),
    "next_run": "On secret change / manual sync",
    "last_result": "success",
    "script": "/home/ubuntu/Memory/Infra/scripts/secrets.sh",
    "triggerable": False,
})
jobs.append({
    "id": "a1:paperclip-pg-backup",
    "node": "a1",
    "unit": "docker:paperclip",
    "service_unit": "",
    "title": "Paperclip PostgreSQL Auto-Backup",
    "category": "snapshot",
    "description": "Built-in Paperclip orchestrator Postgres dump (.sql.gz) inside container volume",
    "active_state": "active",
    "unit_state": "container-managed",
    "last_run": next((it["mtime"] for it in items if it["service"] == "paperclip"), "n/a"),
    "next_run": "Scheduled by Paperclip",
    "last_result": "success",
    "script": "container:/paperclip/instances/default/data/backups",
    "triggerable": False,
})

print(json.dumps({"items": items, "jobs": jobs}))
"""

REMOTE_BACKUP_SCAN_MICRO2 = """
import glob, json, os, datetime

items = []
base = "/home/ubuntu/Frozen-Archives"
if os.path.isdir(base):
    for root, dirs, files in os.walk(base):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for fn in sorted(files):
            if fn.endswith(".sha256"):
                continue
            p = os.path.join(root, fn)
            try:
                st = os.stat(p)
            except Exception:
                continue
            rel = os.path.relpath(p, base)
            svc = rel.split("/")[0] if "/" in rel else "frozen-archive"
            has_sha = os.path.isfile(p + ".sha256")
            sha_expected = ""
            if has_sha:
                try:
                    sha_expected = open(p + ".sha256").read().split()[0]
                except Exception:
                    pass
            fmt = "tar.zst" if fn.endswith(".tar.zst") else (fn.split(".")[-1] if "." in fn else "file")
            items.append({
                "id": f"micro-2:archive:{p}",
                "node": "micro-2",
                "name": fn,
                "path": p,
                "category": "archive",
                "owner_hint": "admin",
                "service": svc,
                "format": fmt,
                "size_bytes": int(st.st_size),
                "mtime": datetime.datetime.fromtimestamp(st.st_mtime, tz=datetime.timezone.utc).isoformat(),
                "retention": "Cold Archive (micro-2 185GiB)",
                "meta": {"has_sha256": has_sha, "sha256": sha_expected, "rel_path": rel},
            })
print(json.dumps({"items": items, "jobs": []}))
"""


def scan_backups(actor: Optional[str] = None, force: bool = False) -> Dict[str, Any]:
    with BACKUPS_LOCK:
        if not force and BACKUPS_CACHE["backups"] and (time.time() - BACKUPS_CACHE["ts"]) < 60:
            return BACKUPS_CACHE

    t0 = time.time()
    directory = load_lldap_directory_map()
    all_items: List[Dict[str, Any]] = []
    all_jobs: List[Dict[str, Any]] = []

    for node_id, script in [("a1", REMOTE_BACKUP_SCAN_A1), ("micro-2", REMOTE_BACKUP_SCAN_MICRO2)]:
        try:
            raw = run_node_python(node_id, script, timeout=18)
            parsed = json.loads(raw)
            all_items.extend(parsed.get("items", []))
            all_jobs.extend(parsed.get("jobs", []))
        except Exception as exc:
            all_jobs.append({
                "id": f"{node_id}:scan-error",
                "node": node_id,
                "unit": "backup-scanner",
                "service_unit": "",
                "title": f"{node_id} backup scan failed",
                "category": "system",
                "description": str(exc),
                "active_state": "error",
                "last_run": "",
                "next_run": "",
                "last_result": "failed",
                "script": "",
                "triggerable": False,
            })

    for item in all_items:
        hint = (item.get("owner_hint") or "admin").lower().strip()
        prof = directory.get(hint) or directory.get("rohan") or directory.get("admin") or {
            "user_id": hint,
            "full_name": hint,
            "email": f"{hint}@rohan.run.place",
            "role": "Firm Account",
            "avatar_url": f"/api/avatar/{urllib.parse.quote(hint)}",
        }
        item["owner"] = prof
        item["size_human"] = fmt_bytes(item.get("size_bytes", 0))

    all_items.sort(key=lambda x: x.get("mtime") or "", reverse=True)
    by_cat: Dict[str, int] = {}
    total_bytes = 0
    for it in all_items:
        c = it.get("category", "other")
        by_cat[c] = by_cat.get(c, 0) + 1
        total_bytes += int(it.get("size_bytes") or 0)

    payload = {
        "scanned_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "scan_ms": round((time.time() - t0) * 1000, 1),
        "backups": all_items,
        "jobs": all_jobs,
        "summary": {
            "total_backups": len(all_items),
            "total_bytes": total_bytes,
            "total_human": fmt_bytes(total_bytes),
            "by_category": by_cat,
            "active_jobs": sum(1 for j in all_jobs if j.get("active_state") in ("active", "ready")),
            "total_jobs": len(all_jobs),
        },
        "ts": time.time(),
    }
    with BACKUPS_LOCK:
        BACKUPS_CACHE.clear()
        BACKUPS_CACHE.update(payload)
    if actor:
        record_audit(actor, {"node": "cluster", "name": "firm-backups", "engine": "backup"}, "SCAN_BACKUPS", "read", "ok", len(all_items), payload["scan_ms"])
    return payload


SAFE_TRIGGER_UNITS = {"workspace-backup.service", "homelab-ai-gateway-log-archive.service"}


def op_backup_action(backup_id: str, action: str, actor: str, service_unit: str = "") -> Dict[str, Any]:
    t0 = time.time()
    action = (action or "").lower().strip()

    if action in ("logs", "trigger"):
        unit = (service_unit or "").strip()
        if not re.match(r"^[a-zA-Z0-9._@-]+$", unit):
            raise RuntimeError("Invalid systemd unit name")
        if action == "logs":
            script = (
                f"import json, subprocess\n"
                f"out = subprocess.check_output(['journalctl', '-u', {json.dumps(unit)}, '-n', '100', '--no-pager'], text=True, timeout=10)\n"
                f"print(json.dumps({{'output': out or '(no recent journal entries)'}}))\n"
            )
            raw = run_node_python("a1", script, timeout=15)
            data = json.loads(raw)
            dur = round((time.time() - t0) * 1000, 1)
            record_audit(actor, {"node": "a1", "name": unit, "engine": "systemd"}, f"LOGS {unit}", "read", "ok", 0, dur)
            return {"action": "logs", "unit": unit, "output": data["output"], "duration_ms": dur}

        if unit not in SAFE_TRIGGER_UNITS:
            raise RuntimeError(f"Service '{unit}' is read-only / not allowlisted for remote trigger")
        script = (
            f"import json, subprocess\n"
            f"u = {json.dumps(unit)}\n"
            f"subprocess.run(['sudo', 'systemctl', 'start', u], check=True, timeout=120)\n"
            f"st = subprocess.check_output(['systemctl', 'show', u, '-p', 'Result,ExecMainCode,ExecMainStatus'], text=True, timeout=5)\n"
            f"logs = subprocess.check_output(['journalctl', '-u', u, '-n', '25', '--no-pager'], text=True, timeout=5)\n"
            f"print(json.dumps({{'status': st.strip(), 'logs': logs}}))\n"
        )
        raw = run_node_python("a1", script, timeout=130)
        data = json.loads(raw)
        dur = round((time.time() - t0) * 1000, 1)
        record_audit(actor, {"node": "a1", "name": unit, "engine": "systemd"}, f"TRIGGER {unit}", "write", "ok", 1, dur)
        scan_backups(actor=None, force=True)
        return {"action": "trigger", "unit": unit, "output": data["status"] + "\n\n" + data["logs"], "duration_ms": dur}

    snap = scan_backups(actor=None, force=False)
    target = next((b for b in snap.get("backups", []) if b["id"] == backup_id), None)
    if not target:
        snap = scan_backups(actor=None, force=True)
        target = next((b for b in snap.get("backups", []) if b["id"] == backup_id), None)
    if not target:
        raise KeyError(f"Unknown backup id: {backup_id}")

    node = target["node"]
    fpath = target["path"]
    if action not in ("inspect", "verify"):
        raise RuntimeError(f"Unsupported backup action: {action}")

    if fpath.startswith("docker://paperclip"):
        inner = target["meta"]["inner_path"]
        script = (
            f"import json, subprocess\n"
            f"inner = {json.dumps(inner)}\n"
            f"act = {json.dumps(action)}\n"
            f"if act == 'verify':\n"
            f"    subprocess.run(['docker', 'exec', 'paperclip', 'gzip', '-t', inner], check=True, timeout=30)\n"
            f"    sha = subprocess.check_output(['docker', 'exec', 'paperclip', 'sha256sum', inner], text=True, timeout=30).strip()\n"
            f"    print(json.dumps({{'output': 'GZIP integrity: OK\\n' + sha, 'sha256': sha.split()[0]}}))\n"
            f"else:\n"
            f"    out = subprocess.check_output(['docker', 'exec', 'paperclip', 'sh', '-c', f'gzip -dc {{inner}} | head -n 90'], text=True, timeout=15)\n"
            f"    print(json.dumps({{'output': out, 'sha256': ''}}))\n"
        )
        raw = run_node_python("a1", script, timeout=40)
    else:
        script = f"""
import hashlib, json, os, subprocess

fpath = {json.dumps(fpath)}
action = {json.dumps(action)}
h = hashlib.sha256()
with open(fpath, "rb") as f:
    for chunk in iter(lambda: f.read(1024 * 1024), b""):
        h.update(chunk)
sha = h.hexdigest()

out_lines = [f"Path: {{fpath}}", f"Size: {{os.path.getsize(fpath):,}} bytes", f"SHA-256: {{sha}}"]
sidecar = fpath + ".sha256"
if os.path.isfile(sidecar):
    expected = open(sidecar).read().split()[0]
    match = "MATCHES" if expected == sha else f"MISMATCH (expected {{expected}})"
    out_lines.append(f"Sidecar .sha256: {{match}}")

if fpath.endswith(".age"):
    out_lines.append("Encryption: age (X25519 encrypted — private key never read by UI)")
    mp = os.path.join(os.path.dirname(fpath), "MANIFEST.txt")
    if os.path.isfile(mp):
        out_lines.append("")
        out_lines.append("--- Tracked Secrets Manifest (names/locations only) ---")
        out_lines.append(open(mp, "r", encoding="utf-8", errors="replace").read())
elif fpath.endswith(".tar.zst"):
    if action == "verify":
        subprocess.run(["tar", "--zstd", "-tf", fpath], check=True, stdout=subprocess.DEVNULL, timeout=45)
        out_lines.append("Archive Test (tar --zstd -tf): OK")
    else:
        res = subprocess.check_output(["tar", "--zstd", "-tvf", fpath], text=True, timeout=30)
        lines = res.splitlines()
        out_lines.append(f"Archive Entries: {{len(lines)}} (showing first 120)")
        out_lines.extend(lines[:120])
elif fpath.endswith(".gz"):
    if action == "verify":
        subprocess.run(["gzip", "-t", fpath], check=True, timeout=30)
        out_lines.append("GZIP Test (gzip -t): OK")
    else:
        res = subprocess.check_output(["sh", "-c", f"gzip -dc {{json.dumps(fpath)}} | head -n 100"], text=True, timeout=15)
        out_lines.append("")
        out_lines.append("--- Content Preview (first 100 lines) ---")
        out_lines.append(res)
elif fpath.endswith(".db"):
    import sqlite3
    conn = sqlite3.connect(f"file:{{fpath}}?mode=ro", uri=True, timeout=5.0)
    if action == "verify":
        chk = conn.execute("PRAGMA quick_check").fetchall()
        out_lines.append(f"SQLite PRAGMA quick_check: {{chk}}")
    else:
        tbls = conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()
        out_lines.append(f"SQLite Tables ({{len(tbls)}}): " + ", ".join(r[0] for r in tbls[:40]))
    conn.close()
else:
    txt = open(fpath, "r", encoding="utf-8", errors="replace").read(16384)
    out_lines.append("")
    out_lines.append("--- File Preview (first 16 KiB) ---")
    out_lines.append(txt)

print(json.dumps({{"output": "\\n".join(out_lines), "sha256": sha}}))
"""
        raw = run_node_python(node, script, timeout=55)

    res = json.loads(raw)
    dur = round((time.time() - t0) * 1000, 1)
    record_audit(actor, {"node": node, "name": target["name"], "engine": target["format"]}, f"BACKUP_{action.upper()} {target['name']}", "read", "ok", 1, dur)
    return {"action": action, "backup": target, "output": res["output"], "sha256": res.get("sha256", ""), "duration_ms": dur}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        log.info("%s - %s", self.address_string(), fmt % args)

    def _actor(self) -> Tuple[str, List[str]]:
        peer = self.client_address[0] if self.client_address else ""
        if peer in TRUSTED_PEERS or peer.startswith("172.18.") or peer.startswith("172.30."):
            user = (self.headers.get("Remote-User") or "").strip()
            groups_raw = self.headers.get("Remote-Groups") or ""
            groups = [g.strip().lower() for g in groups_raw.split(",") if g.strip()]
            if user:
                return user, groups
        return "local-admin", ["admins"]

    def _check_rbac(self) -> Optional[Tuple[str, List[str]]]:
        user, groups = self._actor()
        if user == "local-admin":
            return user, groups
        if "admins" not in groups and "dba" not in groups:
            self._send_json(403, {"error": "Forbidden: requires 'admins' or 'dba' LDAP group"})
            return None
        return user, groups

    def _read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8") or "{}")

    def _send_bytes(self, code: int, body: bytes, ctype: str, extra_headers: Optional[Dict[str, str]] = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, code: int, obj: Any) -> None:
        self._send_bytes(code, json.dumps(obj, default=str).encode("utf-8"), "application/json; charset=utf-8")

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/api/health":
            with CACHE_LOCK:
                cnt = len(SCAN_CACHE.get("databases") or [])
            self._send_json(200, {"status": "ok", "service": "homelab-db-explorer", "databases": cnt})
            return

        if path in ("/favicon.svg", "/favicon.ico"):
            self._send_bytes(200, FAVICON_SVG.encode("utf-8"), "image/svg+xml", {"Cache-Control": "public, max-age=86400"})
            return

        if path.startswith("/icons/"):
            fname = os.path.basename(urllib.parse.unquote(path[len("/icons/"):]))
            if not re.match(r"^[A-Za-z0-9_.-]+$", fname):
                self._send_json(404, {"error": "Invalid icon"})
                return
            ext = os.path.splitext(fname)[1].lower()
            ctype = {".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".jpg": "image/jpeg", ".jpeg": "image/jpeg"}.get(ext, "application/octet-stream")
            disk_fp = os.path.join(PORTAL_ICONS_DIR, fname)
            if os.path.isfile(disk_fp):
                self._send_bytes(200, open(disk_fp, "rb").read(), ctype, {"Cache-Control": "public, max-age=3600"})
                return
            if fname in BUILTIN_ICONS:
                self._send_bytes(200, BUILTIN_ICONS[fname].encode("utf-8"), "image/svg+xml", {"Cache-Control": "public, max-age=3600"})
                return
            self._send_bytes(200, FAVICON_SVG.encode("utf-8"), "image/svg+xml")
            return

        if path == "/":
            dist_idx = os.path.join(DIST_DIR, "index.html")
            idx = dist_idx if os.path.isfile(dist_idx) else os.path.join(STATIC_DIR, "index.html")
            if not os.path.isfile(idx):
                self._send_bytes(500, b"Missing index.html", "text/plain")
                return
            self._send_bytes(200, open(idx, "rb").read(), "text/html; charset=utf-8")
            return

        if path.startswith("/assets/"):
            fname = os.path.basename(urllib.parse.unquote(path[len("/assets/"):]))
            if not re.match(r"^[A-Za-z0-9_.-]+$", fname):
                self._send_json(404, {"error": "Invalid asset"})
                return
            fpath = os.path.join(DIST_DIR, "assets", fname)
            if not os.path.isfile(fpath):
                self._send_json(404, {"error": "Asset not found"})
                return
            ctype = {".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2"}.get(os.path.splitext(fname)[1].lower(), "application/octet-stream")
            self._send_bytes(200, open(fpath, "rb").read(), ctype, {"Cache-Control": "public, max-age=31536000, immutable"})
            return

        auth = self._check_rbac()
        if not auth:
            return
        user, groups = auth

        try:
            if path == "/api/me":
                hdr_name = (self.headers.get("Remote-Name") or "").strip()
                hdr_email = (self.headers.get("Remote-Email") or "").strip()
                self._send_json(200, get_lldap_user_profile(user, groups, hdr_name, hdr_email))
                return

            if path.startswith("/api/avatar/"):
                uid = os.path.basename(urllib.parse.unquote(path[len("/api/avatar/"):]))
                raw, ctype = get_lldap_avatar_bytes(uid)
                self._send_bytes(200, raw, ctype, {"Cache-Control": "private, max-age=300"})
                return

            if path == "/api/databases":
                with CACHE_LOCK:
                    empty = not SCAN_CACHE.get("databases")
                    snap = dict(SCAN_CACHE)
                if empty:
                    snap = scan_cluster(user)
                self._send_json(200, snap)
                return

            if path == "/api/audit":
                limit = min(200, int((qs.get("limit") or ["100"])[0]))
                conn = sqlite3.connect(EXPLORER_DB)
                conn.row_factory = sqlite3.Row
                rows = [dict(r) for r in conn.execute("SELECT * FROM query_audit ORDER BY id DESC LIMIT ?", (limit,))]
                conn.close()
                self._send_json(200, {"items": rows})
                return

            if path == "/api/saved-queries":
                conn = sqlite3.connect(EXPLORER_DB)
                conn.row_factory = sqlite3.Row
                rows = [dict(r) for r in conn.execute("SELECT * FROM saved_queries ORDER BY id DESC LIMIT 100")]
                conn.close()
                self._send_json(200, {"items": rows})
                return

            if path == "/api/export":
                db_id = (qs.get("db_id") or [""])[0]
                tbl = (qs.get("table") or [""])[0]
                fmt = (qs.get("format") or ["csv"])[0].lower()
                db = get_db_or_404(db_id)
                res = op_browse(db, tbl, 1, 200, "", "asc", "")
                if fmt == "json":
                    objs = [dict(zip(res["columns"], r)) for r in res["rows"]]
                    self._send_bytes(
                        200,
                        json.dumps(objs, indent=2, default=str).encode("utf-8"),
                        "application/json",
                        {"Content-Disposition": f'attachment; filename="{tbl}.json"'},
                    )
                else:
                    buf = io.StringIO()
                    w = csv.writer(buf)
                    w.writerow(res["columns"])
                    w.writerows(res["rows"])
                    self._send_bytes(
                        200,
                        buf.getvalue().encode("utf-8"),
                        "text/csv; charset=utf-8",
                        {"Content-Disposition": f'attachment; filename="{tbl}.csv"'},
                    )
                return

            if path == "/api/backups":
                force = (qs.get("refresh") or ["0"])[0] == "1"
                self._send_json(200, scan_backups(actor=user if force else None, force=force))
                return

            m = re.match(r"^/api/db/([^/]+)/(overview|objects|browse)$", path)
            if m:
                db_id, sub = m.group(1), m.group(2)
                db = get_db_or_404(db_id)
                if sub == "overview":
                    self._send_json(200, op_overview(db))
                elif sub == "objects":
                    pat = (qs.get("pattern") or ["*"])[0]
                    limit = int((qs.get("limit") or ["100"])[0])
                    self._send_json(200, op_objects(db, pat, limit))
                elif sub == "browse":
                    tbl = (qs.get("table") or [""])[0]
                    page = int((qs.get("page") or ["1"])[0])
                    ps = int((qs.get("page_size") or ["50"])[0])
                    sort = (qs.get("sort") or [""])[0]
                    sdir = (qs.get("dir") or ["asc"])[0]
                    search = (qs.get("search") or [""])[0]
                    self._send_json(200, op_browse(db, tbl, page, ps, sort, sdir, search))
                return

            self._send_json(404, {"error": f"Unknown endpoint {path}"})
        except KeyError as exc:
            self._send_json(404, {"error": str(exc)})
        except Exception as exc:
            self._send_json(400, {"error": str(exc)})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        auth = self._check_rbac()
        if not auth:
            return
        user, _ = auth

        try:
            body = self._read_json()
            if path == "/api/scan":
                snap = scan_cluster(user)
                self._send_json(200, snap)
                return

            if path == "/api/backups/scan":
                snap = scan_backups(actor=user, force=True)
                self._send_json(200, snap)
                return

            if path == "/api/backups/action":
                res = op_backup_action(
                    backup_id=body.get("id", ""),
                    action=body.get("action", "inspect"),
                    actor=user,
                    service_unit=body.get("unit", ""),
                )
                self._send_json(200, res)
                return

            if path == "/api/saved-queries":
                title = (body.get("title") or "").strip()
                engine = (body.get("engine") or "sqlite").strip()
                cmd = (body.get("command") or "").strip()
                db_id = (body.get("db_id") or "").strip()
                if not title or not cmd:
                    raise RuntimeError("title and command required")
                conn = sqlite3.connect(EXPLORER_DB)
                cur = conn.execute(
                    "INSERT INTO saved_queries (created_at, created_by, title, engine, db_id, command) VALUES (?,?,?,?,?,?)",
                    (datetime.datetime.now(datetime.timezone.utc).isoformat(), user, title, engine, db_id, cmd),
                )
                conn.commit()
                qid = cur.lastrowid
                conn.close()
                self._send_json(201, {"id": qid, "title": title})
                return

            m = re.match(r"^/api/db/([^/]+)/(query|maintenance)$", path)
            if m:
                db_id, sub = m.group(1), m.group(2)
                db = get_db_or_404(db_id)
                if sub == "query":
                    res = op_query(db, body.get("command", ""), bool(body.get("allow_write", False)), user)
                    self._send_json(200, res)
                elif sub == "maintenance":
                    res = op_maintenance(db, body.get("op", ""), user)
                    self._send_json(200, res)
                return

            self._send_json(404, {"error": f"Unknown endpoint {path}"})
        except KeyError as exc:
            self._send_json(404, {"error": str(exc)})
        except Exception as exc:
            self._send_json(400, {"error": str(exc)})

    def do_DELETE(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        auth = self._check_rbac()
        if not auth:
            return
        m = re.match(r"^/api/saved-queries/(\d+)$", parsed.path)
        if not m:
            self._send_json(404, {"error": "Not found"})
            return
        conn = sqlite3.connect(EXPLORER_DB)
        conn.execute("DELETE FROM saved_queries WHERE id=?", (int(m.group(1)),))
        conn.commit()
        conn.close()
        self._send_json(200, {"deleted": int(m.group(1))})


def main() -> None:
    init_explorer_db()
    threading.Thread(target=lambda: scan_cluster("startup"), daemon=True).start()
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    log.info("homelab-db-explorer listening on http://%s:%d", HOST, PORT)
    srv.serve_forever()


if __name__ == "__main__":
    main()

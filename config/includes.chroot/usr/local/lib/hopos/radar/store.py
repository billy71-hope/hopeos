"""Stockage du service (root) : autorisations par réseau et historique des audits.

Fichiers en 0600 dans /var/lib/hopos-radar, écriture atomique (fichier temporaire + rename).
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

STATE_DIR = Path(os.environ.get("HOPOS_RADAR_STATE", "/var/lib/hopos-radar"))
LOG_FILE = Path(os.environ.get("HOPOS_RADAR_LOG", "/var/log/hopos/radar.log"))
AUTH_FILE = STATE_DIR / "autorisations.json"
SCANS_DIR = STATE_DIR / "audits"
KEEP_SCANS = 200
SCAN_ID_RE = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{16}$")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _write_json(path: Path, data) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o600)
            json.dump(data, f, ensure_ascii=False, indent=1)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def audit_log(text: str) -> None:
    """Journal d'activité du service (autorisations accordées, audits lancés)."""
    try:
        LOG_FILE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(LOG_FILE, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(f"{now()} {text}\n")
    except OSError:
        pass


# ------------------------------------------------------------------ autorisations

def authorizations() -> dict:
    try:
        data = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def authorization(net_id: str) -> dict | None:
    return authorizations().get(net_id)


def authorize(net: dict, entry: dict) -> dict:
    data = authorizations()
    entry = dict(entry, net_id=net["net_id"], network_label=net["label"], cidr=net["cidr"],
                 gateway_mac=net.get("gateway_mac", ""), granted_at=now())
    data[net["net_id"]] = entry
    _write_json(AUTH_FILE, data)
    return entry


def revoke(net_id: str) -> bool:
    data = authorizations()
    if net_id not in data:
        return False
    del data[net_id]
    _write_json(AUTH_FILE, data)
    return True


# ------------------------------------------------------------------ audits

def save_scan(scan: dict) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    scan_id = f"{stamp}-{scan['network']['net_id']}"
    scan["id"] = scan_id
    _write_json(SCANS_DIR / f"{scan_id}.json", scan)
    files = sorted(SCANS_DIR.glob("*.json"))
    for old in files[:-KEEP_SCANS]:
        old.unlink(missing_ok=True)
    return scan_id


def load_scan(scan_id: str) -> dict | None:
    if not SCAN_ID_RE.match(scan_id or ""):
        return None
    try:
        return json.loads((SCANS_DIR / f"{scan_id}.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def delete_scan(scan_id: str) -> bool:
    if not SCAN_ID_RE.match(scan_id or ""):
        return False
    path = SCANS_DIR / f"{scan_id}.json"
    if path.exists():
        path.unlink()
        return True
    return False


def history(limit: int = 100) -> list[dict]:
    items = []
    for path in sorted(SCANS_DIR.glob("*.json"), reverse=True)[:limit]:
        try:
            s = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        items.append({
            "id": s.get("id", path.stem), "started": s.get("started"), "profile": s.get("profile"),
            "network": s.get("network", {}).get("label", ""), "cidr": s.get("network", {}).get("cidr", ""),
            "hosts": s.get("summary", {}).get("host_count", 0), "score": s.get("summary", {}).get("score"),
            "grade": s.get("summary", {}).get("grade"), "counts": s.get("summary", {}).get("counts", {}),
        })
    return items


def last_scan_for(net_id: str) -> str | None:
    files = sorted(SCANS_DIR.glob(f"*-{net_id}.json"))
    return files[-1].stem if files else None

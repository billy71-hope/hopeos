"""Socle commun de la console `hopos` : chemins, exécution sûre, état, journal infalsifiable."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# ----------------------------------------------------------------- chemins

SHARE = Path("/usr/share/hopos")
SOUNDS = Path("/usr/share/sounds/hopos")
RUN_DIR = Path("/run/hopos")
SYS_LOG_DIR = Path("/var/log/hopos")

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*"
                     r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


class HoposError(Exception):
    """Erreur affichée proprement à l'utilisateur (sans trace Python)."""


def real_user() -> pwd.struct_passwd:
    """L'utilisateur réel, même sous sudo."""
    name = os.environ.get("SUDO_USER") if os.geteuid() == 0 else None
    try:
        return pwd.getpwnam(name) if name else pwd.getpwuid(os.getuid())
    except KeyError:
        return pwd.getpwuid(os.getuid())


def home() -> Path:
    if os.geteuid() != 0 and os.environ.get("HOME"):
        return Path(os.environ["HOME"])
    return Path(real_user().pw_dir)


def config_dir() -> Path:
    return home() / ".config" / "hopos"


def data_dir() -> Path:
    return home() / ".local" / "share" / "hopos"


def missions_dir() -> Path:
    return home() / "Missions"


def ensure_private_dir(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.geteuid() == 0:
        u = real_user()
        if str(path).startswith(u.pw_dir):
            os.chown(path, u.pw_uid, u.pw_gid)
    return path


def chown_to_user(path: Path) -> None:
    if os.geteuid() == 0:
        u = real_user()
        if str(path).startswith(u.pw_dir):
            os.chown(path, u.pw_uid, u.pw_gid)


def valid_name(name: str, what: str = "nom") -> str:
    if not NAME_RE.fullmatch(name or ""):
        raise HoposError(f"{what} invalide : lettres, chiffres, « - » et « _ » uniquement (48 max).")
    return name


def valid_host(host: str) -> str:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if not HOST_RE.fullmatch(host or ""):
        raise HoposError(f"Hôte invalide : {host!r}")
    return host.lower()


# --------------------------------------------------------------- exécution

def need_root(action: str) -> None:
    if os.geteuid() != 0:
        raise HoposError(f"« {action} » modifie le système : relancez avec sudo.")


def which(cmd: str) -> str | None:
    return shutil.which(cmd)


def run(args: list[str], timeout: int = 30, check: bool = False, input: str | None = None,
        env: dict | None = None) -> subprocess.CompletedProcess:
    """Exécute sans shell (pas d'injection possible), sortie capturée."""
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                              check=check, input=input, env=env,
                              stdin=None if input is not None else subprocess.DEVNULL)
    except FileNotFoundError:
        return subprocess.CompletedProcess(args, 127, "", f"{args[0]} introuvable")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, "", "délai dépassé")
    except subprocess.CalledProcessError as exc:
        raise HoposError(f"{args[0]} a échoué : {exc.stderr.strip()[:300]}") from exc


def run_as_user(args: list[str], timeout: int = 30) -> subprocess.CompletedProcess:
    """Sous sudo, exécute une commande de session en tant que l'utilisateur réel."""
    if os.geteuid() == 0 and os.environ.get("SUDO_USER"):
        u = real_user()
        env = {"HOME": u.pw_dir, "USER": u.pw_name, "PATH": "/usr/local/bin:/usr/bin:/bin",
               "DISPLAY": os.environ.get("DISPLAY", ":0"),
               "XDG_RUNTIME_DIR": f"/run/user/{u.pw_uid}",
               "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{u.pw_uid}/bus"}
        return run(["setpriv", f"--reuid={u.pw_uid}", f"--regid={u.pw_gid}", "--init-groups",
                    "--"] + args, timeout=timeout, env=env)
    return run(args, timeout=timeout)


def spawn(args: list[str]) -> None:
    """Lance en arrière-plan, détaché."""
    try:
        subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError:
        pass


def notify(title: str, body: str = "", urgency: str = "normal") -> None:
    if which("notify-send") and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        spawn(["notify-send", "-a", "hopOS", "-u", urgency, "-i", "hopos", title, body])


def sound(name: str) -> None:
    if not re.fullmatch(r"[a-z-]{1,20}", name):
        return
    path = SOUNDS / f"{name}.wav"
    if not path.exists() or (config_dir() / "muted").exists():
        return
    for player in ("pw-play", "paplay", "aplay"):
        if which(player):
            spawn([player, str(path)] if player != "aplay" else [player, "-q", str(path)])
            return


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def write_private(path: Path, text: str) -> None:
    """Écriture atomique en 0600."""
    ensure_private_dir(path.parent)
    tmp = path.with_name(f".{path.name}.tmp{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, path)
    chown_to_user(path)


def emit(data, as_json: bool) -> None:
    if as_json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    elif isinstance(data, dict):
        width = max((len(k) for k in data), default=0)
        for k, v in data.items():
            print(f"{k.ljust(width)}  {v}")
    else:
        print(data)


# ------------------------------------------------------------------- état

MODES = ("calme", "mission", "alerte")


def get_mode() -> str:
    try:
        mode = (config_dir() / "mode").read_text().strip()
    except OSError:
        return "calme"
    return mode if mode in MODES else "calme"


def presentation_on() -> bool:
    return (config_dir() / "presentation").exists()


def get_profile() -> str:
    try:
        return (RUN_DIR / "profile").read_text().strip() or "standard"
    except OSError:
        return "standard"


def set_system_state(key: str, value: str) -> None:
    RUN_DIR.mkdir(mode=0o755, exist_ok=True)
    (RUN_DIR / key).write_text(value + "\n")


def get_system_state(key: str) -> str:
    try:
        return (RUN_DIR / key).read_text().strip()
    except OSError:
        return ""


# -------------------------------------------------- journal infalsifiable

def _journal_path() -> Path:
    """Root : journal système ; utilisateur : journal personnel."""
    if os.geteuid() == 0:
        return SYS_LOG_DIR / "journal.jsonl"
    return data_dir() / "journal.jsonl"


def _entry_hash(entry: dict) -> str:
    body = json.dumps({k: entry[k] for k in ("ts", "user", "event", "detail", "prev")},
                      ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


def journal(event: str, detail: str = "") -> None:
    """Ajoute une entrée chaînée (chaque entrée contient l'empreinte de la précédente).

    L'empreinte est aussi envoyée au journal système (journald), scellé par FSS
    quand `hopos fss-setup` a été lancé : modifier l'historique devient détectable.
    """
    path = _journal_path()
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        prev = "0" * 64
        if path.exists():
            with path.open("rb") as fh:
                try:
                    fh.seek(-4096, os.SEEK_END)
                except OSError:
                    fh.seek(0)
                lines = fh.read().decode("utf-8", "replace").strip().splitlines()
            if lines:
                prev = json.loads(lines[-1]).get("hash", prev)
        entry = {"ts": now_iso(), "user": real_user().pw_name, "event": event[:64],
                 "detail": detail[:2000], "prev": prev}
        entry["hash"] = _entry_hash(entry)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        if which("logger"):
            run(["logger", "-p", "authpriv.notice", "-t", "hopos-journal",
                 f"{entry['event']} {entry['hash']}"], timeout=5)
    except (OSError, ValueError):
        pass


def journal_verify(path: Path) -> tuple[bool, int, str]:
    """(intègre ?, nombre d'entrées, message)."""
    if not path.exists():
        return True, 0, "journal vide"
    prev = "0" * 64
    count = 0
    with path.open(encoding="utf-8") as fh:
        for count, line in enumerate(fh, 1):
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return False, count, f"ligne {count} illisible"
            if entry.get("prev") != prev:
                return False, count, f"chaîne rompue à la ligne {count} (entrée supprimée ou insérée)"
            if _entry_hash(entry) != entry.get("hash"):
                return False, count, f"ligne {count} modifiée après coup"
            prev = entry["hash"]
    return True, count, f"dernière empreinte {prev[:16]}…"


# ------------------------------------------------------------- utilitaires

def mask(text: str) -> str:
    """Mode présentation : masque IP, MAC, noms d'hôte et adresses e-mail."""
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b", "•.•.•.•", text)
    text = re.sub(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b", "••:••:••:••:••:••", text)
    text = re.sub(r"\b[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}\b", "••::••", text)
    text = re.sub(r"[\w.+-]+@[\w-]+\.[\w.-]+", "•••@•••", text)
    text = re.sub(r"\b(?:[a-zA-Z0-9-]+\.)+(?:local|lan|corp|internal|com|fr|net|org|io|ci)\b",
                  "•••.•••", text)
    return re.sub(r"\bDESKTOP-[A-Z0-9]{7}\b", "DESKTOP-•••••••", text)


def human_delta(seconds: float) -> str:
    seconds = int(abs(seconds))
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    return f"{d} j {h} h" if d else (f"{h} h {m:02d}" if h else f"{m} min")


def die(msg: str, code: int = 1):
    print(f"✘ {msg}", file=sys.stderr)
    sys.exit(code)


def monotonic() -> float:
    return time.monotonic()

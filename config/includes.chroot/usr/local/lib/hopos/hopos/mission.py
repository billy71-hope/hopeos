"""Outils de mission : tableau de bord, notes, preuves, cartographie, labo, checklists,
identifiants, planification dans la fenêtre autorisée, contrôle de périmètre."""

from __future__ import annotations

import getpass
import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from xml.etree import ElementTree

from .common import (HoposError, SHARE, data_dir, emit, ensure_private_dir, human_delta, journal,
                     missions_dir, need_root, notify, now_iso, presentation_on, mask, run, sound,
                     spawn, valid_host, valid_name, which, write_private)
from .security import vault_close, vault_create, vault_is_open, vault_open

ACTIVE_FILE = "active_mission"


# ------------------------------------------------------------ mission active

def active_name() -> str | None:
    try:
        name = (data_dir() / ACTIVE_FILE).read_text().strip()
        return valid_name(name) if name else None
    except (OSError, HoposError):
        return None


def mission_dir(name: str | None = None, require_open: bool = True) -> Path:
    name = name or active_name()
    if not name:
        raise HoposError("Aucune mission active : hopos mission new <nom> ou hopos mission open <nom>.")
    path = missions_dir() / name
    if require_open and not vault_is_open(name):
        raise HoposError(f"Le coffre de la mission {name} est fermé : hopos mission open {name}")
    return path


def load_meta(name: str | None = None) -> dict:
    try:
        return json.loads((mission_dir(name) / "mission.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HoposError(f"Fiche de mission illisible : {exc}") from exc


def _parse_dt(value: str) -> datetime:
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(value.strip(), fmt)
        except ValueError:
            continue
    raise HoposError(f"Date invalide : {value!r} (format AAAA-MM-JJ HH:MM)")


def _parse_scope(scope: str) -> list[str]:
    items = []
    for raw in re.split(r"[,\s]+", scope.strip()):
        if not raw:
            continue
        try:
            items.append(str(ipaddress.ip_network(raw, strict=False)))
        except ValueError:
            items.append(valid_host(raw.lstrip("*.")))
    if not items:
        raise HoposError("Périmètre vide.")
    return items


# ------------------------------------------------------------------- 33
def mission_new(name: str, client: str, scope: str, start: str, end: str) -> int:
    valid_name(name, "Nom de mission")
    meta = {
        "nom": name, "client": client.strip()[:120], "perimetre": _parse_scope(scope),
        "debut": _parse_dt(start).isoformat(timespec="minutes"),
        "fin": _parse_dt(end).isoformat(timespec="minutes"), "creee": now_iso(),
    }
    if meta["fin"] <= meta["debut"]:
        raise HoposError("La fin de la fenêtre doit suivre le début.")
    vault_create(name)
    root = mission_dir(name)
    for sub in ("hotes", "preuves", "cartes", "scans", "checklists", "rapport"):
        (root / sub).mkdir(mode=0o700, exist_ok=True)
    write_private(root / "mission.json", json.dumps(meta, ensure_ascii=False, indent=2))
    write_private(root / "identifiants.json", "[]\n")
    write_private(data_dir() / ACTIVE_FILE, name + "\n")
    from .look import set_mode

    set_mode("mission", quiet=True)
    journal("mission-new", f"{name} · {meta['client']} · {', '.join(meta['perimetre'])}")
    print(f"Mission « {name} » créée dans un coffre chiffré : {root}")
    return 0


def mission_open(name: str) -> int:
    valid_name(name)
    vault_open(name)
    write_private(data_dir() / ACTIVE_FILE, name + "\n")
    from .look import set_mode

    set_mode("mission", quiet=True)
    journal("mission-open", name)
    return mission_status(False)


def mission_close() -> int:
    name = active_name()
    if not name:
        print("Aucune mission active.")
        return 0
    vault_close(name)
    (data_dir() / ACTIVE_FILE).unlink(missing_ok=True)
    from .look import set_mode

    set_mode("calme", quiet=True)
    journal("mission-close", name)
    print(f"Mission {name} fermée et chiffrée.")
    return 0


def window_state(meta: dict) -> tuple[bool, str]:
    now = datetime.now()
    start, end = datetime.fromisoformat(meta["debut"]), datetime.fromisoformat(meta["fin"])
    if now < start:
        return False, f"commence dans {human_delta((start - now).total_seconds())}"
    if now > end:
        return False, f"terminée depuis {human_delta((now - end).total_seconds())}"
    return True, f"reste {human_delta((end - now).total_seconds())}"


def mission_status(as_json: bool) -> int:
    name = active_name()
    if not name:
        emit({"mission": "aucune"}, as_json)
        return 0
    if not vault_is_open(name):
        emit({"mission": name, "coffre": "fermé"}, as_json)
        return 0
    meta = load_meta(name)
    root = mission_dir(name)
    inside, window = window_state(meta)
    creds = json.loads((root / "identifiants.json").read_text() or "[]")
    data = {
        "mission": name, "client": meta["client"], "périmètre": ", ".join(meta["perimetre"]),
        "fenêtre": f"{meta['debut']} → {meta['fin']} ({'EN COURS' if inside else 'HORS FENÊTRE'}, {window})",
        "hôtes notés": len(list((root / "hotes").glob("*.md"))),
        "preuves": len(list((root / "preuves").glob("*.png"))),
        "scans": len(list((root / "scans").iterdir())),
        "identifiants": len(creds),
        "dossier": str(root),
    }
    if presentation_on() and not as_json:
        data = {k: mask(str(v)) if k in ("client", "périmètre", "dossier") else v for k, v in data.items()}
    emit(data, as_json)
    return 0


def mission_list() -> int:
    from .security import vault_list

    active = active_name()
    for v in vault_list():
        print(f"{'▶' if v['nom'] == active else ' '} {v['nom']:<24} {'ouvert' if v['ouvert'] else 'chiffré'}")
    return 0


# ------------------------------------------------------- contrôle de périmètre
_FILE_EXT = re.compile(r"\.(txt|xml|json|nmap|gnmap|csv|html?|log|lst|py|sh|md|conf|pcap|ini|yaml|yml|out|ps1|exe|zip)$", re.I)


def extract_targets(argv: list[str]) -> list[str]:
    targets = []
    for tok in argv:
        if tok.startswith("-") or os.path.exists(tok):
            continue
        tok = re.sub(r"^[a-z][a-z0-9+.-]*://", "", tok, flags=re.I)  # URL → hôte
        tok = re.sub(r"^[^@/]+@", "", tok)                             # user@hôte
        host = tok.split("/")[0] if not re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", tok) else tok
        host = re.sub(r":\d+$", "", host)
        try:
            ipaddress.ip_network(host, strict=False)
            if re.match(r"^[\d.]+(/\d+)?$|:", host):
                targets.append(host)
            continue
        except ValueError:
            pass
        if "." in host and not _FILE_EXT.search(host) and re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", host):
            targets.append(host.lower())
    return targets


def in_scope(target: str, scope: list[str]) -> bool:
    nets, domains = [], []
    for s in scope:
        try:
            nets.append(ipaddress.ip_network(s, strict=False))
        except ValueError:
            domains.append(s)
    try:
        tnet = ipaddress.ip_network(target, strict=False)
        return any(tnet.version == n.version and tnet.subnet_of(n) for n in nets)
    except ValueError:
        pass
    return any(target == d or target.endswith("." + d) for d in domains)


def scope_check(argv: list[str], as_json: bool) -> int:
    """0 = autorisé, 3 = cible hors périmètre ou hors fenêtre, 0 si aucune mission."""
    name = active_name()
    if not name or not vault_is_open(name):
        emit({"ok": True, "raison": "aucune mission active"}, as_json) if as_json else None
        return 0
    meta = load_meta(name)
    targets = extract_targets(argv)
    outside = [t for t in targets if not in_scope(t, meta["perimetre"])]
    inside, window = window_state(meta)
    ok = not outside and (inside or not targets)
    reason = ("hors périmètre : " + ", ".join(outside)) if outside else (
        "" if ok else f"hors fenêtre autorisée ({window})")
    if as_json:
        emit({"ok": ok, "mission": name, "cibles": targets, "raison": reason}, True)
    elif not ok:
        print(f"⛔ Refusé — {reason}. Périmètre : {', '.join(meta['perimetre'])}")
    return 0 if ok else 3


# ------------------------------------------------------------------- 34
def note(host: str, text: str | None) -> int:
    host = valid_host(host)
    path = mission_dir() / "hotes" / f"{host}.md"
    if not text:
        print(path.read_text(encoding="utf-8") if path.exists() else f"Aucune note pour {host}.")
        return 0
    if not path.exists():
        write_private(path, f"# {host}\n\n")
    with path.open("a", encoding="utf-8") as fh:
        fh.write(f"- **{datetime.now():%Y-%m-%d %H:%M}** — {text.strip()}\n")
    journal("note", f"{host}: {text[:120]}")
    print(f"Note ajoutée à {host}.")
    return 0


def notes_list(as_json: bool) -> int:
    hosts = sorted(p.stem for p in (mission_dir() / "hotes").glob("*.md"))
    emit(hosts, True) if as_json else print("\n".join(hosts) or "Aucun hôte noté.")
    return 0


# ------------------------------------------------------------------- 35
def _safe_label(text: str) -> str:
    # ImageMagick interprète « @fichier » et les séquences « % » : on les neutralise
    return re.sub(r"[^A-Za-z0-9 :._/()\-]", "_", text)[:160]


def evidence(caption: str, full: bool) -> int:
    name = active_name()
    root = mission_dir(name)
    stamp = datetime.now()
    raw = root / "preuves" / f".capture-{stamp:%Y%m%d-%H%M%S}.png"
    out = root / "preuves" / f"preuve-{stamp:%Y%m%d-%H%M%S}.png"
    if which("gnome-screenshot"):
        cmd = ["gnome-screenshot", "-f", str(raw)] if full else ["gnome-screenshot", "-a", "-f", str(raw)]
    elif which("xfce4-screenshooter"):
        cmd = ["xfce4-screenshooter", "-f" if full else "-r", "-s", str(raw)]
    else:
        raise HoposError("Aucun outil de capture : installez gnome-screenshot.")
    res = run(cmd, timeout=120)
    if res.returncode != 0 or not raw.exists():
        raise HoposError("Capture annulée.")
    host = socket.gethostname()
    label = _safe_label(f"{name} | {stamp:%Y-%m-%d %H:%M:%S %z} | {host} | {caption or 'preuve'}")
    if which("convert"):
        res = run(["convert", str(raw), "-background", "#14202B", "-gravity", "south", "-splice", "0x34",
                   "-fill", "#F7F9FB", "-font", "DejaVu-Sans-Mono", "-pointsize", "15",
                   "-annotate", "+0+8", label, "-strip", str(out)], timeout=60)
        raw.unlink(missing_ok=True) if res.returncode == 0 else raw.rename(out)
    else:
        raw.rename(out)
    os.chmod(out, 0o600)
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    journal("evidence", f"{out.name} sha256={digest} {caption}")
    sound("capture")
    notify("Preuve enregistrée", f"{out.name}\nSHA-256 {digest[:16]}…")
    print(f"{out}\nSHA-256 {digest} (consigné dans le journal scellé)")
    return 0


# ------------------------------------------------------------------- 36
def _dot_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")[:80]


def network_map(xml_files: list[str]) -> int:
    root = mission_dir()
    files = [Path(f) for f in xml_files] or sorted((root / "scans").glob("*.xml"))
    if not files:
        raise HoposError("Aucun résultat nmap XML (lancez nmap -oX ou indiquez un fichier).")
    hosts: dict[str, dict] = {}
    for f in files:
        try:
            tree = ElementTree.parse(f)
        except (ElementTree.ParseError, OSError) as exc:
            print(f"⚠ {f} ignoré : {exc}")
            continue
        for h in tree.getroot().iter("host"):
            status = h.find("status")
            if status is not None and status.get("state") != "up":
                continue
            addr = h.find("address[@addrtype='ipv4']")
            if addr is None:
                addr = h.find("address[@addrtype='ipv6']")
            if addr is None:
                continue
            ip = addr.get("addr", "")
            hn = h.find("hostnames/hostname")
            entry = hosts.setdefault(ip, {"nom": hn.get("name", "") if hn is not None else "", "ports": set()})
            for p in h.iter("port"):
                st = p.find("state")
                if st is not None and st.get("state") == "open":
                    svc = p.find("service")
                    entry["ports"].add(f"{p.get('portid')}/{svc.get('name') if svc is not None else '?'}")
    if not hosts:
        raise HoposError("Aucun hôte actif dans les résultats.")
    present = presentation_on()
    lines = ['digraph reseau {', '  graph [bgcolor="#05080F", rankdir=LR, fontname="Inter", fontcolor="#E2E8F0"];',
             '  node [shape=box, style="rounded,filled", fillcolor="#111A2E", color="#22D3EE", fontcolor="#E2E8F0", fontname="JetBrains Mono", fontsize=10];',
             '  edge [color="#94A3B8"];', '  moi [label="hopOS", shape=doublecircle, fillcolor="#0B1220"];']
    subnets: dict[str, list[str]] = {}
    for ip in hosts:
        try:
            net = str(ipaddress.ip_network(f"{ip}/24", strict=False))
        except ValueError:
            net = "autres"
        subnets.setdefault(net, []).append(ip)
    for i, (net, ips) in enumerate(sorted(subnets.items())):
        lines.append(f'  subgraph cluster_{i} {{ label="{_dot_escape(mask(net) if present else net)}"; color="#22D3EE"; fontcolor="#22D3EE";')
        for ip in sorted(ips):
            h = hosts[ip]
            label = ip + (f"\\n{h['nom']}" if h["nom"] else "") + ("\\n" + ", ".join(sorted(h["ports"])[:8]) if h["ports"] else "")
            if present:
                label = mask(label)
            nid = "n" + hashlib.md5(ip.encode()).hexdigest()[:10]
            lines.append(f'    {nid} [label="{_dot_escape(label).replace(chr(92)*2 + "n", chr(92) + "n")}"];')
            lines.append(f"    moi -> {nid};")
        lines.append("  }")
    lines.append("}")
    out = root / "cartes" / f"carte-{datetime.now():%Y%m%d-%H%M%S}.svg"
    res = run(["dot", "-Tsvg", "-o", str(out)], input="\n".join(lines), timeout=60)
    if res.returncode != 0:
        raise HoposError(f"graphviz : {res.stderr.strip()[:200]}")
    os.chmod(out, 0o600)
    journal("network-map", f"{len(hosts)} hôtes")
    print(f"Carte : {out} ({len(hosts)} hôtes, {len(subnets)} sous-réseaux)")
    spawn(["xdg-open", str(out)])
    return 0


# ------------------------------------------------------------------- 37
LABS = {
    "dvwa": ("vulnerables/web-dvwa", 8081, 80, "admin / password"),
    "juiceshop": ("bkimminich/juice-shop", 8082, 3000, "créez un compte"),
    "webgoat": ("webgoat/webgoat", 8083, 8080, "/WebGoat, créez un compte"),
}


def lab(action: str, name: str | None) -> int:
    need_root(f"hopos lab {action}")
    if not which("docker"):
        raise HoposError("docker.io n'est pas installé.")
    if action == "status":
        print(run(["docker", "ps", "--filter", "name=hopos-lab-", "--format", "{{.Names}}  {{.Ports}}"]).stdout.strip()
              or "Aucun labo en cours.")
        return 0
    if action == "stop":
        for n in [name] if name else list(LABS):
            run(["docker", "rm", "-f", f"hopos-lab-{n}"], timeout=60)
        print("Labo arrêté.")
        return 0
    if name not in LABS:
        raise HoposError("Labos : " + ", ".join(LABS) + " (labo Active Directory : voir GOAD, nécessite des VM)")
    image, port, inner, creds = LABS[name]
    run(["systemctl", "start", "docker"], timeout=60)
    print(f"Démarrage de {name} (premier lancement : téléchargement de l'image)…")
    # Lié à 127.0.0.1 uniquement : jamais exposé au réseau de la mission
    res = subprocess.run(["docker", "run", "-d", "--rm", "--name", f"hopos-lab-{name}",
                          "--security-opt", "no-new-privileges", "-p", f"127.0.0.1:{port}:{inner}", image])
    if res.returncode != 0:
        return res.returncode
    journal("lab-start", name)
    print(f"✔ {name} : http://127.0.0.1:{port}  ({creds})")
    return 0


# ------------------------------------------------------------------- 38
CHECKLISTS = ("web", "ad", "wifi", "mobile", "osint")


def checklist(kind: str) -> int:
    if kind not in CHECKLISTS:
        raise HoposError("Checklists : " + ", ".join(CHECKLISTS))
    src = SHARE / "checklists" / f"{kind}.md"
    try:
        dest = mission_dir() / "checklists" / f"{kind}.md"
    except HoposError:
        print(src.read_text(encoding="utf-8"))
        return 0
    if not dest.exists():
        write_private(dest, src.read_text(encoding="utf-8"))
    total = len(re.findall(r"^- \[[ x]\]", dest.read_text(), re.M))
    done = len(re.findall(r"^- \[x\]", dest.read_text(), re.M))
    print(f"Checklist {kind} : {done}/{total} — {dest}")
    spawn(["xdg-open", str(dest)])
    return 0


# ------------------------------------------------------------------- 39
def _creds_path() -> Path:
    return mission_dir() / "identifiants.json"


def _creds() -> list[dict]:
    try:
        return json.loads(_creds_path().read_text(encoding="utf-8") or "[]")
    except (OSError, json.JSONDecodeError):
        return []


def creds(action: str, ident: str | None, host: str | None, user: str | None, service: str | None,
          as_json: bool) -> int:
    items = _creds()
    if action == "add":
        if not (host and user):
            raise HoposError("--host et --user sont requis.")
        secret = getpass.getpass("Secret (masqué) : ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
        items.append({"id": max([c["id"] for c in items], default=0) + 1, "hote": valid_host(host),
                      "service": (service or "")[:40], "utilisateur": user[:120], "secret": secret, "ajoute": now_iso()})
        write_private(_creds_path(), json.dumps(items, ensure_ascii=False, indent=2))
        journal("creds-add", f"{host} {user}")
        print("Identifiant enregistré dans le coffre de mission.")
        return 0
    if action == "list":
        rows = [{k: ("••••••" if k == "secret" else v) for k, v in c.items()} for c in items]
        if as_json:
            emit(rows, True)
        else:
            for c in rows:
                print(f"{c['id']:>3}  {c['hote']:<28} {c['service']:<10} {c['utilisateur']}")
        return 0
    found = next((c for c in items if str(c["id"]) == str(ident)), None)
    if not found:
        raise HoposError("Identifiant introuvable.")
    if action == "copy" and which("xclip"):
        subprocess.run(["xclip", "-selection", "clipboard"], input=found["secret"], text=True)
        spawn(["sh", "-c", "sleep 30; xclip -selection clipboard -i /dev/null"])
        print("Secret copié (effacé du presse-papiers dans 30 s).")
    else:
        print(found["secret"])
    journal("creds-reveal", str(ident))
    return 0


# ------------------------------------------------------------------- 40
def schedule(at: str, argv: list[str]) -> int:
    if not argv:
        raise HoposError("Commande à planifier manquante (après --).")
    meta = load_meta()
    when = _parse_dt(at)
    start, end = datetime.fromisoformat(meta["debut"]), datetime.fromisoformat(meta["fin"])
    if not start <= when <= end:
        raise HoposError(f"{when:%Y-%m-%d %H:%M} est hors de la fenêtre autorisée ({meta['debut']} → {meta['fin']}).")
    outside = [t for t in extract_targets(argv) if not in_scope(t, meta["perimetre"])]
    if outside:
        raise HoposError("Cibles hors périmètre : " + ", ".join(outside))
    unit = f"hopos-scan-{datetime.now():%Y%m%d%H%M%S}"
    res = run(["systemd-run", "--user", f"--unit={unit}", f"--on-calendar={when:%Y-%m-%d %H:%M:00}",
               "--timer-property=AccuracySec=1s", "/usr/local/bin/hopos", "run-guarded", "--", *argv], timeout=20)
    if res.returncode != 0:
        raise HoposError(res.stderr.strip())
    journal("schedule", f"{when:%Y-%m-%d %H:%M} {shlex.join(argv)}")
    print(f"Planifié pour {when:%Y-%m-%d %H:%M} ({unit}). Annuler : systemctl --user stop {unit}.timer")
    return 0


def run_guarded(argv: list[str]) -> int:
    """Exécution planifiée : re-vérifie fenêtre et périmètre au moment de lancer."""
    try:
        root = mission_dir()
    except HoposError as exc:
        notify("Scan planifié annulé", str(exc), "critical")
        return 3
    if scope_check(argv, False) != 0:
        notify("Scan planifié refusé", "Hors fenêtre ou hors périmètre.", "critical")
        return 3
    out = root / "scans" / f"{datetime.now():%Y%m%d-%H%M%S}-{Path(argv[0]).name}.log"
    with open(out, "w", encoding="utf-8") as fh:
        os.chmod(out, 0o600)
        code = subprocess.run(argv, stdout=fh, stderr=subprocess.STDOUT).returncode
    journal("scan-done", f"{shlex.join(argv)} → {out.name} (code {code})")
    notify("Scan planifié terminé", out.name)
    return code

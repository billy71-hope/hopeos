"""Service hopOS Radar (root) : surveille la connexion réseau et réalise les audits.

- À chaque nouvelle connexion : audit automatique si le réseau est autorisé (et l'option
  « audit automatique » active), sinon événement « autorisation requise » pour l'interface.
- Un seul audit à la fois ; uniquement sur le sous-réseau actuellement connecté.
- Accès au socket : root et membres du groupe « sudo » (vérifié par SO_PEERCRED).
"""

from __future__ import annotations

import grp
import os
import pwd
import socket
import socketserver
import struct
import sys
import threading
import time
import traceback

from . import VERSION, netinfo, scanner, sentinel, store
from .protocol import MAX_REQUEST, SOCKET_PATH, RadarError, encode, read_line

ALLOWED_GROUP = os.environ.get("HOPOS_RADAR_GROUP", "sudo")
POLL_SECONDS = 4
SETTLE_SECONDS = 6
KINDS = {"personnel": "Mon réseau (personnel ou entreprise)", "client": "Réseau d'un client sous contrat"}


def _text(value, limit: int, required: bool = False) -> str:
    if not isinstance(value, str):
        if required:
            raise RadarError("champ texte attendu")
        return ""
    value = netinfo.clean_text(value.strip(), limit)
    if required and not value:
        raise RadarError("champ obligatoire manquant")
    return value


def _bool(value) -> bool:
    if not isinstance(value, bool):
        raise RadarError("valeur oui/non attendue")
    return value


class Radar:
    def __init__(self):
        self.lock = threading.RLock()
        self.network: dict | None = None
        self.job: dict | None = None          # audit en cours
        self.cancel = threading.Event()
        self.subscribers: list = []
        self.sub_lock = threading.Lock()
        self.pending_auto: str | None = None

    # -------------------------------------------------------------- événements
    def emit(self, event: dict) -> None:
        data = encode(event)
        with self.sub_lock:
            alive = []
            for s in self.subscribers:
                try:
                    s.sendall(data)
                    alive.append(s)
                except OSError:
                    try:
                        s.close()
                    except OSError:
                        pass
            self.subscribers = alive

    def status(self) -> dict:
        with self.lock:
            net = self.network
            auth = store.authorization(net["net_id"]) if net else None
            return {
                "version": VERSION,
                "privileged": os.geteuid() == 0,
                "network": net,
                "authorization": auth,
                "job": dict(self.job) if self.job else None,
                "last_scan": store.last_scan_for(net["net_id"]) if net else None,
                "profiles": {k: {"label": v["label"], "hint": v["hint"]} for k, v in scanner.PROFILES.items()},
                "kinds": KINDS,
            }

    # -------------------------------------------------------------- surveillance
    def watch(self) -> None:
        last_id = None
        while True:
            try:
                net = netinfo.current()
            except Exception:  # noqa: BLE001 — la surveillance ne doit jamais s'arrêter
                net = None
            nid = net["net_id"] if net else None
            with self.lock:
                self.network = net
            if nid != last_id:
                last_id = nid
                SENTINEL.on_network(net)
                self.emit({"event": "network", "network": net,
                           "authorization": store.authorization(nid) if nid else None})
                if net:
                    self._on_connect(net)
            time.sleep(POLL_SECONDS)

    def _on_connect(self, net: dict) -> None:
        auth = store.authorization(net["net_id"])
        if not auth:
            self.emit({"event": "authorization_required", "network": net})
            return
        if auth.get("autoscan"):
            nid = net["net_id"]
            self.pending_auto = nid

            def later():
                time.sleep(SETTLE_SECONDS)
                with self.lock:
                    still = self.network and self.network["net_id"] == nid
                if still and self.pending_auto == nid:
                    try:
                        self.start_scan(auth.get("profile", "standard"), "automatique")
                    except RadarError:
                        pass
            threading.Thread(target=later, daemon=True).start()

    # -------------------------------------------------------------- audits
    def start_scan(self, profile: str, who: str) -> dict:
        if profile not in scanner.PROFILES:
            raise RadarError("profil d'audit inconnu")
        with self.lock:
            net = self.network
            if not net:
                raise RadarError("Aucun réseau connecté.")
            auth = store.authorization(net["net_id"])
            if not auth:
                raise RadarError("Ce réseau n'est pas autorisé : confirmez d'abord l'autorisation d'audit.")
            if self.job:
                raise RadarError("Un audit est déjà en cours.")
            self.cancel = threading.Event()
            self.job = {"network": net["label"], "net_id": net["net_id"], "profile": profile,
                        "progress": 0, "step": "Préparation…", "started": store.now(), "by": who}
            job_net, cancel, cve = dict(net), self.cancel, bool(auth.get("cve_online"))
        store.audit_log(f"AUDIT début réseau={net['label']!r} plage={net['scan_range']} profil={profile} par={who}")
        self.emit({"event": "scan_started", "job": dict(self.job)})
        threading.Thread(target=self._run, args=(job_net, profile, cve, cancel, auth, who), daemon=True).start()
        return dict(self.job)

    def _run(self, net, profile, cve, cancel, auth, who) -> None:
        last = {"t": 0.0, "p": -1}

        def progress(pct: int, step: str):
            with self.lock:
                if self.job:
                    self.job.update(progress=pct, step=step)
            now = time.monotonic()
            if pct != last["p"] and (now - last["t"] > 0.5 or pct in (100,)):
                last.update(t=now, p=pct)
                self.emit({"event": "scan_progress", "progress": pct, "step": step})

        try:
            result = scanner.run_scan(net, profile, cve, cancel, progress, lambda _t: None)
            result["authorization"] = {k: auth.get(k) for k in ("kind", "label", "reference", "granted_by", "granted_at")}
            result["launched_by"] = who
            scan_id = store.save_scan(result)
            s = result["summary"]
            store.audit_log(f"AUDIT fin réseau={net['label']!r} id={scan_id} hôtes={s['host_count']} score={s['score']}")
            self.emit({"event": "scan_done", "id": scan_id, "network": net["label"], "summary": s})
        except scanner.Cancelled:
            store.audit_log(f"AUDIT annulé réseau={net['label']!r}")
            self.emit({"event": "scan_cancelled"})
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            store.audit_log(f"AUDIT échec réseau={net['label']!r} erreur={exc!s:.200}")
            self.emit({"event": "scan_failed", "error": f"L'audit a échoué : {exc!s:.200}"})
        finally:
            with self.lock:
                self.job = None

    # -------------------------------------------------------------- requêtes
    def handle(self, req: dict, user: str) -> dict:
        op = req.get("op")
        if op == "status":
            return self.status()
        if op == "authorize":
            with self.lock:
                net = self.network
            if not net or req.get("net_id") != net["net_id"]:
                raise RadarError("Le réseau a changé : vérifiez de nouveau avant d'autoriser.")
            if req.get("attest") is not True:
                raise RadarError("L'attestation d'autorisation est obligatoire.")
            kind = req.get("kind")
            if kind not in KINDS:
                raise RadarError("type d'autorisation inconnu")
            label = _text(req.get("label"), 80, required=True)
            reference = _text(req.get("reference"), 120, required=(kind == "client"))
            profile = req.get("profile", "standard")
            if profile not in scanner.PROFILES:
                raise RadarError("profil d'audit inconnu")
            entry = store.authorize(net, {
                "kind": kind, "label": label, "reference": reference, "profile": profile,
                "autoscan": _bool(req.get("autoscan", True)), "cve_online": _bool(req.get("cve_online", False)),
                "granted_by": user,
            })
            store.audit_log(f"AUTORISATION réseau={net['label']!r} id={net['net_id']} type={kind} "
                            f"libellé={label!r} réf={reference!r} par={user}")
            self.emit({"event": "authorized", "authorization": entry})
            if req.get("scan_now") is True:
                self.start_scan(profile, user)
            return {"authorization": entry}
        if op == "revoke":
            nid = _text(req.get("net_id"), 16, required=True)
            ok = store.revoke(nid)
            if ok:
                store.audit_log(f"RÉVOCATION id={nid} par={user}")
                self.emit({"event": "revoked", "net_id": nid})
            return {"revoked": ok}
        if op == "authorizations":
            return {"items": list(store.authorizations().values())}
        if op == "scan":
            return {"job": self.start_scan(req.get("profile", "standard"), user)}
        if op == "cancel":
            with self.lock:
                running = self.job is not None
                self.cancel.set()
            return {"cancelled": running}
        if op == "history":
            return {"items": store.history()}
        if op == "get":
            scan = store.load_scan(_text(req.get("id"), 40, required=True))
            if scan is None:
                raise RadarError("Audit introuvable.")
            return {"scan": scan}
        if isinstance(op, str) and op.startswith("sentinel_"):
            return SENTINEL.handle(op, req, user)
        if op == "delete":
            return {"deleted": store.delete_scan(_text(req.get("id"), 40, required=True))}
        raise RadarError("opération inconnue")


RADAR = Radar()
SENTINEL = sentinel.Sentinel(RADAR.emit)


def _peer_allowed(sock: socket.socket) -> tuple[bool, str]:
    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, gid = struct.unpack("3i", creds)
    try:
        pw = pwd.getpwuid(uid)
    except KeyError:
        return False, str(uid)
    if uid == 0 or uid == os.geteuid():
        return True, pw.pw_name
    try:
        allowed_gid = grp.getgrnam(ALLOWED_GROUP).gr_gid
    except KeyError:
        return False, pw.pw_name
    return allowed_gid in os.getgrouplist(pw.pw_name, gid), pw.pw_name


class Handler(socketserver.StreamRequestHandler):
    timeout = 30

    def handle(self):
        ok, user = _peer_allowed(self.request)
        if not ok:
            self.wfile.write(encode({"ok": False, "error": "accès refusé"}))
            return
        try:
            req = read_line(self.rfile, MAX_REQUEST)
            if req is None:
                return
            if req.get("op") == "subscribe":
                self.request.settimeout(None)
                self.request.sendall(encode({"ok": True, "event": "hello", **RADAR.status()}))
                with RADAR.sub_lock:
                    RADAR.subscribers.append(self.request)
                # Garde la connexion ouverte jusqu'à sa fermeture par le client.
                while self.request.recv(1024):
                    pass
                return
            reply = RADAR.handle(req, user)
            self.wfile.write(encode({"ok": True, **reply}))
        except RadarError as exc:
            self.wfile.write(encode({"ok": False, "error": str(exc)}))
        except (OSError, ValueError):
            return


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> int:
    path = SOCKET_PATH
    path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    old = os.umask(0o117)
    server = Server(str(path), Handler)
    os.umask(old)
    if os.geteuid() == 0:
        gid = grp.getgrnam(ALLOWED_GROUP).gr_gid
        os.chown(path.parent, 0, gid)
        os.chmod(path.parent, 0o750)
        os.chown(path, 0, gid)
        os.chmod(path, 0o660)
    threading.Thread(target=RADAR.watch, daemon=True).start()
    print(f"hopOS Radar {VERSION} à l'écoute sur {path}", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    finally:
        path.unlink(missing_ok=True)
    return 0

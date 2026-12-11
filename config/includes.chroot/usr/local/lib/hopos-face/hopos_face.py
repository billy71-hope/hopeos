"""hopos-face — déverrouillage facial de l'ÉCRAN et de la SESSION uniquement.

  sudo hopos-face enroll [utilisateur]   enregistre le visage (≈ 10 s)
  sudo hopos-face test [utilisateur]     vérifie la reconnaissance
  sudo hopos-face remove [utilisateur]   supprime les données faciales
  sudo hopos-face status                 état de l'installation
  hopos-face auth                        appelé par PAM (pam_exec), ne pas lancer à la main

Sécurité :
- utilisé UNIQUEMENT par les services PAM de la liste ALLOWED_SERVICES (écran de
  connexion / verrouillage). sudo, su, polkit, SSH : toujours le mot de passe ;
- le disque chiffré (LUKS) se déverrouille toujours par phrase secrète au démarrage ;
- en cas d'échec ou de doute, le mot de passe est demandé (repli) ;
- caméra RGB sans infrarouge : une photo de haute qualité peut tromper le système.
  C'est un confort, pas une barrière forte : verrouillez toujours votre poste.

Moteur : OpenCV YuNet (détection) + SFace (reconnaissance), 100 % hors ligne.
"""

from __future__ import annotations

import json
import os
import re
import sys
import syslog
import time
from pathlib import Path

MODEL_DIR = Path("/usr/share/hopos-face")
DATA_DIR = Path("/etc/hopos-face")
USERS_DIR = DATA_DIR / "users"
CONFIG_FILE = DATA_DIR / "config.json"
STATE_DIR = Path("/run/hopos-face")

ALLOWED_SERVICES = {"lightdm", "lightdm-greeter", "xfce4-screensaver", "light-locker"}
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")

DEFAULTS = {
    "camera": 0,
    "threshold": 0.50,        # similarité cosinus SFace (seuil de référence : 0.363) — volontairement strict
    "required_matches": 3,    # nombre d'images concordantes exigées
    "timeout": 4.0,           # secondes d'essai avant repli sur le mot de passe
    "min_face_px": 90,        # visage trop petit = trop loin / photo réduite
    "max_failures": 5,        # échecs avant blocage temporaire
    "lockout_seconds": 600,
}


# ----------------------------------------------------------------- utilitaires

def log(msg: str, prio: int = syslog.LOG_NOTICE) -> None:
    syslog.openlog("hopos-face", 0, syslog.LOG_AUTHPRIV)
    syslog.syslog(prio, msg)


def load_config() -> dict:
    cfg = dict(DEFAULTS)
    try:
        data = json.loads(CONFIG_FILE.read_text())
        for key, default in DEFAULTS.items():
            if isinstance(data.get(key), type(default)):
                cfg[key] = data[key]
    except (OSError, ValueError):
        pass
    cfg["threshold"] = max(0.40, min(0.80, float(cfg["threshold"])))  # jamais plus laxiste que 0.40
    cfg["required_matches"] = max(2, int(cfg["required_matches"]))
    return cfg


def valid_user(user: str | None) -> str | None:
    return user if user and USER_RE.match(user) else None


def template_path(user: str) -> Path:
    return USERS_DIR / f"{user}.npz"


# --------------------------------------------------------------- moteur facial

class Engine:
    def __init__(self):
        import cv2

        self.cv2 = cv2
        self.detector = cv2.FaceDetectorYN.create(
            str(MODEL_DIR / "face_detection_yunet_2023mar.onnx"), "", (320, 320),
            score_threshold=0.9, nms_threshold=0.3, top_k=10,
        )
        self.recognizer = cv2.FaceRecognizerSF.create(
            str(MODEL_DIR / "face_recognition_sface_2021dec.onnx"), ""
        )

    def faces(self, frame):
        h, w = frame.shape[:2]
        self.detector.setInputSize((w, h))
        _, faces = self.detector.detect(frame)
        return [] if faces is None else list(faces)

    def embed(self, frame, face):
        import numpy as np

        aligned = self.recognizer.alignCrop(frame, face)
        feat = self.recognizer.feature(aligned).flatten().astype("float32")
        return feat / (np.linalg.norm(feat) + 1e-9)


def single_usable_face(engine: Engine, frame, cfg: dict):
    """Exactement un visage, assez grand, image assez lumineuse — sinon None."""
    if frame is None or frame.mean() < 35:  # trop sombre
        return None
    faces = engine.faces(frame)
    if len(faces) != 1:
        return None  # plusieurs personnes devant l'écran : refus
    face = faces[0]
    if min(face[2], face[3]) < cfg["min_face_px"]:
        return None
    return face


def open_camera(index: int):
    import cv2

    cap = cv2.VideoCapture(index, cv2.CAP_V4L2)
    if not cap.isOpened():
        return None
    cap.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
    cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
    for _ in range(5):  # laisse l'exposition automatique se régler
        cap.read()
    return cap


# ------------------------------------------------------------ vérification

def verify(frames, engine: Engine, templates, cfg: dict) -> tuple[bool, float]:
    """Parcourt des images ; succès si `required_matches` images concordent
    ET si le visage bouge légèrement entre elles (rejette une image figée injectée)."""
    import numpy as np

    matches, positions, best = 0, [], 0.0
    for frame in frames:
        face = single_usable_face(engine, frame, cfg)
        if face is None:
            continue
        score = float(np.max(templates @ engine.embed(frame, face)))
        best = max(best, score)
        if score >= cfg["threshold"]:
            matches += 1
            positions.append(face[4:14].copy())  # 5 points de repère (yeux, nez, bouche)
            if matches >= cfg["required_matches"]:
                spread = float(np.std(np.array(positions), axis=0).mean())
                if spread > 0.3:  # pixels : une image strictement identique donne ~0
                    return True, best
    return False, best


def camera_frames(cap, timeout: float):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ok, frame = cap.read()
        if ok:
            yield frame


# --------------------------------------------------------- blocage anti-force

def _fail_file(user: str) -> Path:
    return STATE_DIR / f"{user}.fails"


def locked_out(user: str, cfg: dict) -> bool:
    try:
        stamps = [float(x) for x in _fail_file(user).read_text().split()]
    except (OSError, ValueError):
        return False
    recent = [t for t in stamps if time.time() - t < cfg["lockout_seconds"]]
    return len(recent) >= cfg["max_failures"]


def record_failure(user: str, cfg: dict) -> None:
    STATE_DIR.mkdir(mode=0o700, exist_ok=True)
    path = _fail_file(user)
    try:
        stamps = [float(x) for x in path.read_text().split()]
    except (OSError, ValueError):
        stamps = []
    stamps = [t for t in stamps if time.time() - t < cfg["lockout_seconds"]] + [time.time()]
    path.write_text(" ".join(f"{t:.0f}" for t in stamps))
    path.chmod(0o600)


def clear_failures(user: str) -> None:
    _fail_file(user).unlink(missing_ok=True)


# ------------------------------------------------------------------ commandes

def cmd_auth() -> int:
    """Point d'entrée PAM. Code 0 = visage reconnu ; tout autre code = mot de passe."""
    service = os.environ.get("PAM_SERVICE", "")
    user = valid_user(os.environ.get("PAM_USER"))
    if os.environ.get("PAM_TYPE") != "auth" or service not in ALLOWED_SERVICES:
        return 1
    if os.environ.get("PAM_RHOST") or os.geteuid() != 0 or user is None:
        return 1
    tpl = template_path(user)
    if not tpl.exists():
        return 1
    cfg = load_config()
    if locked_out(user, cfg):
        log(f"visage bloqué temporairement pour {user} (trop d'échecs)", syslog.LOG_WARNING)
        return 1

    import numpy as np

    templates = np.load(tpl)["features"]
    cap = open_camera(cfg["camera"])
    if cap is None:
        return 1
    try:
        ok, score = verify(camera_frames(cap, cfg["timeout"]), Engine(), templates, cfg)
    finally:
        cap.release()
    if ok:
        clear_failures(user)
        log(f"déverrouillage facial accepté pour {user} via {service} (score {score:.2f})")
        return 0
    record_failure(user, cfg)
    log(f"déverrouillage facial refusé pour {user} via {service} (meilleur score {score:.2f})",
        syslog.LOG_WARNING)
    return 1


def require_root() -> None:
    if os.geteuid() != 0:
        sys.exit("À lancer avec sudo.")


def target_user(args: list[str]) -> str:
    user = valid_user(args[0] if args else os.environ.get("SUDO_USER"))
    if user is None:
        sys.exit("Utilisateur invalide. Exemple : sudo hopos-face enroll hopos")
    return user


def cmd_enroll(args: list[str]) -> int:
    require_root()
    import numpy as np

    user = target_user(args)
    cfg = load_config()
    cap = open_camera(cfg["camera"])
    if cap is None:
        sys.exit("Caméra introuvable.")
    engine = Engine()
    print(f"Enregistrement du visage de {user}.")
    print("Placez-vous face à la caméra, bien éclairé, seul dans le champ.")
    print("Bougez légèrement la tête (gauche, droite, haut, bas) pendant 10 secondes…")
    feats, deadline = [], time.monotonic() + 12
    try:
        while time.monotonic() < deadline and len(feats) < 20:
            ok, frame = cap.read()
            face = single_usable_face(engine, frame, cfg) if ok else None
            if face is not None:
                feats.append(engine.embed(frame, face))
                print(f"  échantillon {len(feats)}/20", end="\r", flush=True)
                time.sleep(0.4)
    finally:
        cap.release()
    print()
    if len(feats) < 8:
        sys.exit("Pas assez d'images exploitables. Améliorez l'éclairage et réessayez.")
    USERS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(DATA_DIR, 0o700)
    tmp = template_path(user).with_suffix(".tmp.npz")
    np.savez(tmp, features=np.stack(feats))
    os.chmod(tmp, 0o600)
    tmp.replace(template_path(user))
    clear_failures(user)
    log(f"visage enregistré pour {user} ({len(feats)} échantillons)")
    print(f"Visage enregistré ({len(feats)} échantillons). Testez : sudo hopos-face test {user}")
    return 0


def cmd_test(args: list[str]) -> int:
    require_root()
    import numpy as np

    user = target_user(args)
    if not template_path(user).exists():
        sys.exit(f"Aucun visage enregistré pour {user}.")
    cfg = load_config()
    cap = open_camera(cfg["camera"])
    if cap is None:
        sys.exit("Caméra introuvable.")
    print("Regardez la caméra…")
    try:
        ok, score = verify(camera_frames(cap, cfg["timeout"]), Engine(),
                           np.load(template_path(user))["features"], cfg)
    finally:
        cap.release()
    print(f"{'✔ Reconnu' if ok else '✘ Non reconnu'} — meilleur score {score:.2f} (seuil {cfg['threshold']:.2f})")
    return 0 if ok else 1


def cmd_remove(args: list[str]) -> int:
    require_root()
    user = target_user(args)
    template_path(user).unlink(missing_ok=True)
    clear_failures(user)
    log(f"données faciales supprimées pour {user}")
    print(f"Données faciales de {user} supprimées.")
    return 0


def cmd_status() -> int:
    models = all((MODEL_DIR / m).exists() for m in (
        "face_detection_yunet_2023mar.onnx", "face_recognition_sface_2021dec.onnx"))
    print(f"Modèles : {'OK' if models else 'MANQUANTS'}")
    print(f"Services autorisés : {', '.join(sorted(ALLOWED_SERVICES))} (jamais sudo/su/ssh)")
    try:
        users = sorted(p.stem for p in USERS_DIR.glob("*.npz"))
        print(f"Visages enregistrés : {', '.join(users) or 'aucun'}")
    except PermissionError:
        print("Visages enregistrés : (lancez avec sudo pour voir)")
    return 0


def main() -> int:
    args = sys.argv[1:]
    cmd = args[0] if args else "--help"
    rest = args[1:]
    if cmd == "auth":
        try:
            return cmd_auth()
        except Exception as exc:  # toute erreur = repli sur le mot de passe
            log(f"erreur interne, repli mot de passe : {exc}", syslog.LOG_ERR)
            return 1
    if cmd == "enroll":
        return cmd_enroll(rest)
    if cmd == "test":
        return cmd_test(rest)
    if cmd == "remove":
        return cmd_remove(rest)
    if cmd == "status":
        return cmd_status()
    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main())

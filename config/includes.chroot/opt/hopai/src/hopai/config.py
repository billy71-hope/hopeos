"""Configuration de hopAI : valeurs par défaut + ~/.config/hopai/config.toml."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path

_CFG_BASE = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
_DATA_BASE = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
# NOVA s'appelle désormais hopAI : reprise automatique des anciens réglages et de la connexion.
for _base in (_CFG_BASE, _DATA_BASE):
    if (_base / "nova").is_dir() and not (_base / "hopai" / "config.toml").exists() \
            and not (_base / "hopai" / "workspace").exists():
        try:
            (_base / "hopai").mkdir(mode=0o700, parents=True, exist_ok=True)
            for _item in (_base / "nova").iterdir():
                _item.rename(_base / "hopai" / _item.name)
        except OSError:
            pass
CONFIG_DIR = _CFG_BASE / "hopai"
CONFIG_FILE = CONFIG_DIR / "config.toml"
DATA_DIR = _DATA_BASE / "hopai"
# Profil Claude Code dédié à hopAI (connexion abonnement, sessions), isolé du vôtre.
CLAUDE_PROFILE_DIR = CONFIG_DIR / "claude"
# Jeton d'abonnement longue durée (claude setup-token), lisible par vous seul.
TOKEN_FILE = CONFIG_DIR / "oauth_token"

SHARE_DIR = Path("/opt/hopai/models")

DEFAULT_CONFIG = """\
# Configuration de hopAI — modifiez puis relancez « hopai ».

# Mot d'activation prononcé avant chaque commande vocale (minuscules).
# Variantes acceptées automatiquement : hopos (et ses transcriptions proches).
wake_word = "hopos"

# Modèle Claude : "sonnet" (rapide et précis), "haiku" (le plus rapide), "opus" (le plus fort).
model = "sonnet"
# Modèle de secours si le principal est saturé.
fallback_model = "haiku"
# Effort de réflexion : low = réponses vocales vives ; medium/high = analyses poussées.
effort = "low"
# Démarre la session Claude dès l'ouverture de hopAI (première réponse plus rapide).
prewarm = true

# Conversation : après une réponse, hopAI écoute la suite sans mot d'activation
# pendant ce nombre de secondes (0 = désactivé).
follow_up_seconds = 8

# Profil Claude Code isolé pour hopAI (recommandé) : vos réglages, hooks,
# plugins et CLAUDE.md personnels ne sont pas chargés. Connexion : « hopai --login ».
isolated_profile = true

# Écoute vocale permanente au démarrage (false = uniquement Super+Espace).
voice_enabled = true

# Synthèse vocale des réponses.
speak = true
"""


@dataclass
class Config:
    wake_word: str = "hopos"
    model: str = "sonnet"
    fallback_model: str = "haiku"
    effort: str = "low"
    prewarm: bool = True
    follow_up_seconds: int = 8
    isolated_profile: bool = True
    voice_enabled: bool = True
    speak: bool = True
    vosk_model: Path = field(default=SHARE_DIR / "vosk-fr")
    piper_voice: Path = field(default=SHARE_DIR / "piper" / "fr_FR-siwis-medium.onnx")


_MODEL_ALLOWED = set("abcdefghijklmnopqrstuvwxyz0123456789-.[]")


def load() -> Config:
    """Charge la configuration ; crée le fichier par défaut au premier lancement."""
    CONFIG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not CONFIG_FILE.exists():
        CONFIG_FILE.write_text(DEFAULT_CONFIG, encoding="utf-8")

    cfg = Config()
    try:
        data = tomllib.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        print(f"[hopai] config ignorée ({exc}), valeurs par défaut utilisées")
        data = {}

    known = {f.name for f in fields(Config)} - {"vosk_model", "piper_voice"}
    for key, value in data.items():
        if key not in known:
            continue
        default = getattr(cfg, key)
        if isinstance(default, bool) and isinstance(value, bool):
            setattr(cfg, key, value)
        elif isinstance(default, str) and isinstance(value, str):
            setattr(cfg, key, value.strip())
        elif isinstance(default, int) and not isinstance(default, bool) and isinstance(value, int):
            setattr(cfg, key, max(0, min(60, value)))

    cfg.wake_word = cfg.wake_word.lower() or "hopos"
    # Le modèle est passé en argument à Claude Code : caractères restreints.
    for attr in ("model", "fallback_model"):
        val = getattr(cfg, attr)
        if not set(val.lower()) <= _MODEL_ALLOWED or len(val) > 64:
            setattr(cfg, attr, "")
    if cfg.effort not in {"low", "medium", "high", "xhigh", "max"}:
        cfg.effort = "low"
    return cfg

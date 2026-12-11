"""Point d'entrée de hopAI (anciennement hopAI).

  hopai                ouvre le HUD (ou le ramène au premier plan)
  hopai --listen       parler / interrompre (raccourci Super+Espace)
  hopai --hidden       démarre en arrière-plan à l'ouverture de session
  hopai --text         conversation dans le terminal (réponse en flux)
  hopai --login        connexion durable à votre abonnement Claude (jeton longue durée)
  hopai --login-web    connexion classique par navigateur (renouvelée automatiquement)
  hopai --logout       supprime le jeton enregistré
  hopai --status       état de la connexion
  hopai --reset        nouvelle conversation (oublie le contexte en cours)
  hopai --mcp          serveur d'outils (lancé automatiquement par Claude Code)
"""

from __future__ import annotations

import sys
import threading

from . import config as hopai_config
from .tools import TOOL_NAMES

APP_ID = "org.hopos.hopAI"


# ---------------------------------------------------------------- connexion

def run_login() -> int:
    """Jeton d'abonnement longue durée : hopAI ne se déconnecte plus."""
    import getpass
    import subprocess

    from .brain import claude_binary, claude_env, login_status, save_token

    cfg = hopai_config.load()
    exe = claude_binary()
    if not exe:
        print("Claude Code n'est pas installé.")
        return 1
    print("━━ Connexion durable de hopAI à votre abonnement Claude (Pro / Max) ━━")
    print("1. Le navigateur va s'ouvrir : connectez-vous avec votre compte claude.ai.")
    print("2. Un jeton longue durée s'affichera ici : copiez-le entièrement.")
    print("Aucune facturation à l'usage : ce jeton utilise uniquement votre abonnement.\n")
    subprocess.run([exe, "setup-token"], env=claude_env(cfg), check=False)
    print()
    for _ in range(3):
        token = getpass.getpass("Collez le jeton (saisie masquée) puis Entrée : ")
        try:
            save_token(token)
            break
        except ValueError as exc:
            print(f"✘ {exc}")
    else:
        return 1
    ok, why = login_status(cfg)
    print(("✔ " if ok else "✘ ") + why)
    print("Jeton enregistré dans ~/.config/hopai/oauth_token (lisible par vous seul).")
    return 0 if ok else 1


def run_login_web() -> int:
    import os

    from .brain import claude_binary, claude_env

    exe = claude_binary()
    if not exe:
        print("Claude Code n'est pas installé.")
        return 1
    os.execve(exe, [exe, "auth", "login", "--claudeai"], claude_env(hopai_config.load()))
    return 0


def run_logout() -> int:
    from .config import TOKEN_FILE

    TOKEN_FILE.unlink(missing_ok=True)
    print("Jeton hopAI supprimé.")
    return 0


def run_status() -> int:
    from .brain import login_status

    ok, why = login_status(hopai_config.load())
    print(("✔ " if ok else "✘ ") + why)
    return 0 if ok else 1


# ------------------------------------------------------------- mode texte

def run_text_mode() -> int:
    from .brain import Brain

    cfg = hopai_config.load()
    brain = Brain(cfg, TOOL_NAMES)
    print("hopAI — conversation. « quitter » pour sortir, « reset » pour repartir de zéro.")
    try:
        while True:
            try:
                text = input("\nvous › ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return 0
            if text.lower() in {"quitter", "exit", "quit"}:
                return 0
            if text.lower() == "reset":
                brain.reset()
                print("hopai › Nouvelle conversation.")
                continue
            if text:
                print("hopai › ", end="", flush=True)
                streamed: list[str] = []

                def show(delta: str) -> None:
                    streamed.append(delta)
                    print(delta, end="", flush=True)

                reply = brain.ask(text[:4000], show)
                print("" if streamed else reply)
    finally:
        brain.stop()


# --------------------------------------------------------------- interface

def run_gui(argv: list[str]) -> int:
    import gi

    gi.require_version("Gtk", "4.0")
    from gi.repository import Gio, GLib, Gtk

    from .brain import Brain, login_status
    from .hud import hopAIWindow
    from .voice import Listener, Speaker

    cfg = hopai_config.load()

    class hopAIApp(Gtk.Application):
        def __init__(self):
            super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
            self.window: hopAIWindow | None = None
            self.brain = Brain(cfg, TOOL_NAMES)
            self.speaker = Speaker(cfg.piper_voice)
            self.listener: Listener | None = None
            self.busy = threading.Lock()

        # Instance unique : `hopai --listen` ou `hopai --reset` arrivent ici.
        def do_command_line(self, command_line):
            args = command_line.get_arguments()[1:]
            self._ensure_started(show="--hidden" not in args)
            if "--listen" in args:
                self.push_to_talk()
            elif "--reset" in args:
                self.new_conversation()
            elif "--hidden" not in args:
                self.window.present()
            return 0

        def _ensure_started(self, show: bool) -> None:
            if self.window is not None:
                return
            self.hold()
            self.window = hopAIWindow(self, self.submit, self.push_to_talk, cfg.wake_word,
                                     on_reset=self.new_conversation)
            self.window.set_hide_on_close(True)
            self.speaker.warm()
            if cfg.voice_enabled:
                self.listener = Listener(
                    cfg.vosk_model, cfg.wake_word, self.speaker,
                    on_command=lambda t: GLib.idle_add(self.submit, t),
                    on_state=lambda s: GLib.idle_add(self._set_state, s),
                    on_partial=lambda p: GLib.idle_add(self.window.show_partial, p),
                )
                self.listener.start()
            else:
                self.window.set_state("offline")
            if show:
                self.window.present()
                self.window.add_message(
                    "hopai",
                    f"En ligne. Dites « {cfg.wake_word} » puis parlez-moi normalement, "
                    "ou appuyez sur Super+Espace. Je reste à l'écoute après chaque réponse.",
                )
            threading.Thread(target=self._startup_checks, daemon=True).start()

        def _startup_checks(self):
            ok, why = login_status(cfg)
            if not ok:
                GLib.idle_add(self.window.add_message, "hopai",
                              f"{why} Bouton profil ou « hopai --login » pour une connexion durable.")
                return
            if not self.busy.acquire(blocking=False):
                return
            try:
                self.brain.prewarm()  # la première vraie question sera rapide
            finally:
                self.busy.release()

        def _cue(self, name: str):
            """Bip d'interface ; le micro ignore ce son (marqué comme parole de hopAI)."""
            import subprocess
            import time as _t

            self.speaker.speaking.set()
            subprocess.Popen(["hopos", "sound", name], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            _t.sleep(0.35)
            if self.speaker.idle.is_set():
                self.speaker.speaking.clear()

        def _set_state(self, state: str):
            if state == "listening":
                threading.Thread(target=self._cue, args=("listen",), daemon=True).start()
            if self.window:
                self.window.set_state(state)
                if state == "error" and self.listener and self.listener.error:
                    self.window.add_message("hopai", f"Voix indisponible : {self.listener.error}.")
            return False

        def push_to_talk(self):
            """Super+Espace : coupe la parole de hopAI et écoute."""
            self.speaker.stop()
            self.brain.cancel.set()
            if self.listener and self.listener.is_alive():
                self.listener.arm()
            elif self.window:
                self.window.present()
                self.window.entry.grab_focus()

        def new_conversation(self):
            self.speaker.stop()
            threading.Thread(target=self.brain.reset, daemon=True).start()
            self.window.add_message("hopai", "Nouvelle conversation. Je vous écoute.")
            return False

        def submit(self, text: str):
            if not self.busy.acquire(blocking=False):
                self.window.add_message("hopai", "Une seconde, je termine ma réponse.")
                return False
            self.speaker.stop()
            self.window.add_message("user", text)
            self.window.set_state("thinking")
            bubble = self.window.start_stream()
            threading.Thread(target=self._work, args=(text, bubble), daemon=True).start()
            return False

        def _work(self, text: str, bubble):
            speak = cfg.speak and self.speaker.available
            first = [True]

            def on_text(delta: str):
                if first[0]:
                    first[0] = False
                    GLib.idle_add(self._set_state, "speaking" if speak else "thinking")
                GLib.idle_add(self.window.append_stream, bubble, delta)
                if speak:
                    self.speaker.feed(delta)

            try:
                reply = self.brain.ask(text, on_text)
                GLib.idle_add(self.window.finish_stream, bubble, reply)
                if speak:
                    if first[0]:  # rien n'a été diffusé (erreur, etc.) : lire la réponse finale
                        self.speaker.say(reply)
                    else:
                        self.speaker.flush()
                    self.speaker.wait_idle()
            finally:
                self.busy.release()
                if self.listener and self.listener.is_alive():
                    if cfg.follow_up_seconds:
                        self.listener.arm(cfg.follow_up_seconds)  # conversation continue
                    else:
                        GLib.idle_add(self._set_state, "idle")
                else:
                    GLib.idle_add(self._set_state, "offline")

        def do_shutdown(self):
            self.brain.stop()
            Gtk.Application.do_shutdown(self)

    return hopAIApp().run(argv)


def main() -> int:
    args = sys.argv[1:]
    if "--mcp" in args:
        from .mcp_server import main as mcp_main

        mcp_main()
        return 0
    handlers = {
        "--login": run_login, "--login-web": run_login_web, "--logout": run_logout,
        "--status": run_status, "--text": run_text_mode,
    }
    for flag, fn in handlers.items():
        if flag in args:
            return fn()
    if "--help" in args or "-h" in args:
        print(__doc__)
        return 0
    return run_gui(sys.argv)


if __name__ == "__main__":
    sys.exit(main())

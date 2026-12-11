"""Voix de hopAI : reconnaissance (Vosk) et synthèse (Piper), 100 % hors ligne.

- Synthèse en flux : chaque phrase est lue dès qu'elle est complète, pendant que
  Claude continue d'écrire la suite (latence perçue minimale).
- Conversation : après une réponse, l'écoute reste ouverte quelques secondes
  sans mot d'activation, pour enchaîner naturellement.
- Aucun son ne quitte la machine : seule la transcription texte part vers Claude.
"""

from __future__ import annotations

import json
import queue
import re
import threading
import time
from pathlib import Path
from typing import Callable

SAMPLE_RATE = 16000
COMMAND_WINDOW = 8.0
_SENTENCE_END = re.compile(r"(.+?[.!?…:;])(\s+|$)", re.S)


def _clean(text: str) -> str:
    text = re.sub(r"[*_`#>|]", "", text)
    text = re.sub(r"https?://\S+", "le lien affiché", text)
    return re.sub(r"\s+", " ", text).strip()


class Speaker:
    """File de phrases → Piper (modèle chargé une fois) → haut-parleur."""

    def __init__(self, voice_path: Path):
        self.voice_path = voice_path
        self._voice = None
        self._queue: queue.Queue[tuple[int, str]] = queue.Queue()
        self._buffer = ""
        self._gen = 0  # incrémenté à chaque interruption : les phrases plus anciennes sont abandonnées
        self.speaking = threading.Event()
        self.idle = threading.Event()
        self.idle.set()
        self.available = voice_path.exists()
        if self.available:
            threading.Thread(target=self._worker, daemon=True, name="hopai-tts").start()

    def _load(self):
        if self._voice is None:
            from piper import PiperVoice

            self._voice = PiperVoice.load(str(self.voice_path))
        return self._voice

    def warm(self) -> None:
        if self.available:
            threading.Thread(target=self._load, daemon=True).start()

    # --- alimentation en flux ---

    def feed(self, delta: str) -> None:
        """Ajoute du texte reçu en flux ; envoie chaque phrase complète à la synthèse."""
        if not self.available:
            return
        self._buffer += delta
        while True:
            m = _SENTENCE_END.match(self._buffer)
            if not m or len(m.group(1).strip()) < 2:
                break
            self._enqueue(m.group(1))
            self._buffer = self._buffer[m.end():]

    def flush(self) -> None:
        if self._buffer.strip():
            self._enqueue(self._buffer)
        self._buffer = ""

    def say(self, text: str) -> None:
        self.feed(text + " ")
        self.flush()

    def _enqueue(self, sentence: str) -> None:
        sentence = _clean(sentence)
        if sentence:
            self.idle.clear()
            self._queue.put((self._gen, sentence))

    def stop(self) -> None:
        """Interruption immédiate (raccourci ou nouvelle demande)."""
        self._gen += 1
        self._buffer = ""
        while not self._queue.empty():
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break
        if self._queue.empty() and not self.speaking.is_set():
            self.idle.set()

    def wait_idle(self, timeout: float = 120) -> None:
        self.idle.wait(timeout)

    # --- lecture ---

    def _worker(self) -> None:
        import sounddevice as sd

        while True:
            gen, sentence = self._queue.get()
            stopped = lambda: gen != self._gen  # noqa: E731
            if stopped():
                if self._queue.empty():
                    self.idle.set()
                continue
            try:
                voice = self._load()
                self.speaking.set()
                stream = None
                for chunk in voice.synthesize(sentence):
                    if stopped():
                        break
                    if stream is None:
                        stream = sd.RawOutputStream(
                            samplerate=chunk.sample_rate, channels=chunk.sample_channels, dtype="int16"
                        )
                        stream.start()
                    data = chunk.audio_int16_bytes
                    step = chunk.sample_rate // 5 * 2  # blocs de 200 ms : interruption réactive
                    for i in range(0, len(data), step):
                        if stopped():
                            break
                        stream.write(data[i:i + step])
                if stream is not None:
                    if stopped():
                        stream.abort()
                    else:
                        stream.stop()
                    stream.close()
            except Exception:
                pass
            finally:
                if self._queue.empty():
                    time.sleep(0.25)  # la fin de la phrase ne doit pas être captée par le micro
                    self.speaking.clear()
                    self.idle.set()


class Listener(threading.Thread):
    """Écoute continue : mot d'activation, puis phrase ; fenêtre de relance après réponse."""

    def __init__(
        self,
        model_dir: Path,
        wake_word: str,
        speaker: Speaker,
        on_command: Callable[[str], None],
        on_state: Callable[[str], None],
        on_partial: Callable[[str], None] | None = None,
    ):
        super().__init__(daemon=True, name="hopai-listener")
        self.model_dir = model_dir
        self.wake_word = wake_word.lower()
        # « hopOS » n'est pas dans le vocabulaire du modèle vocal français : il l'entend souvent en deux
        # mots (« hop os »), recollés dans _handle. « hop » seul n'est pas accepté (interjection
        # courante : faux déclenchements).
        self.wake_words = {self.wake_word, "hopos", "hoppos", "opos"}
        self.speaker = speaker
        self.on_command = on_command
        self.on_state = on_state
        self.on_partial = on_partial
        self._armed_until = 0.0
        self._audio: queue.Queue[bytes] = queue.Queue(maxsize=50)
        self.error: str | None = None

    def arm(self, seconds: float = COMMAND_WINDOW) -> None:
        """Écoute la prochaine phrase sans mot d'activation (push-to-talk, relance)."""
        if seconds <= 0:
            return
        self._armed_until = time.monotonic() + seconds
        self.on_state("listening")

    @property
    def armed(self) -> bool:
        return bool(self._armed_until) and time.monotonic() <= self._armed_until

    def _callback(self, indata, frames, time_info, status) -> None:
        if not self.speaker.speaking.is_set():
            try:
                self._audio.put_nowait(bytes(indata))
            except queue.Full:
                pass

    def run(self) -> None:
        try:
            import sounddevice as sd
            import vosk
        except ImportError as exc:
            self.error = f"modules audio manquants ({exc})"
            self.on_state("error")
            return
        if not self.model_dir.exists():
            self.error = f"modèle vocal absent : {self.model_dir}"
            self.on_state("error")
            return

        vosk.SetLogLevel(-1)
        rec = vosk.KaldiRecognizer(vosk.Model(str(self.model_dir)), SAMPLE_RATE)
        try:
            stream = sd.RawInputStream(samplerate=SAMPLE_RATE, blocksize=3200, dtype="int16",
                                       channels=1, callback=self._callback)
        except Exception as exc:
            self.error = f"micro indisponible ({exc})"
            self.on_state("error")
            return

        with stream:
            while True:
                try:
                    data = self._audio.get(timeout=0.4)
                except queue.Empty:
                    if self._armed_until and time.monotonic() > self._armed_until:
                        self._armed_until = 0.0
                        self.on_state("idle")
                    continue
                if rec.AcceptWaveform(data):
                    text = json.loads(rec.Result()).get("text", "").strip()
                    if text:
                        self._handle(text)
                elif self.on_partial and self.armed:
                    partial = json.loads(rec.PartialResult()).get("partial", "")
                    if partial:
                        self.on_partial(partial)

    def _handle(self, text: str) -> None:
        words = re.sub(r"\bh?op+ (?:os|oss|osse)\b", "hopos", text).split()
        hit = next((i for i, w in enumerate(words) if w in self.wake_words), None)
        if hit is not None:
            command = " ".join(words[hit + 1:]).strip()
            if command.split()[:1] in (["ai"], ["aï"], ["ia"]):  # « hopOS IA, … »
                command = " ".join(command.split()[1:])
            if command:
                self._armed_until = 0.0
                self.on_command(command)
            else:
                self.arm()
            return
        if self.armed:
            self._armed_until = 0.0
            self.on_command(text)

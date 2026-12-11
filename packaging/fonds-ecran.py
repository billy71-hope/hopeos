#!/usr/bin/env python3
"""Génère les fonds d'écran hopOS (SVG) : courbes de niveau sur fond blanc.

Pas de texte : le centre accueille le cercle des applications (hopos-orbite), que les courbes entourent.

Trois variantes, utilisées par `hopos mode` : standard (bleu → vert), mission (bleu → ambre),
alerte (rouge). Déterministe : même résultat à chaque exécution.
Usage : python3 packaging/fonds-ecran.py
"""
from __future__ import annotations

import math
import random
from pathlib import Path

W, H = 1920, 1080
OUT = Path(__file__).resolve().parent.parent / "config/includes.chroot/usr/share/backgrounds/hopos"
VARIANTES = {
    "hopos-wallpaper.svg": ("#1D5FD1", "#12804F"),
    "hopos-wallpaper-mission.svg": ("#1D5FD1", "#C27A0E"),
    "hopos-wallpaper-alerte.svg": ("#C62F2F", "#E0806A"),
}


def contour(cx: float, cy: float, r: float, seed: int, k: int) -> str:
    """Courbe fermée « organique » : cercle déformé par quelques harmoniques douces."""
    rnd = random.Random(seed)
    harm = [(n, rnd.uniform(0.02, 0.07), rnd.uniform(0, math.tau)) for n in (2, 3, 5)]
    pts = []
    for i in range(160):
        a = math.tau * i / 160
        d = 1 + sum(amp * math.sin(n * a + ph + k * 0.09) for n, amp, ph in harm)
        pts.append((cx + r * d * math.cos(a) * 1.18, cy + r * d * math.sin(a)))
    path = f"M{pts[0][0]:.1f} {pts[0][1]:.1f}" + "".join(f"L{x:.1f} {y:.1f}" for x, y in pts[1:]) + "Z"
    return path


def svg(c1: str, c2: str) -> str:
    lines = []
    # Deux reliefs : un grand à droite, un petit en bas à gauche
    for (cx, cy, r0, step, n, seed) in ((960, 524, 250, 30, 26, 7), (1700, 960, 30, 30, 10, 11)):
        for k in range(n):
            op = 0.55 - 0.42 * k / n
            w = 1.6 if k % 5 == 0 else 1
            lines.append(f'<path d="{contour(cx, cy, r0 + k * step, seed, k)}" stroke="url(#g)" '
                         f'stroke-opacity="{op:.2f}" stroke-width="{w}"/>')
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="{c1}"/>
      <stop offset="1" stop-color="{c2}"/>
    </linearGradient>
    <radialGradient id="halo" cx="0.72" cy="0.4" r="0.6">
      <stop offset="0" stop-color="{c1}" stop-opacity="0.07"/>
      <stop offset="1" stop-color="{c1}" stop-opacity="0"/>
    </radialGradient>
  </defs>
  <rect width="{W}" height="{H}" fill="#F7F9FB"/>
  <rect width="{W}" height="{H}" fill="url(#halo)"/>
  <g fill="none" stroke-linejoin="round">
    {chr(10).join("    " + l for l in lines).strip()}
  </g>
  </svg>
'''


if __name__ == "__main__":
    for name, (c1, c2) in VARIANTES.items():
        (OUT / name).write_text(svg(c1, c2), encoding="utf-8")
        print("Fond d'écran :", OUT / name)

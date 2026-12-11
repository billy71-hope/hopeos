#!/usr/bin/env python3
"""Génère la version HTML hors ligne du guide utilisateur (docs/guide-utilisateur.md).

Usage : python3 packaging/guide-html.py
Sortie : docs/*.html (copiés dans l'ISO par build.sh)

Page autonome : aucune ressource externe, CSP stricte (aucun script), jetons de design hopOS.
Le Markdown source est écrit par l'équipe hopOS ; le HTML brut éventuel y est échappé.
"""

from __future__ import annotations

import html
import sys
from pathlib import Path

try:
    import markdown
except ImportError:
    sys.exit("python3-markdown est requis : sudo apt install python3-markdown")

ROOT = Path(__file__).resolve().parent.parent
# Guides publiés en HTML (copiés dans /usr/share/doc/hopos par build.sh) : source → titre de l'onglet
GUIDES = {
    "guide-utilisateur.md": "Guide d'utilisation — hopOS 1.0.0",
    "vpn-wireguard-serveur.md": "Monter son serveur VPN WireGuard — hopOS",
}

CSS = """
:root {
  --color-bg: #05080F; --color-surface: #0B1220; --color-surface-2: #111A2E;
  --color-line: rgba(148, 163, 184, 0.16); --color-accent: #22D3EE; --color-accent-soft: rgba(34, 211, 238, 0.12);
  --color-text: #E2E8F0; --color-muted: #94A3B8; --color-warn: #FBBF24;
  --space-1: 0.25rem; --space-2: 0.5rem; --space-3: 0.75rem; --space-4: 1rem; --space-6: 1.5rem; --space-8: 2rem;
  --radius-1: 0.375rem; --radius-2: 0.75rem;
  --font-ui: "Inter", system-ui, sans-serif; --font-mono: "JetBrains Mono", ui-monospace, monospace;
  --font-title: "Orbitron", "Inter", sans-serif;
  --text-sm: 0.875rem; --text-base: 1rem; --text-lg: 1.25rem; --text-xl: 1.5rem; --text-2xl: 2rem;
}
* { box-sizing: border-box; }
html { background: var(--color-bg); color: var(--color-text); font: var(--text-base)/1.65 var(--font-ui); }
body { margin: 0; padding: var(--space-6) var(--space-4); }
main { max-width: 52rem; margin: 0 auto; }
h1 { font: 700 var(--text-xl)/1.25 var(--font-title); color: var(--color-accent); letter-spacing: 0.02em; margin: 0 0 var(--space-6); }
h2 { font: 700 var(--text-lg)/1.3 var(--font-title); margin: var(--space-8) 0 var(--space-4); padding-top: var(--space-4); border-top: 1px solid var(--color-line); }
h3 { font-size: var(--text-base); color: var(--color-accent); margin: var(--space-6) 0 var(--space-2); }
p, li { color: var(--color-text); }
a { color: var(--color-accent); text-underline-offset: 0.2em; transition: color 150ms ease; }
a:hover { color: #67E8F9; }
a:focus-visible { outline: 2px solid var(--color-accent); outline-offset: 2px; border-radius: var(--radius-1); }
strong { color: #F8FAFC; }
code { font: var(--text-sm) var(--font-mono); background: var(--color-surface-2); padding: 0.1em 0.4em; border-radius: var(--radius-1); }
pre { margin: var(--space-4) 0; padding: var(--space-3) var(--space-4); overflow-x: auto; background: var(--color-surface);
  border: 1px solid var(--color-line); border-radius: var(--radius-2); }
pre code { background: none; padding: 0; font-size: var(--text-sm); line-height: 1.6; color: #CFFAFE; }
blockquote { margin: var(--space-4) 0; padding: var(--space-3) var(--space-4); background: var(--color-accent-soft);
  border-left: 3px solid var(--color-accent); border-radius: 0 var(--radius-2) var(--radius-2) 0; }
blockquote p { margin: 0; }
hr { display: none; }
.table { overflow-x: auto; margin: var(--space-4) 0; border: 1px solid var(--color-line); border-radius: var(--radius-2); }
table { width: 100%; border-collapse: collapse; font-size: var(--text-sm); }
th, td { text-align: left; padding: var(--space-2) var(--space-3); vertical-align: top; }
th { background: var(--color-surface-2); color: var(--color-muted); font-weight: 600; }
tr + tr td { border-top: 1px solid var(--color-line); }
td { background: var(--color-surface); }
ol, ul { padding-left: var(--space-6); }
footer { max-width: 52rem; margin: var(--space-8) auto 0; color: var(--color-muted); font-size: var(--text-sm); }
@media (min-width: 48rem) { body { padding: var(--space-8) var(--space-6); } h1 { font-size: var(--text-2xl); } }
@media print { html { background: #fff; color: #000; } h1, h2, h3, a, strong, p, li { color: #000; } td, th { background: #fff; } }
"""


def render(src: Path, out: Path, title_text: str) -> None:
    md = markdown.Markdown(extensions=["tables", "toc", "sane_lists", "fenced_code"], output_format="html")
    # Aucun HTML brut accepté dans la source : il est affiché comme du texte
    md.preprocessors.deregister("html_block")
    md.inlinePatterns.deregister("html")
    body = md.convert(src.read_text(encoding="utf-8"))
    body = body.replace("<table>", '<div class="table"><table>').replace("</table>", "</table></div>")
    title = html.escape(title_text)
    page = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:">
<meta name="referrer" content="no-referrer">
<title>{title}</title>
<style>{CSS}</style>
</head>
<body>
<main>
{body}
</main>
<footer>hopOS 1.0.0 · guide hors ligne · /usr/share/doc/hopos/{out.name}</footer>
</body>
</html>
"""
    out.write_text(page, encoding="utf-8")
    print(f"Guide : {out.relative_to(ROOT)} ({len(page) // 1024} Ko)")


def main() -> int:
    for name, title_text in GUIDES.items():
        src = ROOT / "docs" / name
        render(src, src.with_suffix(".html"), title_text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

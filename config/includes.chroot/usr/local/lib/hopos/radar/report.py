"""Rapport d'audit HTML autonome (imprimable en PDF depuis le navigateur).

Toutes les données sont échappées (html.escape) ; la page n'exécute aucun script
et sa politique CSP interdit tout chargement externe.
"""

from __future__ import annotations

from datetime import datetime
from html import escape

from .rules import SEVERITIES

SEV_LABEL = {"critique": "Critique", "haute": "Haute", "moyenne": "Moyenne", "faible": "Faible",
             "info": "Information", "aucune": "Aucune"}

CSS = """
:root{--color-bg:#fff;--color-text:#0f172a;--color-muted:#475569;--color-line:#e2e8f0;
--color-accent:#0e7490;--color-critique:#be123c;--color-haute:#c2410c;--color-moyenne:#a16207;
--color-faible:#0e7490;--color-info:#475569;--space-1:4px;--space-2:8px;--space-3:16px;--space-4:24px;
--space-5:40px;--radius-1:6px;--font-ui:Inter,"DejaVu Sans",sans-serif;--font-mono:"JetBrains Mono","DejaVu Sans Mono",monospace}
*{box-sizing:border-box}body{margin:0;background:var(--color-bg);color:var(--color-text);
font:0.875rem/1.55 var(--font-ui)}main{max-width:62rem;margin:0 auto;padding:var(--space-5) var(--space-4)}
h1{font-size:2rem;margin:0 0 var(--space-1);letter-spacing:.02em}h2{font-size:1.25rem;margin:var(--space-5) 0 var(--space-3);
padding-bottom:var(--space-2);border-bottom:2px solid var(--color-line)}h3{font-size:1rem;margin:0}
.muted{color:var(--color-muted)}.mono{font-family:var(--font-mono);font-size:.8125rem}
.cover{border-left:4px solid var(--color-accent);padding-left:var(--space-3)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(9rem,1fr));gap:var(--space-3);margin-top:var(--space-4)}
.kpi{border:1px solid var(--color-line);border-radius:var(--radius-1);padding:var(--space-3)}
.kpi b{display:block;font-size:1.5rem}table{width:100%;border-collapse:collapse;margin:var(--space-2) 0}
th,td{text-align:left;padding:var(--space-2);border-bottom:1px solid var(--color-line);vertical-align:top}
th{font-size:.75rem;text-transform:uppercase;letter-spacing:.06em;color:var(--color-muted)}
.pill{display:inline-block;padding:1px var(--space-2);border-radius:999px;font-size:.75rem;font-weight:600;color:#fff}
.critique{background:var(--color-critique)}.haute{background:var(--color-haute)}.moyenne{background:var(--color-moyenne)}
.faible{background:var(--color-faible)}.info,.aucune{background:var(--color-info)}
.finding{border:1px solid var(--color-line);border-radius:var(--radius-1);padding:var(--space-3);margin:var(--space-3) 0;
break-inside:avoid}.finding p{margin:var(--space-2) 0}pre{white-space:pre-wrap;background:#f8fafc;padding:var(--space-2);
border-radius:var(--radius-1);font:0.75rem/1.4 var(--font-mono);max-height:16rem;overflow:auto}
.legal{margin-top:var(--space-5);font-size:.75rem;color:var(--color-muted)}
@media print{main{padding:0}h2{break-after:avoid}}
"""


def _e(value) -> str:
    return escape("" if value is None else str(value), quote=True)


def _date(iso: str | None) -> str:
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%d/%m/%Y à %H:%M")
    except (TypeError, ValueError):
        return _e(iso)


def render(scan: dict, author: str = "") -> str:
    net, s, auth = scan.get("network", {}), scan.get("summary", {}), scan.get("authorization") or {}
    counts = s.get("counts", {})
    hosts = scan.get("hosts", [])
    parts = [
        "<!DOCTYPE html><html lang='fr'><head><meta charset='utf-8'>",
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        f"<title>Rapport d'audit réseau — {_e(net.get('label'))}</title><style>{CSS}</style></head><body><main>",
        "<section class='cover'><p class='muted mono'>HOPOS RADAR · RAPPORT D'AUDIT RÉSEAU · CONFIDENTIEL</p>",
        f"<h1>{_e(net.get('label'))}</h1>",
        f"<p class='muted'>Audit du {_date(scan.get('started'))} · plage <span class='mono'>{_e(net.get('scan_range'))}</span>"
        f" · profil {_e(scan.get('profile'))} · durée {int(scan.get('duration_s', 0)) // 60} min</p>",
        f"<p>Cadre : {_e(auth.get('label'))}"
        + (f" — référence {_e(auth.get('reference'))}" if auth.get("reference") else "")
        + (f" · auditeur : {_e(author)}" if author else "") + "</p></section>",
        "<div class='kpis'>",
        f"<div class='kpi'><span class='muted'>Score</span><b>{_e(s.get('score'))}/100 ({_e(s.get('grade'))})</b></div>",
        f"<div class='kpi'><span class='muted'>Appareils</span><b>{_e(s.get('host_count'))}</b></div>",
        f"<div class='kpi'><span class='muted'>Ports ouverts</span><b>{_e(s.get('open_ports'))}</b></div>",
        f"<div class='kpi'><span class='muted'>Critiques / hautes</span><b>{counts.get('critique', 0)} / {counts.get('haute', 0)}</b></div>",
        "</div>",
        "<h2>1. Synthèse des vulnérabilités</h2><table><tr><th>Gravité</th><th>Nombre</th></tr>",
    ]
    for sev in SEVERITIES:
        parts.append(f"<tr><td><span class='pill {sev}'>{SEV_LABEL[sev]}</span></td><td>{counts.get(sev, 0)}</td></tr>")
    parts.append("</table>")

    parts.append("<h2>2. Réseau</h2><table>")
    wifi = net.get("wifi") or {}
    rows = [("Type", "Wi-Fi" if net.get("kind") == "wifi" else "Filaire"), ("SSID", wifi.get("ssid")),
            ("Sécurité Wi-Fi", wifi.get("security")), ("Sous-réseau", net.get("cidr")),
            ("Passerelle", f"{net.get('gateway', '')} ({net.get('gateway_vendor') or 'fabricant inconnu'})"),
            ("DNS", ", ".join(net.get("dns", []))), ("Poste d'audit", net.get("address"))]
    for k, v in rows:
        if v:
            parts.append(f"<tr><th>{_e(k)}</th><td class='mono'>{_e(v)}</td></tr>")
    parts.append("</table>")

    parts.append("<h2>3. Inventaire des appareils</h2><table><tr><th>Adresse</th><th>Type</th>"
                 "<th>Fabricant / système</th><th>Ports ouverts</th><th>Risque</th></tr>")
    for h in hosts:
        ports = ", ".join(f"{p['port']}/{p['proto']}" for p in h.get("ports", [])) or "—"
        parts.append(
            f"<tr><td class='mono'>{_e(h['ip'])}<br><span class='muted'>{_e(h.get('mac'))}</span></td>"
            f"<td>{_e(h.get('type_label'))}{'<br><span class=muted>' + _e(h['hostname']) + '</span>' if h.get('hostname') else ''}</td>"
            f"<td>{_e(h.get('vendor'))}<br><span class='muted'>{_e(h.get('os'))}</span></td>"
            f"<td class='mono'>{_e(ports)}</td>"
            f"<td><span class='pill {_e(h.get('worst'))}'>{SEV_LABEL.get(h.get('worst'), '—')}</span></td></tr>")
    parts.append("</table>")

    parts.append("<h2>4. Constats détaillés et corrections</h2>")
    all_f = [(f, None) for f in s.get("network_findings", [])]
    for h in hosts:
        all_f += [(f, h) for f in h.get("findings", [])]
    all_f.sort(key=lambda x: SEVERITIES.index(x[0]["severity"]))
    if not all_f:
        parts.append("<p>Aucun constat de sécurité sur le périmètre audité.</p>")
    for i, (f, h) in enumerate(all_f, 1):
        where = f"{h['ip']}" + (f" · {f['port']}" if f.get("port") else "") if h else "Réseau"
        parts.append(
            f"<div class='finding'><span class='pill {f['severity']}'>{SEV_LABEL[f['severity']]}</span> "
            f"<span class='mono muted'>#{i} · {_e(where)}</span><h3>{_e(f['title'])}</h3>"
            f"<p>{_e(f['detail'])}</p><p><b>Correction :</b> {_e(f['fix'])}</p>"
            + (f"<p class='muted mono'>Références : {_e(', '.join(f['refs']))}</p>" if f.get("refs") else "")
            + (f"<details><summary>Preuve technique</summary><pre>{_e(f['evidence'])}</pre></details>" if f.get("evidence") else "")
            + "</div>")

    parts.append("<h2>5. Méthodologie</h2><p>Découverte ARP du sous-réseau, balayage des ports TCP"
                 + (" et UDP" if scan.get("profile") == "approfondi" else "")
                 + ", identification des services et du système d'exploitation, puis contrôles de sécurité non "
                   "intrusifs (scripts nmap de catégorie « safe » uniquement)."
                 + (" Les CVE proviennent de la base Vulners (versions logicielles uniquement transmises)." if scan.get("cve_online") else "")
                 + f"</p><p class='muted mono'>Moteur : nmap {_e(scan.get('engine', {}).get('nmap_version'))} · mode {_e(scan.get('mode'))}</p>")
    parts.append("<p class='legal'>Document confidentiel produit dans le cadre d'un audit autorisé. Les constats "
                 "reflètent l'état du réseau à la date de l'audit et n'ont pas valeur de test d'intrusion exhaustif.</p>")
    parts.append("</main></body></html>")
    return "".join(parts)


def render_generic(title: str, subtitle: str, meta: list[tuple[str, str]], summary: dict,
                   findings: list[dict], author: str = "", extra: list[tuple[str, list[tuple[str, str]]]] = ()) -> str:
    """Rapport HTML autonome pour les outils hopOS (Web, Wi-Fi) : même charte que l'audit réseau."""
    counts = summary.get("counts", {})
    parts = [
        "<!DOCTYPE html><html lang='fr'><head><meta charset='utf-8'>",
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f"<title>{_e(title)}</title><style>{CSS}</style></head><body><main>",
        f"<div class='cover'><h1>{_e(title)}</h1><p class='muted'>{_e(subtitle)}</p></div>",
        "<div class='kpis'>",
        f"<div class='kpi'><b>{_e(summary.get('score', '—'))}/100</b><span class='muted'>Score · note "
        f"{_e(summary.get('grade', '—'))}</span></div>",
    ]
    for sev in SEVERITIES[:4]:
        parts.append(f"<div class='kpi'><b>{_e(counts.get(sev, 0))}</b><span class='muted'>{_e(SEV_LABEL[sev])}</span></div>")
    parts.append("</div><h2>Contexte</h2><table>")
    for k, v in meta:
        parts.append(f"<tr><th>{_e(k)}</th><td class='mono'>{_e(v)}</td></tr>")
    parts.append("</table>")
    for heading, rows in extra:
        parts.append(f"<h2>{_e(heading)}</h2><table>")
        for k, v in rows:
            parts.append(f"<tr><td>{_e(k)}</td><td class='mono'>{_e(v)}</td></tr>")
        parts.append("</table>")
    parts.append(f"<h2>Constats ({len(findings)})</h2>")
    for f in findings:
        parts.append(f"<div class='finding'><span class='pill {_e(f['severity'])}'>{_e(SEV_LABEL.get(f['severity'], f['severity']))}</span> "
                     f"<h3 style='display:inline'>{_e(f['title'])}</h3>")
        if f.get("port"):
            parts.append(f"<p class='mono muted'>{_e(f['port'])}</p>")
        parts.append(f"<p>{_e(f['detail'])}</p><p><b>Correction :</b> {_e(f['fix'])}</p>")
        if f.get("refs"):
            parts.append(f"<p class='mono muted'>{_e(', '.join(f['refs']))}</p>")
        if f.get("evidence"):
            parts.append(f"<pre>{_e(f['evidence'])}</pre>")
        parts.append("</div>")
    parts.append(f"<p class='legal'>Rapport généré par hopOS le {_e(datetime.now().strftime('%d/%m/%Y à %H:%M'))}"
                 f"{' par ' + _e(author) if author else ''}. Tests non destructifs réalisés dans le cadre d'une "
                 "autorisation écrite. Document confidentiel.</p></main></body></html>")
    return "".join(parts)

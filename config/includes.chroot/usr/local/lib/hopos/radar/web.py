"""Radar Web : audit de sécurité NON destructif d'un site web autorisé.

Uniquement des requêtes GET / HEAD / OPTIONS ordinaires, en nombre limité (≈ 40) et
espacées : aucune injection, aucun formulaire soumis, aucune force brute.
Couvre : TLS et certificat, redirection HTTPS, en-têtes de sécurité, cookies, CORS,
méthodes HTTP, fichiers sensibles exposés, listage de répertoires, technologies et
versions divulguées, contenu mixte, formulaires sans protection.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import re
import secrets
import socket
import ssl
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from . import VERSION, netinfo
from .rules import finding, score, sort_findings

UA = f"hopOS-RadarWeb/{VERSION} (audit autorise)"
MAX_BODY = 400_000
DELAY = 0.15

# (chemin, gravité, titre, motif attendu dans la réponse pour confirmer)
SENSITIVE = [
    ("/.git/HEAD", "critique", "Dépôt Git exposé (.git)", re.compile(rb"^ref: refs/|^[0-9a-f]{40}\s*$")),
    ("/.env", "critique", "Fichier de secrets .env exposé", re.compile(rb"^[A-Z0-9_]{2,}=", re.M)),
    ("/.svn/entries", "haute", "Dépôt Subversion exposé (.svn)", re.compile(rb"^\d+\s*$|dir", re.M)),
    ("/wp-config.php.bak", "critique", "Sauvegarde de configuration WordPress exposée", re.compile(rb"DB_PASSWORD")),
    ("/config.php.bak", "critique", "Sauvegarde de configuration PHP exposée", re.compile(rb"<\?php")),
    ("/backup.zip", "haute", "Archive de sauvegarde téléchargeable", re.compile(rb"^PK\x03\x04")),
    ("/backup.sql", "critique", "Sauvegarde de base de données exposée", re.compile(rb"INSERT INTO|CREATE TABLE", re.I)),
    ("/dump.sql", "critique", "Sauvegarde de base de données exposée", re.compile(rb"INSERT INTO|CREATE TABLE", re.I)),
    ("/phpinfo.php", "haute", "Page phpinfo() exposée", re.compile(rb"phpinfo\(\)|PHP Version", re.I)),
    ("/info.php", "haute", "Page phpinfo() exposée", re.compile(rb"phpinfo\(\)|PHP Version", re.I)),
    ("/server-status", "moyenne", "Page d'état Apache exposée", re.compile(rb"Apache Server Status")),
    ("/.DS_Store", "faible", "Fichier .DS_Store exposé (liste de fichiers)", re.compile(rb"^\x00\x00\x00\x01Bud1")),
    ("/.htaccess", "faible", "Fichier .htaccess lisible", re.compile(rb"RewriteEngine|Deny from|Require ", re.I)),
    ("/composer.lock", "faible", "composer.lock exposé (versions des dépendances)", re.compile(rb'"packages"')),
    ("/package-lock.json", "faible", "package-lock.json exposé (versions des dépendances)", re.compile(rb'"lockfileVersion"')),
    ("/web.config", "moyenne", "web.config IIS lisible", re.compile(rb"<configuration", re.I)),
    ("/.well-known/security.txt", "info", "", re.compile(rb"Contact:", re.I)),
    ("/robots.txt", "info", "", re.compile(rb"(?i)user-agent")),
]
ADMIN_PATHS = ["/admin/", "/administrator/", "/wp-admin/", "/phpmyadmin/", "/wp-login.php", "/login", "/manager/html"]

SEC_HEADERS = {
    "strict-transport-security": ("moyenne", "HSTS absent",
                                  "Le navigateur peut être forcé en HTTP non chiffré (attaque SSL stripping).",
                                  "Ajouter « Strict-Transport-Security: max-age=31536000; includeSubDomains »."),
    "content-security-policy": ("moyenne", "Politique CSP absente",
                                "Sans CSP, une faille XSS permet d'exécuter n'importe quel script.",
                                "Définir une Content-Security-Policy restrictive (default-src 'self' …)."),
    "x-content-type-options": ("faible", "X-Content-Type-Options absent",
                               "Le navigateur peut deviner le type d'un fichier et l'exécuter comme script.",
                               "Ajouter « X-Content-Type-Options: nosniff »."),
    "referrer-policy": ("faible", "Referrer-Policy absente",
                        "Les URL complètes (avec paramètres) peuvent fuiter vers des sites tiers.",
                        "Ajouter « Referrer-Policy: strict-origin-when-cross-origin »."),
    "permissions-policy": ("info", "Permissions-Policy absente",
                           "Les fonctions sensibles (caméra, micro, géolocalisation) ne sont pas restreintes.",
                           "Ajouter une Permissions-Policy adaptée."),
}


class AuditError(Exception):
    pass


def normalize(url: str) -> str:
    url = url.strip()
    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise AuditError("Adresse invalide : utilisez par exemple https://exemple.bj")
    if parts.username or parts.password:
        raise AuditError("N'indiquez pas d'identifiants dans l'adresse.")
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}|\[?[0-9a-fA-F:.]+\]?", parts.hostname):
        raise AuditError("Nom d'hôte invalide.")
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme.lower()}://{parts.hostname.lower()}{port}{parts.path or '/'}"


class _Resp:
    def __init__(self, status: int, headers: list[tuple[str, str]], body: bytes, url: str):
        self.status, self.headers, self.body, self.url = status, headers, body, url

    def header(self, name: str) -> str:
        name = name.lower()
        return next((v for k, v in self.headers if k.lower() == name), "")

    def all(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k.lower() == name.lower()]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


class Client:
    def __init__(self, cancel=None, log=None):
        self.count = 0
        self.cancel = cancel
        self.log = log or (lambda _m: None)

    def request(self, method: str, url: str, headers: dict | None = None, body_limit: int = MAX_BODY) -> _Resp:
        if self.cancel is not None and self.cancel.is_set():
            raise AuditError("Audit annulé.")
        if self.count >= 80:
            raise AuditError("Limite de requêtes atteinte.")
        self.count += 1
        time.sleep(DELAY)
        p = urlsplit(url)
        path = (p.path or "/") + (f"?{p.query}" if p.query else "")
        if p.scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE   # le certificat est évalué séparément
            conn = http.client.HTTPSConnection(p.hostname, p.port or 443, timeout=12, context=ctx)
        else:
            conn = http.client.HTTPConnection(p.hostname, p.port or 80, timeout=12)
        try:
            conn.request(method, path, headers={"User-Agent": UA, "Accept": "*/*", **(headers or {})})
            r = conn.getresponse()
            data = r.read(body_limit) if method != "HEAD" else b""
            return _Resp(r.status, r.getheaders(), data, url)
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            raise AuditError(f"{method} {path} : {exc.__class__.__name__}") from exc
        finally:
            conn.close()

    def get(self, url: str, follow: int = 5, **kw) -> _Resp:
        for _ in range(follow + 1):
            r = self.request("GET", url, **kw)
            loc = r.header("location")
            if r.status in (301, 302, 303, 307, 308) and loc:
                nxt = urljoin(url, loc)
                if urlsplit(nxt).hostname != urlsplit(url).hostname:
                    return r  # on ne suit pas les redirections vers un autre site
                url = nxt
                continue
            return r
        return r


class _Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.generator = ""
        self.scripts: list[str] = []
        self.resources: list[str] = []
        self.forms: list[dict] = []
        self._form: dict | None = None
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "meta" and a.get("name", "").lower() == "generator":
            self.generator = a.get("content", "")[:80]
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
            self.resources.append(a["src"])
        elif tag in ("img", "iframe") and a.get("src"):
            self.resources.append(a["src"])
        elif tag == "link" and a.get("href") and "stylesheet" in a.get("rel", ""):
            self.resources.append(a["href"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": a.get("method", "get").lower(),
                          "password": False, "token": False}
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None:
            t, n = a.get("type", "").lower(), a.get("name", "").lower()
            if t == "password":
                self._form["password"] = True
            if t == "hidden" and re.search(r"csrf|token|nonce|authenticity|_wpnonce|__requestverification", n):
                self._form["token"] = True
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title and len(self.title) < 120:
            self.title += data.strip()


def _tls(host: str, port: int) -> dict:
    info: dict = {"ok": False}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=10) as raw, \
                ctx.wrap_socket(raw, server_hostname=host) as s:
            cert = s.getpeercert()
            info.update(ok=True, valid=True, version=s.version(), cipher=s.cipher()[0])
    except ssl.SSLCertVerificationError as exc:
        info.update(ok=True, valid=False, error=exc.verify_message or str(exc))
        cert = None
        ctx2 = ssl.create_default_context()
        ctx2.check_hostname, ctx2.verify_mode = False, ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=10) as raw, \
                    ctx2.wrap_socket(raw, server_hostname=host) as s:
                info.update(version=s.version(), cipher=s.cipher()[0])
        except OSError:
            pass
    except OSError as exc:
        info["error"] = exc.__class__.__name__
        return info
    if cert:
        def name(seq):
            return ", ".join(v for part in seq for k, v in part if k in ("commonName", "organizationName"))
        info["subject"] = name(cert.get("subject", ()))
        info["issuer"] = name(cert.get("issuer", ()))
        try:
            exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            info["expires"] = exp.isoformat()
            info["days_left"] = (exp - datetime.now(timezone.utc)).days
        except (KeyError, ValueError):
            pass
    # Anciennes versions du protocole encore acceptées ?
    old = []
    for ver, label in ((ssl.TLSVersion.TLSv1, "TLS 1.0"), (ssl.TLSVersion.TLSv1_1, "TLS 1.1")):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
        try:
            c.set_ciphers("ALL:@SECLEVEL=0")
            c.minimum_version = c.maximum_version = ver
            with socket.create_connection((host, port), timeout=6) as raw, c.wrap_socket(raw, server_hostname=host):
                old.append(label)
        except (OSError, ValueError, ssl.SSLError):
            pass
    info["legacy"] = old
    return info


def _version_tuple(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def audit(url: str, cancel=None, progress=None) -> dict:
    progress = progress or (lambda _p, _s: None)
    url = normalize(url)
    p = urlsplit(url)
    host = p.hostname
    started = time.monotonic()
    findings: list[dict] = []
    tech: list[str] = []
    client = Client(cancel)

    progress(5, "Résolution DNS")
    try:
        addrs = sorted({ai[4][0] for ai in socket.getaddrinfo(host, None)})
    except socket.gaierror as exc:
        raise AuditError(f"Nom de domaine introuvable : {host}") from exc
    private = [a for a in addrs if ipaddress.ip_address(a).is_private]

    # ---------- HTTPS / TLS
    progress(12, "Chiffrement TLS et certificat")
    tls = _tls(host, p.port or 443)
    https_ok = tls.get("ok", False)
    if not https_ok:
        findings.append(finding("web-no-https", "haute", "Site non disponible en HTTPS",
                                "Les échanges (identifiants, cookies) circulent en clair sur le réseau.",
                                "Installer un certificat (Let's Encrypt est gratuit) et rediriger HTTP vers HTTPS."))
    else:
        if not tls.get("valid", True):
            findings.append(finding("web-cert-invalid", "haute", "Certificat TLS invalide",
                                    f"Le navigateur affichera une alerte : {tls.get('error', '')}.",
                                    "Installer un certificat valide pour ce nom de domaine.",
                                    evidence=tls.get("error", "")))
        days = tls.get("days_left")
        if days is not None and days < 0:
            findings.append(finding("web-cert-expired", "haute", "Certificat expiré",
                                    f"Expiré depuis {-days} jour(s).", "Renouveler le certificat."))
        elif days is not None and days < 21:
            findings.append(finding("web-cert-soon", "faible", f"Certificat expirant dans {days} jour(s)",
                                    "Le site deviendra inaccessible sans renouvellement.",
                                    "Automatiser le renouvellement (certbot, ACME)."))
        if tls.get("legacy"):
            findings.append(finding("web-tls-legacy", "moyenne",
                                    "Anciennes versions TLS acceptées : " + ", ".join(tls["legacy"]),
                                    "TLS 1.0 et 1.1 sont obsolètes (BEAST, POODLE, chiffrements faibles).",
                                    "N'accepter que TLS 1.2 et TLS 1.3."))
    base = f"https://{host}{':' + str(p.port) if p.port else ''}" if https_ok else f"http://{p.netloc}"

    # ---------- redirection HTTP → HTTPS
    progress(20, "Redirection HTTP vers HTTPS")
    if https_ok and not p.port:
        try:
            r = client.request("GET", f"http://{host}/")
            loc = r.header("location")
            if not (r.status in (301, 302, 307, 308) and loc.lower().startswith("https://")):
                findings.append(finding("web-no-redirect", "moyenne", "Pas de redirection HTTP → HTTPS",
                                        "Un visiteur qui tape l'adresse sans « https » reste en clair.",
                                        "Rediriger tout le trafic HTTP (301) vers HTTPS."))
        except AuditError:
            pass

    # ---------- page d'accueil
    progress(28, "Page d'accueil et en-têtes")
    home = client.get(base + (p.path or "/"))
    hdr = {k.lower(): v for k, v in home.headers}
    for name, (sev, title, detail, fix) in SEC_HEADERS.items():
        if name == "strict-transport-security" and not https_ok:
            continue
        if name not in hdr:
            if name == "content-security-policy" and "frame-ancestors" in hdr.get(name, ""):
                continue
            findings.append(finding(f"web-hdr-{name}", sev, title, detail, fix))
    if "x-frame-options" not in hdr and "frame-ancestors" not in hdr.get("content-security-policy", ""):
        findings.append(finding("web-clickjacking", "moyenne", "Protection anti-clickjacking absente",
                                "Le site peut être affiché dans un cadre invisible d'un site piégé.",
                                "Ajouter « X-Frame-Options: DENY » ou « frame-ancestors 'none' » dans la CSP."))
    for h in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        v = hdr.get(h, "")
        if v:
            tech.append(f"{h}: {v}")
            if re.search(r"\d", v):
                findings.append(finding(f"web-disclose-{h}", "faible", f"Version divulguée ({h})",
                                        f"L'en-tête « {h}: {v} » aide un attaquant à cibler des failles connues.",
                                        "Masquer les numéros de version (server_tokens off, expose_php = Off…).",
                                        evidence=f"{h}: {v}"))

    # Cookies
    for c in home.all("set-cookie"):
        name = c.split("=", 1)[0].strip()[:40]
        low = c.lower()
        missing = [f for f, ok in (("Secure", "secure" in low or not https_ok), ("HttpOnly", "httponly" in low),
                                   ("SameSite", "samesite" in low)) if not ok]
        if missing:
            sev = "moyenne" if re.search(r"sess|auth|token|jwt|sid", name, re.I) else "faible"
            findings.append(finding("web-cookie", sev, f"Cookie « {name} » sans {', '.join(missing)}",
                                    "Un cookie mal protégé peut être volé (XSS, réseau) ou envoyé depuis un "
                                    "autre site (CSRF).", "Poser Secure, HttpOnly et SameSite=Lax/Strict "
                                    "sur les cookies de session.", evidence=c[:200]))

    # Contenu HTML
    page = _Page()
    try:
        page.feed(home.text[:MAX_BODY])
    except Exception:  # noqa: BLE001 — HTML hostile ou cassé
        pass
    if page.generator:
        tech.append(f"generator: {page.generator}")
        m = re.match(r"WordPress\s+([\d.]+)", page.generator)
        if m:
            findings.append(finding("web-wp-version", "faible", f"Version de WordPress affichée ({m.group(1)})",
                                    "La version exacte permet de chercher les failles correspondantes.",
                                    "Retirer la balise generator et maintenir WordPress à jour."))
    for src in page.scripts:
        m = re.search(r"jquery[.-]?(\d+\.\d+(?:\.\d+)?)", src, re.I)
        if m:
            tech.append(f"jQuery {m.group(1)}")
            if _version_tuple(m.group(1)) < (3, 5, 0):
                findings.append(finding("web-jquery-old", "moyenne", f"jQuery {m.group(1)} vulnérable",
                                        "Les versions antérieures à 3.5.0 sont touchées par des failles XSS.",
                                        "Mettre jQuery à jour (3.7 ou plus récent).",
                                        refs=["CVE-2020-11022", "CVE-2020-11023"]))
            break
    if https_ok:
        mixed = [r for r in page.resources if r.lower().startswith("http://")]
        if mixed:
            findings.append(finding("web-mixed", "faible", f"Contenu mixte ({len(mixed)} ressource(s) en HTTP)",
                                    "Des scripts ou images chargés en clair peuvent être modifiés en route.",
                                    "Charger toutes les ressources en HTTPS.", evidence="\n".join(mixed[:8])))
    for form in page.forms:
        action = urljoin(home.url, form["action"] or home.url)
        if form["password"] and action.lower().startswith("http://"):
            findings.append(finding("web-login-http", "haute", "Mot de passe envoyé en clair",
                                    "Le formulaire de connexion transmet le mot de passe sans chiffrement.",
                                    "Servir et soumettre le formulaire en HTTPS uniquement.", evidence=action))
        if form["method"] == "post" and not form["token"]:
            findings.append(finding("web-csrf", "faible", "Formulaire POST sans jeton anti-CSRF visible",
                                    "Un site piégé pourrait soumettre ce formulaire à la place de l'utilisateur.",
                                    "Ajouter un jeton anti-CSRF par session et SameSite sur les cookies.",
                                    evidence=action[:200]))
            break

    # ---------- CORS
    progress(40, "Partage entre origines (CORS)")
    try:
        evil = f"https://{secrets.token_hex(4)}.invalid"
        r = client.request("GET", base + "/", headers={"Origin": evil})
        acao, acac = r.header("access-control-allow-origin"), r.header("access-control-allow-credentials")
        if acao == evil and acac.lower() == "true":
            findings.append(finding("web-cors", "haute", "CORS : n'importe quel site peut lire les réponses authentifiées",
                                    "Le serveur renvoie l'origine reçue avec Allow-Credentials: true.",
                                    "N'autoriser qu'une liste fixe d'origines de confiance.",
                                    evidence=f"Access-Control-Allow-Origin: {acao}"))
        elif acao == "*" and acac.lower() == "true":
            findings.append(finding("web-cors-star", "moyenne", "CORS trop permissif",
                                    "Allow-Origin « * » combiné à Allow-Credentials.", "Restreindre les origines."))
    except AuditError:
        pass

    # ---------- méthodes HTTP
    progress(46, "Méthodes HTTP autorisées")
    try:
        r = client.request("OPTIONS", base + "/")
        allow = (r.header("allow") or r.header("access-control-allow-methods")).upper()
        risky = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT") if m in allow]
        if risky:
            findings.append(finding("web-methods", "moyenne", "Méthodes HTTP sensibles annoncées : " + ", ".join(risky),
                                    "PUT/DELETE peuvent permettre de modifier des fichiers ; TRACE facilite le vol "
                                    "de cookies (XST).", "Désactiver les méthodes inutiles sur le serveur web.",
                                    evidence=f"Allow: {allow}"))
    except AuditError:
        pass

    # ---------- empreinte des pages inexistantes (anti faux positifs)
    progress(52, "Fichiers sensibles exposés")
    try:
        nf = client.request("GET", f"{base}/{secrets.token_hex(8)}.html")
        nf_sig = (nf.status, hashlib.sha256(nf.body[:4000]).hexdigest())
    except AuditError:
        nf_sig = (0, "")
    robots = security_txt = ""
    for i, (path, sev, title, pattern) in enumerate(SENSITIVE):
        progress(52 + int(30 * i / len(SENSITIVE)), f"Contrôle {path}")
        try:
            r = client.request("GET", base + path, body_limit=60_000)
        except AuditError as exc:
            if "annulé" in str(exc):
                raise
            continue
        if r.status != 200 or (r.status, hashlib.sha256(r.body[:4000]).hexdigest()) == nf_sig:
            continue
        if not pattern.search(r.body[:60_000]):
            continue
        if path == "/robots.txt":
            robots = r.text[:3000]
            continue
        if path.endswith("security.txt"):
            security_txt = r.text[:500]
            continue
        findings.append(finding(f"web-file{path.replace('/', '-')}", sev, title,
                                f"{base}{path} est accessible publiquement.",
                                "Supprimer le fichier du dossier publié ou en bloquer l'accès sur le serveur.",
                                evidence=r.text[:300]))
    if not security_txt:
        findings.append(finding("web-security-txt", "info", "Pas de fichier security.txt",
                                "Les chercheurs ne savent pas à qui signaler une faille.",
                                "Publier /.well-known/security.txt (RFC 9116) avec un contact."))
    if robots:
        hidden = re.findall(r"(?im)^disallow:\s*(/\S+)", robots)
        hint = [h for h in hidden if re.search(r"admin|backup|private|config|secret|old|test|dev", h, re.I)]
        if hint:
            findings.append(finding("web-robots", "info", "robots.txt révèle des chemins sensibles",
                                    "Ces chemins sont publics et indiquent des zones intéressantes.",
                                    "Ne pas compter sur robots.txt pour cacher des pages : protéger par "
                                    "authentification.", evidence="\n".join(hint[:10])))

    # ---------- listage de répertoires et interfaces d'administration
    progress(85, "Interfaces d'administration")
    admins = []
    for path in ADMIN_PATHS:
        try:
            r = client.request("GET", base + path, body_limit=30_000)
        except AuditError as exc:
            if "annulé" in str(exc):
                raise
            continue
        if b"<title>Index of /" in r.body[:3000]:
            findings.append(finding("web-dirlist", "moyenne", f"Listage de répertoire actif ({path})",
                                    "Le contenu du dossier est visible par tous.",
                                    "Désactiver l'indexation (Options -Indexes / autoindex off)."))
        if r.status in (200, 401, 403) and (r.status, hashlib.sha256(r.body[:4000]).hexdigest()) != nf_sig:
            admins.append(f"{path} → HTTP {r.status}")
    if admins:
        findings.append(finding("web-admin", "info", "Interfaces d'administration accessibles",
                                "Ces pages de connexion sont exposées sur Internet.",
                                "Restreindre l'accès par IP/VPN et activer l'authentification à deux facteurs.",
                                evidence="\n".join(admins)))

    progress(100, "Analyse terminée")
    findings = sort_findings(findings)
    summary = score(findings)
    summary["requests"] = client.count
    return {
        "format": "hopos-web/1", "url": url, "host": host, "addresses": addrs,
        "private_target": bool(private), "title": netinfo.clean_text(page.title, 120),
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "duration_s": round(time.monotonic() - started, 1),
        "tls": tls, "status": home.status, "headers": [(k, netinfo.clean_text(v, 300)) for k, v in home.headers][:40],
        "technologies": [netinfo.clean_text(t, 120) for t in dict.fromkeys(tech)],
        "findings": findings, "summary": summary,
    }

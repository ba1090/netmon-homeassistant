"""Operazioni di sistema della sonda: riavvio, aggiornamento dei pacchetti e di netmon.

La sonda gira come utente senza privilegi: i tre comandi sono consentiti da
/etc/sudoers.d/netprobe e da nient'altro. Gli aggiornamenti partono in un'unità systemd
separata (systemd-run), così non vengono interrotti se il servizio della sonda si riavvia.

Aggiornamento di netmon: la sonda scarica dal server (con il suo token) i propri programmi
nella versione del server, ne controlla le impronte e la firma (chiave pubblica ricevuta
all'installazione, in UPDATE_KEY) e li prepara in STATE_DIR/update; poi
/usr/local/sbin/netprobe-selfupdate (root) li ricontrolla con la stessa chiave, li installa in
/opt/netprobe, riavvia la sonda e, se non riparte, rimette i file precedenti.

Aggiornamento completo (update_from_server): se il server offre il pacchetto netmon.zip firmato
da root sulla VM, la sonda verifica firma, impronta e versione, lo prepara in STATE_DIR/upload e
/usr/local/sbin/netprobe-zipupdate (root) lo ricontrolla (firma compresa) e lo installa come
installa-sonda.sh --aggiorna. Con un server vecchio si usa l'aggiornamento dei soli programmi.

Log e stato degli aggiornamenti li scrive root in SYS_DIR (cartella di root, qui solo letta):
nella cartella della sonda, scrivibile dal servizio, root non scrive più nulla.
"""
__version__ = "1.1.20261207-221750"
import base64
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import threading
import time

STATE_DIR = os.getenv("PROBE_STATE_DIR", "/var/lib/netprobe")
SYS_DIR = os.getenv("PROBE_SYS_DIR", "/var/lib/netprobe-sys")     # di root: log e stato degli aggiornamenti
UPDATE_KEY = os.getenv("PROBE_UPDATE_KEY", "/usr/local/share/netmon/update-key.pub")
MAX_RESPONSE = 8 * 1024 * 1024        # risposte del server lette al massimo fino a qui

# Sonda gestita da un altro sistema (per esempio un'app che la contiene e la avvia): ne dice il nome
# in NETMON_MANAGED_BY. Lì riavvio, aggiornamenti, reti Wi-Fi e disinstallazione li fa quel sistema:
# le funzioni qui sotto lo dicono, invece di consigliare sudo e installa-sonda.sh.
MANAGED_BY = re.sub(r"[^\w .()+-]", "", os.getenv("NETMON_MANAGED_BY", ""))[:40].strip()
MANAGED_TEXT = {
    "reboot": lambda n: f"La sonda è gestita da {n}: si riavvia da lì.",
    "upgrade": lambda n: f"La sonda è gestita da {n}: il sistema si aggiorna da lì.",
    "update": lambda n: f"La sonda è gestita da {n}: netmon si aggiorna da lì.",
    "wifi": lambda n: f"La sonda è gestita da {n}: le reti Wi-Fi si gestiscono da lì.",
    "uninstall": lambda n: f"La sonda è gestita da {n}: si disinstalla da lì.",
    "watchdog": lambda n: f"La sonda è gestita da {n}: il watchdog si gestisce da lì.",
}


def managed(kind: str) -> str:
    return MANAGED_TEXT[kind](MANAGED_BY)


def _sys_path(name):
    """File scritto da root: nella cartella di root; se non c'è ancora (script di sistema non
    aggiornati), nella cartella della sonda come nelle versioni precedenti."""
    new = os.path.join(SYS_DIR, name)
    old = os.path.join(STATE_DIR, name)
    if os.path.exists(new) or not os.path.exists(old):
        return new
    return old


UPGRADE_STATUS = "upgrade.status"
UPGRADE_LOG = "upgrade.log"

REBOOT_CMD = ["/usr/bin/systemctl", "reboot"]
UPGRADE_CMD = ["/usr/bin/systemd-run", "--unit=netprobe-upgrade", "--collect", "--quiet",
               "/usr/local/sbin/netprobe-upgrade"]

SELFUPDATE_CMD = ["/usr/bin/systemd-run", "--unit=netprobe-selfupdate", "--collect", "--quiet",
                  "/usr/local/sbin/netprobe-selfupdate"]
SELF_FILES = ("probe.py", "pinger.py", "config_web.py", "sysops.py")
STAGE_DIR = os.path.join(STATE_DIR, "update")
SELF_STATUS = "selfupdate.status"
SELF_LOG = "selfupdate.log"

ZIPUPDATE_SCRIPT = "/usr/local/sbin/netprobe-zipupdate"
ZIPUPDATE_CMD = ["/usr/bin/systemd-run", "--unit=netprobe-zipupdate", "--collect", "--quiet", ZIPUPDATE_SCRIPT]
ZIP_STATUS = "zipupdate.status"
ZIP_LOG = "zipupdate.log"
PKGCHECK = "/usr/local/lib/netmon/pkgcheck.py"
UPLOAD_ZIP = os.path.join(STATE_DIR, "upload", "netmon.zip")

UNINSTALL_SCRIPT = "/usr/local/sbin/netprobe-uninstall"
UNINSTALL_CMD = ["/usr/bin/systemd-run", "--unit=netprobe-uninstall", "--collect", "--quiet",
                 UNINSTALL_SCRIPT, "--conferma"]

SUDOERS_HINT = ("Permesso mancante: installa il file /etc/sudoers.d/netprobe come descritto "
                "nella guida (sezione Riavvio e aggiornamento).")


def can_sudo(cmd) -> bool:
    """True se l'utente attuale può eseguire esattamente questo comando con sudo, senza password."""
    try:
        r = subprocess.run(["sudo", "-n", "-l", *cmd], capture_output=True, text=True, timeout=10)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def reboot(delay: float = 3.0) -> tuple[bool, str]:
    """Riavvia la sonda dopo `delay` secondi (il tempo di rispondere o di inviare l'esito)."""
    if MANAGED_BY:
        return False, managed("reboot")
    if not can_sudo(REBOOT_CMD):
        return False, SUDOERS_HINT

    def later():
        time.sleep(delay)
        subprocess.run(["sudo", "-n", *REBOOT_CMD], capture_output=True, timeout=30)

    threading.Thread(target=later, daemon=True, name="riavvio").start()
    return True, "Riavvio avviato."


def uninstall(delay: float = 2.0) -> tuple[bool, str]:
    """Toglie netmon dalla sonda, in un'unità systemd separata: ferma anche questa pagina, quindi
    parte dopo `delay` secondi, il tempo di rispondere al browser."""
    if MANAGED_BY:
        return False, managed("uninstall")
    if not (os.path.exists(UNINSTALL_SCRIPT) and can_sudo(UNINSTALL_CMD)):
        return False, ("Funzione non ancora installata: aggiorna la sonda una volta con "
                       "sudo bash installa-sonda.sh --aggiorna, oppure disinstalla da lì con --disinstalla.")

    def later():
        time.sleep(delay)
        subprocess.run(["sudo", "-n", *UNINSTALL_CMD], capture_output=True, timeout=30)

    threading.Thread(target=later, daemon=True, name="disinstallazione").start()
    return True, "Disinstallazione avviata."


def upgrade_status() -> dict:
    """Stato dell'ultimo aggiornamento: state (none|running|ok|error), orari, riavvio richiesto."""
    try:
        with open(_sys_path(UPGRADE_STATUS), encoding="utf-8") as f:
            st = json.load(f)
    except (OSError, ValueError):
        st = {"state": "none"}
    # Se lo stato dice "in corso" ma l'unità non esiste più, l'aggiornamento è stato interrotto
    if st.get("state") == "running" and not _unit_active():
        if time.time() - (st.get("started") or 0) > 60:
            st["state"] = "error"
            st["note"] = "interrotto"
    st["reboot_required"] = os.path.exists("/var/run/reboot-required")
    return st


def _unit_active(unit="netprobe-upgrade") -> bool:
    try:
        r = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=5)
        return r.stdout.strip() in ("active", "activating")
    except (OSError, subprocess.TimeoutExpired):
        return False


def upgrade_log(max_chars: int = 4000, path: str = UPGRADE_LOG) -> str:
    try:
        with open(_sys_path(path), encoding="utf-8", errors="replace") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - max_chars))
            text = f.read()
        return text if size <= max_chars else "…" + text[text.find("\n") + 1:]
    except OSError:
        return ""


def start_upgrade() -> tuple[bool, str]:
    """Avvia apt update && apt upgrade in background. Non attende la fine."""
    if MANAGED_BY:
        return False, managed("upgrade")
    if upgrade_status().get("state") == "running":
        return False, "Un aggiornamento è già in corso."
    if not can_sudo(UPGRADE_CMD):
        return False, SUDOERS_HINT
    try:
        r = subprocess.run(["sudo", "-n", *UPGRADE_CMD], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"Avvio non riuscito: {exc}"
    if r.returncode != 0:
        return False, "Avvio non riuscito: " + (r.stderr.strip() or f"codice {r.returncode}")[:300]
    return True, "Aggiornamento avviato."


# ------------------------------------------------------------------ aggiornamento di netmon dal server
def server_base(server_url: str) -> str:
    return (server_url or "").rsplit("/api/report", 1)[0].rstrip("/")


def _urlopen(req, timeout: float):
    """urlopen senza redirect: urllib li seguirebbe ripetendo il token anche verso un altro host."""
    import urllib.request

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    return opener.open(req, timeout=timeout)


def _get_json(url: str, token: str = "", timeout: float = 30):
    """GET JSON con urllib (usato raramente: niente client permanente)."""
    import urllib.request
    import urllib.error
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "netmon-probe",
                                               **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with _urlopen(req, timeout) as r:
            raw = r.read(MAX_RESPONSE + 1)
            if len(raw) > MAX_RESPONSE:
                raise RuntimeError("risposta del server troppo grande")
            return json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read().decode("utf-8")).get("detail")
        except Exception:
            detail = None
        raise RuntimeError(detail or f"errore HTTP {exc.code}") from None
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"server non raggiungibile ({exc})") from None


_server_version_cache = [0.0, "", None]


def server_version(server_url: str, timeout: float = 5):
    """Versione della sonda disponibile sul server (da /health), oppure None. Cache di un minuto."""
    now = time.monotonic()
    if _server_version_cache[1] == server_url and now - _server_version_cache[0] < 60:
        return _server_version_cache[2]
    try:
        h = _get_json(server_base(server_url) + "/health", timeout=timeout) or {}
        version = h.get("probe_version")
    except RuntimeError:
        version = None
    _server_version_cache[:] = [now, server_url, version]
    return version


def version_key(v: str):
    """Versione confrontabile: 2.0.20261008-000000 → (2, 0, 20261008, 0)."""
    return tuple(int(x) for x in re.findall(r"\d+", v or ""))


# Versione scritta nei file (pattern scritto apposta senza la sequenza «__version__ = "»)
VERSION_RE = re.compile(r'^__version__\s*=\s*"([^"]+)"', re.M)


def verify_signature(manifest: bytes, signature: bytes, key_path: str = UPDATE_KEY) -> bool:
    """Firma Ed25519 del manifesto, verificata con openssl e la chiave pubblica del server."""
    with tempfile.TemporaryDirectory(prefix="netmon-verify-") as d:
        mpath, spath = os.path.join(d, "manifest"), os.path.join(d, "manifest.sig")
        with open(mpath, "wb") as f:
            f.write(manifest)
        with open(spath, "wb") as f:
            f.write(signature)
        try:
            r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", key_path, "-rawin",
                                "-in", mpath, "-sigfile", spath], capture_output=True, timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return r.returncode == 0


def fetch_and_stage(server_url: str, token: str) -> str:
    """Scarica i programmi dal server, controlla impronte e firma e li prepara in STAGE_DIR.
    Restituisce la versione preparata; solleva RuntimeError con un messaggio leggibile."""
    bundle = _get_json(server_base(server_url) + "/api/probe-update", token, timeout=60)
    files = bundle.get("files") if isinstance(bundle, dict) else None
    version = str(bundle.get("version") or "")[:40] if isinstance(bundle, dict) else ""
    if not isinstance(files, dict) or set(files) != set(SELF_FILES):
        raise RuntimeError("risposta del server non valida (file mancanti o in più)")
    if not version or any(c not in "0123456789.-" for c in version):
        raise RuntimeError("risposta del server non valida (versione)")
    # niente ritorni a versioni precedenti (una versione vecchia, anche firmata, può avere difetti già corretti)
    current = __version__                        # tutti i file della sonda hanno la stessa versione
    if version_key(version) < version_key(current):
        raise RuntimeError(f"il server offre la versione {version}, precedente a quella installata "
                           f"({current}): aggiornamento rifiutato")
    blobs, manifest = {}, []
    for name in SELF_FILES:
        entry = files[name] if isinstance(files[name], dict) else {}
        data = str(entry.get("content", "")).encode("utf-8")
        digest = hashlib.sha256(data).hexdigest()
        if not data or digest != entry.get("sha256"):
            raise RuntimeError(f"impronta di {name} non corrispondente: scaricamento danneggiato")
        m = VERSION_RE.search(data.decode("utf-8", "replace"))
        if not m or m.group(1) != version:
            raise RuntimeError(f"{name} non è della versione {version}")
        blobs[name] = data
        manifest.append(f"{digest}  {name}")
    manifest_bytes = ("\n".join(manifest) + "\n").encode("utf-8")
    signature = b""
    if os.path.exists(UPDATE_KEY):
        try:
            signature = base64.b64decode(str(bundle.get("signature") or ""), validate=True)
        except ValueError:
            signature = b""
        if not signature:
            raise RuntimeError("aggiornamento non firmato dal server: sulla VM lancia "
                               "installa-server.sh --aggiorna")
        if not verify_signature(manifest_bytes, signature):
            raise RuntimeError("firma dell'aggiornamento non valida: aggiornamento rifiutato. Se hai "
                               "reinstallato il server, aggiorna la sonda con installa-sonda.sh --aggiorna")
    tmp = STAGE_DIR + ".tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp, mode=0o755)
    for name, data in blobs.items():
        with open(os.path.join(tmp, name), "wb") as f:
            f.write(data)
    with open(os.path.join(tmp, "manifest"), "wb") as f:
        f.write(manifest_bytes)
    if signature:
        with open(os.path.join(tmp, "manifest.sig"), "wb") as f:
            f.write(signature)
    with open(os.path.join(tmp, "VERSION"), "w", encoding="utf-8") as f:
        f.write(version + "\n")
    shutil.rmtree(STAGE_DIR, ignore_errors=True)
    os.replace(tmp, STAGE_DIR)
    return version


def selfupdate_status() -> dict:
    """Stato dell'ultimo aggiornamento di netmon: state (none|running|ok|error), orari, versione."""
    try:
        with open(_sys_path(SELF_STATUS), encoding="utf-8") as f:
            st = json.load(f)
    except (OSError, ValueError):
        st = {"state": "none"}
    if st.get("state") == "running" and not _unit_active("netprobe-selfupdate"):
        if time.time() - (st.get("started") or 0) > 120:
            st["state"] = "error"
            st["note"] = "interrotto"
    return st


def selfupdate_log(max_chars: int = 4000) -> str:
    return upgrade_log(max_chars, SELF_LOG)


def self_update(server_url: str, token: str) -> tuple[bool, str]:
    """Scarica e installa la versione di netmon del server. Non attende la fine: la sonda si
    riavvia durante l'installazione."""
    if selfupdate_status().get("state") == "running":
        return False, "Un aggiornamento di netmon è già in corso."
    if not os.path.exists("/usr/local/sbin/netprobe-selfupdate") or not can_sudo(SELFUPDATE_CMD):
        return False, ("Permesso mancante: aggiorna la sonda una volta a mano con "
                       "sudo bash installa-sonda.sh --aggiorna (installa il programma di aggiornamento).")
    try:
        version = fetch_and_stage(server_url, token)
    except (RuntimeError, OSError) as exc:
        return False, f"Scaricamento non riuscito: {exc}"
    try:
        r = subprocess.run(["sudo", "-n", *SELFUPDATE_CMD], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"Avvio non riuscito: {exc}"
    if r.returncode != 0:
        return False, "Avvio non riuscito: " + (r.stderr.strip() or f"codice {r.returncode}")[:300]
    return True, f"Aggiornamento alla versione {version} avviato: la sonda si riavvierà tra pochi secondi."


# ------------------------------------------------------------------ aggiornamento completo da pacchetto
def can_zipupdate() -> bool:
    return os.path.exists(ZIPUPDATE_SCRIPT) and os.path.exists(PKGCHECK) and can_sudo(ZIPUPDATE_CMD)


def zipupdate_status() -> dict:
    try:
        with open(os.path.join(SYS_DIR, ZIP_STATUS), encoding="utf-8") as f:
            st = json.load(f)
    except (OSError, ValueError):
        st = {"state": "none"}
    if st.get("state") == "running" and not _unit_active("netprobe-zipupdate"):
        if time.time() - (st.get("started") or 0) > 900:
            st["state"] = "error"
            st["note"] = "interrotto"
    return st


def zipupdate_log(max_chars: int = 6000) -> str:
    return upgrade_log(max_chars, ZIP_LOG)


UPLOAD_MANIFEST = os.path.join(STATE_DIR, "upload", "package.manifest")
UPLOAD_SIG = os.path.join(STATE_DIR, "upload", "package.sig")
MAX_PACKAGE = 10 * 1024 * 1024
PACKAGE_MANIFEST_RE = re.compile(r"([0-9a-f]{64})  netmon\.zip\nversion (\d+\.\d+\.\d{8}-\d{6})\n")


class NoPackage(Exception):
    """Il server non offre il pacchetto completo (server vecchio o pacchetto non firmato)."""


class AlreadyCurrent(Exception):
    """La sonda ha già la versione del server (o una più recente): non c'è niente da installare."""


def _get_bytes(url: str, token: str, limit: int, timeout: float = 120) -> bytes:
    import urllib.request
    import urllib.error
    req = urllib.request.Request(url, headers={"User-Agent": "netmon-probe", "Authorization": f"Bearer {token}"})
    try:
        with _urlopen(req, timeout) as r:
            raw = r.read(limit + 1)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"errore HTTP {exc.code}") from None
    except OSError as exc:
        raise RuntimeError(f"server non raggiungibile ({exc})") from None
    if len(raw) > limit:
        raise RuntimeError("pacchetto troppo grande")
    return raw


def fetch_package(server_url: str, token: str) -> str:
    """Scarica il pacchetto completo netmon.zip dal server e lo prepara per netprobe-zipupdate,
    insieme al manifesto firmato da root sulla VM. Controlla firma, impronta e versione.
    Solleva NoPackage se il server non lo offre, RuntimeError per gli altri problemi."""
    base = server_base(server_url)
    try:
        info = _get_json(base + "/api/probe-package/info", token, timeout=30)
    except RuntimeError as exc:
        if "404" in str(exc) or "non disponibile" in str(exc):
            raise NoPackage(str(exc)) from None
        raise
    if not isinstance(info, dict):
        raise RuntimeError("risposta del server non valida")
    manifest = str(info.get("manifest") or "")
    m = PACKAGE_MANIFEST_RE.fullmatch(manifest)
    if not m:
        raise RuntimeError("risposta del server non valida (manifesto del pacchetto)")
    digest, version = m.group(1), m.group(2)
    try:
        signature = base64.b64decode(str(info.get("signature") or ""), validate=True)
    except ValueError:
        signature = b""
    if not signature or not verify_signature(manifest.encode("utf-8"), signature):
        raise RuntimeError("firma del pacchetto non valida: aggiornamento rifiutato. Se hai reinstallato il "
                           "server, aggiorna la sonda con installa-sonda.sh --aggiorna")
    if version_key(version) <= version_key(__version__):
        raise AlreadyCurrent(f"La sonda ha già la versione {__version__} (sul server c'è la {version}): "
                             "niente da aggiornare.")
    data = _get_bytes(base + "/api/probe-package", token, MAX_PACKAGE)
    if hashlib.sha256(data).hexdigest() != digest:
        raise RuntimeError("impronta del pacchetto non corrispondente: scaricamento danneggiato")
    folder = os.path.dirname(UPLOAD_ZIP)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    for path, blob in ((UPLOAD_ZIP, data), (UPLOAD_MANIFEST, manifest.encode("utf-8")), (UPLOAD_SIG, signature)):
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=".scaricato-")
        with os.fdopen(fd, "wb") as f:
            f.write(blob)
        os.replace(tmp, path)
    return version


def update_from_server(server_url: str, token: str) -> tuple[bool, str, str]:
    """Aggiornamento di netmon dal server: completo (pacchetto netmon.zip firmato dalla VM, come
    installa-sonda.sh --aggiorna) se sonda e server lo permettono, altrimenti solo i programmi.
    Restituisce (esito, messaggio, modo) con modo "zip" oppure "py"."""
    if MANAGED_BY:
        return False, managed("update"), "py"
    if not (can_zipupdate() and os.path.exists(UPDATE_KEY)):
        ok, message = self_update(server_url, token)
        return ok, message, "py"
    if any(st().get("state") == "running" for st in (zipupdate_status, selfupdate_status, upgrade_status)):
        return False, "C'è già un aggiornamento in corso.", "zip"
    try:
        version = fetch_package(server_url, token)
    except NoPackage:
        ok, message = self_update(server_url, token)     # server senza pacchetto completo
        return ok, message, "py"
    except AlreadyCurrent as exc:
        return True, str(exc), "same"                    # già aggiornata: è un esito riuscito
    except (RuntimeError, OSError) as exc:
        return False, f"Scaricamento non riuscito: {exc}", "zip"
    ok, message = start_zipupdate()
    if ok:
        message = f"Aggiornamento completo alla versione {version} avviato: la sonda si riavvierà tra poco."
    return ok, message, "zip"


def start_zipupdate() -> tuple[bool, str]:
    running = (zipupdate_status().get("state") == "running" or selfupdate_status().get("state") == "running"
               or upgrade_status().get("state") == "running")
    if running:
        return False, "C'è già un aggiornamento in corso."
    if not can_zipupdate():
        return False, ("Funzione non ancora installata: aggiorna la sonda una volta a mano con "
                       "sudo bash installa-sonda.sh --aggiorna.")
    try:
        r = subprocess.run(["sudo", "-n", *ZIPUPDATE_CMD], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"Avvio non riuscito: {exc}"
    if r.returncode != 0:
        return False, "Avvio non riuscito: " + (r.stderr.strip() or f"codice {r.returncode}")[:300]
    return True, "Aggiornamento avviato: la sonda si riavvierà tra poco."


# ------------------------------------------------------------------ watchdog hardware
# Acceso o spento da /usr/local/sbin/netprobe-watchdog (root, via sudo solo con «si» e «no»), lo stesso
# programma che usa installa-sonda.sh. Lo stato si legge senza privilegi: file di systemd e scelta.
WATCHDOG_SCRIPT = "/usr/local/sbin/netprobe-watchdog"
WATCHDOG_CONF = "/etc/systemd/system.conf.d/netmon-watchdog.conf"
WATCHDOG_DEV = "/dev/watchdog"
_wdog_cap = {}
WATCHDOG_RECHECK = 600


def hw_watchdog_problem() -> str:
    """Perché la sonda non può accendere o spegnere il watchdog hardware ("" se può): gestita da un
    altro sistema, nessun watchdog sul dispositivo, programma mancante, permesso sudo mancante."""
    if MANAGED_BY:
        return "managed"
    if not os.path.exists(WATCHDOG_DEV):
        return "device"
    if not os.path.exists(WATCHDOG_SCRIPT):
        return "script"
    if not (can_sudo([WATCHDOG_SCRIPT, "si"]) and can_sudo([WATCHDOG_SCRIPT, "no"])):
        return "sudo"
    return ""


def hw_watchdog_state() -> dict:
    """{"on": acceso, "why": motivo per cui non si può cambiare ("" se si può)}. Il controllo dei
    permessi si ripete ogni 10 minuti finché manca (un «sì» resta valido finché la sonda gira)."""
    now = time.monotonic()
    if _wdog_cap.get("why") != "" and now - _wdog_cap.get("at", -1e9) > WATCHDOG_RECHECK:
        _wdog_cap.update(why=hw_watchdog_problem(), at=now)
    return {"on": os.path.exists(WATCHDOG_CONF), "why": _wdog_cap["why"]}


def hw_watchdog_set(on: bool) -> tuple[bool, str]:
    """Accende o spegne il watchdog hardware. (riuscito, messaggio)."""
    if MANAGED_BY:
        return False, managed("watchdog")
    why = hw_watchdog_problem()
    _wdog_cap.update(why=why, at=time.monotonic())
    if why == "device":
        return False, "Questo dispositivo non ha un watchdog hardware utilizzabile."
    if why in ("script", "sudo"):
        return False, ("Serve l'aggiornamento completo della sonda (sudo bash installa-sonda.sh --aggiorna): "
                       "manca il programma o il permesso del watchdog.")
    try:
        r = subprocess.run(["sudo", "-n", WATCHDOG_SCRIPT, "si" if on else "no"],
                           capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"Watchdog non impostato: {exc}"
    msg = (r.stdout or r.stderr or "").strip().splitlines()
    msg = msg[-1][:300] if msg else ""
    return r.returncode == 0, msg or ("Fatto." if r.returncode == 0 else f"codice {r.returncode}")


# ------------------------------------------------------------------ riassunto dell'ultimo riavvio
# Lo prepara /usr/local/sbin/netprobe-bootlog (root, via sudo solo senza argomenti) dal registro di
# sistema: la sonda riceve solo il riassunto filtrato, non tutto il registro.
BOOTLOG_SCRIPT = "/usr/local/sbin/netprobe-bootlog"
BOOTLOG_MAX = 256 * 1024


def boot_log() -> dict:
    """Riassunto dell'avvio precedente, oppure {"why": motivo} se non si può leggere."""
    if MANAGED_BY:
        return {"why": "managed"}
    if not os.path.exists(BOOTLOG_SCRIPT):
        return {"why": "script"}
    if not can_sudo([BOOTLOG_SCRIPT]):
        return {"why": "sudo"}
    try:
        r = subprocess.run(["sudo", "-n", BOOTLOG_SCRIPT], capture_output=True, text=True, timeout=180)
    except (OSError, subprocess.TimeoutExpired):
        return {"why": "error"}
    if r.returncode != 0 or len(r.stdout) > BOOTLOG_MAX:
        return {"why": "error"}
    try:
        data = json.loads(r.stdout or "{}")
    except ValueError:
        return {"why": "error"}
    return data if isinstance(data, dict) else {"why": "error"}


# ------------------------------------------------------------------ reti Wi-Fi (NetworkManager)
# Le aggiunge o le toglie /usr/local/sbin/netprobe-wifi (root), avviato con systemd-run come gli
# aggiornamenti. La richiesta (con la password della rete) passa da un file leggibile solo dalla
# sonda, che lo script cancella appena letto; l'esito torna in SYS_DIR/wifi.status.
WIFI_SCRIPT = "/usr/local/sbin/netprobe-wifi"
WIFI_CMD = ["/usr/bin/systemd-run", "--unit=netprobe-wifi", "--collect", "--quiet", WIFI_SCRIPT]
WIFI_REQUEST = os.path.join(STATE_DIR, "wifi", "request.json")
WIFI_STATUS = "wifi.status"
WIFI_LOG = "wifi.log"
_wifi_cap = {}
WIFI_RECHECK = 600        # secondi: un "no" si ricontrolla (un si' resta valido finche' la sonda gira)


def wifi_problem() -> str:
    """Perche' la sonda non puo' gestire le reti Wi-Fi ("" se puo'): gestita da un altro sistema,
    script, nmcli, permesso sudo."""
    if MANAGED_BY:
        return "managed"
    if not os.path.exists(WIFI_SCRIPT):
        return "script"
    if not shutil.which("nmcli"):
        return "nmcli"
    if not can_sudo(WIFI_CMD):
        return "sudo"
    return ""


def can_wifi() -> bool:
    now = time.monotonic()
    if _wifi_cap.get("problem") != "" and now - _wifi_cap.get("at", -1e9) > WIFI_RECHECK:
        _wifi_cap.update(problem=wifi_problem(), at=now)
    return _wifi_cap["problem"] == ""


def wifi_status() -> dict:
    try:
        with open(os.path.join(SYS_DIR, WIFI_STATUS), encoding="utf-8") as f:
            st = json.load(f)
    except (OSError, ValueError):
        st = {"state": "none"}
    if st.get("state") == "running" and not _unit_active("netprobe-wifi"):
        if time.time() - (st.get("started") or 0) > 300:
            st["state"] = "error"
            st["message"] = "interrotto"
    return st


def start_wifi(request: dict) -> tuple[bool, str]:
    """Scrive la richiesta (solo per la sonda) e avvia lo script di root. Non attende la fine."""
    if MANAGED_BY:
        return False, managed("wifi")
    if wifi_status().get("state") == "running":
        return False, "C'è già un'operazione sulle reti Wi-Fi in corso."
    if not can_wifi():
        return False, "Funzione non disponibile: serve NetworkManager e la versione aggiornata di netmon sulla sonda."
    os.makedirs(os.path.dirname(WIFI_REQUEST), mode=0o700, exist_ok=True)
    try:
        os.remove(WIFI_REQUEST)
    except OSError:
        pass
    fd = os.open(WIFI_REQUEST, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(request, f)
    try:
        r = subprocess.run(["sudo", "-n", *WIFI_CMD], capture_output=True, text=True, timeout=30)
        rc, err = r.returncode, r.stderr.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        rc, err = 1, str(exc)
    if rc != 0:
        try:
            os.remove(WIFI_REQUEST)                    # la password non resta su disco
        except OSError:
            pass
        return False, "Avvio non riuscito: " + (err or f"codice {rc}")[:300]
    return True, "Operazione sulle reti Wi-Fi avviata."


def _nm_fields(line):
    out, cur, i = [], "", 0
    while i < len(line):
        if line[i] == "\\" and i + 1 < len(line):
            cur += line[i + 1]
            i += 2
            continue
        if line[i] == ":":
            out.append(cur)
            cur = ""
        else:
            cur += line[i]
        i += 1
    out.append(cur)
    return out


def wifi_networks() -> dict:
    """Reti Wi-Fi salvate (SSID), lette senza privilegi. nm=False se NetworkManager non c'è."""
    nmcli = shutil.which("nmcli")
    if not nmcli:
        return {"nm": False, "known": []}
    try:
        r = subprocess.run([nmcli, "-t", "-f", "UUID,TYPE", "connection", "show"],
                           capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            return {"nm": False, "known": []}
        known = []
        for line in r.stdout.splitlines():
            f = _nm_fields(line)
            if len(f) >= 2 and f[1] == "802-11-wireless":
                s = subprocess.run([nmcli, "-g", "802-11-wireless.ssid", "connection", "show", "uuid", f[0]],
                                   capture_output=True, text=True, timeout=10).stdout.rstrip("\n")
                ssid = _nm_fields(s)[0] if s else ""
                if ssid and ssid not in known:
                    known.append(ssid)
        return {"nm": True, "known": known[:10]}
    except (OSError, subprocess.TimeoutExpired):
        return {"nm": False, "known": []}


# ---------------------------------------------------------------- router 4G/5G ZTE (MC7010 e simili)
# I router ZTE con la pagina web «goform» (MC7010, MC801A, MF289…) danno segnale, traffico e soglia
# mensile in JSON: GET /goform/goform_get_cmd_process?cmd=campo1,campo2&multi_data=1. Molti campi
# si leggono solo dopo l'accesso (POST goformId=LOGIN, o LOGIN_MULTI_USER con l'utente sui firmware
# con più utenti come l'MC7010 Vodafone): la password viaggia come SHA256(SHA256(password) + LD) in
# maiuscolo, dove LD è un valore che il router cambia a ogni accesso; i firmware vecchi la vogliono in base64. Si legge soltanto: nessuna impostazione del
# router viene cambiata. Sta qui e non in un file a parte perché sysops.py arriva anche alle sonde
# che si aggiornano dal pannello (l'elenco dei programmi aggiornabili è fisso).
ZTE_FIELDS = (
    "loginfo", "network_type", "network_provider", "signalbar", "ppp_status", "wan_ipaddr",
    "simcard_roam", "modem_main_state", "wa_inner_version", "cr_version",
    "rssi", "lte_rsrp", "lte_rsrq", "lte_snr", "lte_rssi", "lte_pci", "cell_id",
    "lte_ca_pcell_band", "wan_active_band", "wan_lte_ca",
    "Z5g_rsrp", "Z5g_rsrq", "Z5g_SINR", "Z5g_snr", "nr5g_action_band", "nr5g_pci", "nr5g_cell_id",
    "realtime_tx_thrpt", "realtime_rx_thrpt", "realtime_tx_bytes", "realtime_rx_bytes", "realtime_time",
    "monthly_tx_bytes", "monthly_rx_bytes", "monthly_time", "date_month",
    "data_volume_limit_switch", "data_volume_limit_unit", "data_volume_limit_size",
    "data_volume_alert_percent",
)
ZTE_COUNTERS = ("loginfo", "realtime_tx_bytes", "realtime_rx_bytes", "realtime_tx_thrpt", "realtime_rx_thrpt",
                "monthly_tx_bytes", "monthly_rx_bytes")
ZTE_LOGIN_RETRY = 900          # password rifiutata: si riprova solo dopo 15 minuti (il router blocca dopo pochi errori)
ZTE_BACKOFF_MIN = 60           # router che non risponde: pausa iniziale (s), poi doppia a ogni errore
ZTE_BACKOFF_MAX = 900          # fino a 15 minuti
ZTE_LOGIN_EVERY = 300          # al massimo un accesso ogni 5 minuti
ZTE_YIELD = 300                # qualcuno è entrato nella pagina web del router: la sonda non rientra per 5 minuti
ZTE_TAKEOVER_WINDOW = 240      # sessione caduta entro 4 minuti dall'ultima lettura riuscita = qualcuno è entrato
ZTE_LOGIN_TRIES = 2            # risposte di errore per ogni accesso (il router blocca dopo 5 errori)
ZTE_MAX_RESPONSE = 256 * 1024
ZTE_RESULTS = {
    "1": "accesso non riuscito",
    "2": "il router accetta un accesso alla volta: chiudi la sua pagina web e riprova",
    "3": "password non accettata dal router",
    "3multi": "utente o password non accettati dal router",
    "5": "troppi tentativi sbagliati: il router ha bloccato l'accesso per qualche minuto",
    "failure": "accesso rifiutato dal router: controlla utente e password (l'utente di solito è admin)",
}


class ZteError(Exception):
    pass


def _zte_num(v, lo, hi):
    """Numero da un campo del router ("-95", "12.5", "" se assente), None se manca o è fuori limite."""
    try:
        x = float(str(v).strip().split()[0])
    except (ValueError, IndexError):
        return None
    return round(x, 1) if lo <= x <= hi and x == x else None


def _zte_int(v):
    try:
        x = int(float(str(v).strip()))
    except ValueError:
        return None
    return x if 0 <= x < 1 << 62 else None


def _zte_text(v, n=40):
    return re.sub(r"[\x00-\x1f\x7f]", "", str(v or "")).strip()[:n]


def zte_limit(data):
    """Soglia del piano impostata nel router: {"kind": "data", "bytes": …} o {"kind": "time", "hours": …},
    con la percentuale di avviso; None se il limite è spento o non leggibile.
    data_volume_limit_size è «valore_unità» in MB: «20_1024» = 20 GB, «500_1» = 500 MB."""
    if str(data.get("data_volume_limit_switch") or "") != "1":
        return None
    alert = _zte_num(data.get("data_volume_alert_percent"), 1, 100)
    size = str(data.get("data_volume_limit_size") or "")
    if str(data.get("data_volume_limit_unit") or "data") == "data":
        parts = size.split("_")
        try:
            mb = float(parts[0]) * (float(parts[1]) if len(parts) > 1 and parts[1] else 1)
        except ValueError:
            return None
        if not 0 < mb < 1e12:
            return None
        return {"kind": "data", "bytes": int(mb * 1024 * 1024), "alert_pct": alert}
    hours = _zte_num(size, 0.01, 1e6)
    return {"kind": "time", "hours": hours, "alert_pct": alert} if hours else None


def zte_summary_from(data):
    """Riepilogo per il server dai campi letti dal router (tutto facoltativo: firmware diversi
    danno campi diversi, i mancanti restano None)."""
    lte = {"rsrp": _zte_num(data.get("lte_rsrp"), -160, -20), "rsrq": _zte_num(data.get("lte_rsrq"), -40, 10),
           "sinr": _zte_num(data.get("lte_snr"), -30, 60),
           "rssi": _zte_num(data.get("lte_rssi") or data.get("rssi"), -130, 0),
           "band": _zte_text(data.get("lte_ca_pcell_band") or data.get("wan_active_band"), 20),
           "pci": _zte_text(data.get("lte_pci"), 10)}
    nr = {"rsrp": _zte_num(data.get("Z5g_rsrp"), -160, -20), "rsrq": _zte_num(data.get("Z5g_rsrq"), -40, 10),
          "sinr": _zte_num(data.get("Z5g_SINR") or data.get("Z5g_snr"), -30, 60),
          "band": _zte_text(data.get("nr5g_action_band"), 20), "pci": _zte_text(data.get("nr5g_pci"), 10)}
    ppp = str(data.get("ppp_status") or "")
    rx, tx = _zte_int(data.get("realtime_rx_thrpt")), _zte_int(data.get("realtime_tx_thrpt"))
    out = {
        "ok": True,
        "firmware": _zte_text(data.get("wa_inner_version") or data.get("cr_version"), 60),
        "operator": _zte_text(data.get("network_provider")),
        "network": _zte_text(data.get("network_type"), 20),
        "connected": ("connected" in ppp and "disconnect" not in ppp) if ppp else None,
        "ip": _zte_text(data.get("wan_ipaddr"), 64),
        "roaming": str(data.get("simcard_roam") or "").lower() in ("roaming", "international", "1"),
        "bars": _zte_num(data.get("signalbar"), 0, 5),
        "cell": _zte_text(data.get("nr5g_cell_id") or data.get("cell_id"), 20),
        "ca": _zte_text(data.get("wan_lte_ca"), 20),
        "lte": {k: v for k, v in lte.items() if v not in (None, "")},
        "nr": {k: v for k, v in nr.items() if v not in (None, "")},
        "rate_down": rx * 8 if rx is not None else None, "rate_up": tx * 8 if tx is not None else None,
        "connection_uptime": _zte_int(data.get("realtime_time")),
        "month_down": _zte_int(data.get("monthly_rx_bytes")), "month_up": _zte_int(data.get("monthly_tx_bytes")),
        "month_time": _zte_int(data.get("monthly_time")),
        "limit": zte_limit(data),
    }
    return out


class ZteRouter:
    """Una sessione con il router (cookie dell'accesso), usata dal riepilogo e dal campionatore
    del traffico: una richiesta alla volta."""

    def __init__(self, host, password, user="", timeout=8, opener=None):
        import http.cookiejar
        import urllib.request
        self.host, self.password, self.timeout = str(host), str(password or ""), timeout
        self.user = str(user or "").strip()
        self.lock = threading.Lock()
        self.opener = opener or urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), _NoRedirect())
        self.variant = None              # (modo della password, utente) che il router ha accettato
        self.bad_until = 0.0             # dopo una password rifiutata, niente tentativi fino a qui
        self.down_until, self.backoff = 0.0, 0   # router che non risponde: nessuna richiesta fino a qui
        self.last_login = 0.0
        self.authed_at = 0.0             # ultima lettura con la sessione aperta
        self.yield_until = 0.0           # qualcuno usa la pagina web del router: niente accessi fino a qui
        self.last_good = None            # ultimo riepilogo completo (con la sessione), con l'istante
        self.snapshot = None             # ultimi contatori del traffico letti con il riepilogo
        self.login_error = None

    def _base(self):
        import ipaddress
        h = self.host
        try:
            return f"http://[{h}]" if ipaddress.ip_address(h).version == 6 else f"http://{h}"
        except ValueError:
            return f"http://{h}"            # nome o indirizzo IPv4 (eventualmente con la porta)

    def _open(self, req):
        with self.opener.open(req, timeout=self.timeout) as r:
            body = r.read(ZTE_MAX_RESPONSE + 1)
        if len(body) > ZTE_MAX_RESPONSE:
            raise ZteError("risposta del router troppo grande")
        try:
            data = json.loads(body.decode("utf-8", "replace") or "{}")
        except ValueError:
            raise ZteError("il router non risponde come un ZTE (pagina goform assente)") from None
        if not isinstance(data, dict):
            raise ZteError("risposta del router non valida")
        return data

    def _headers(self):
        return {"Referer": self._base() + "/index.html", "X-Requested-With": "XMLHttpRequest",
                "User-Agent": "netmon"}

    def get(self, fields):
        import urllib.parse
        import urllib.request
        q = urllib.parse.urlencode({"isTest": "false", "cmd": ",".join(fields), "multi_data": "1",
                                    "_": str(int(time.time() * 1000))})
        return self._open(urllib.request.Request(self._base() + "/goform/goform_get_cmd_process?" + q,
                                                 headers=self._headers()))

    def post(self, form):
        import urllib.parse
        import urllib.request
        body = urllib.parse.urlencode(form).encode()
        h = {**self._headers(), "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"}
        return self._open(urllib.request.Request(self._base() + "/goform/goform_set_cmd_process",
                                                 data=body, headers=h, method="POST"))

    def login(self):
        """Accesso, nei modi dei firmware ZTE conosciuti:
          multi  goformId LOGIN_MULTI_USER, utente nel campo «user», SHA256(SHA256(password)+LD)
                 (MC7010 Vodafone Italia e firmware con più utenti: Superuser, admin…)
          sha    goformId LOGIN, SHA256(SHA256(password)+LD), utente facoltativo in «username»
          b64    goformId LOGIN, password in base64 (firmware vecchi)
        Le impronte sono in maiuscolo, come le scrive la pagina del router. Un modo che il router non
        conosce risponde «failure» e non conta come password sbagliata; senza utente indicato si
        prova anche «admin». Ricorda il modo accettato. Al massimo ZTE_LOGIN_TRIES tentativi; se
        nessuno riesce, niente tentativi per ZTE_LOGIN_RETRY secondi: il router blocca dopo pochi errori."""
        if time.monotonic() < self.bad_until:
            raise ZteError(self.login_error or ZTE_RESULTS["3"])
        self.get(["wa_inner_version"])          # come la pagina del router, prima dell'accesso
        if self.variant:
            tries = [self.variant]
        elif self.user:
            tries = [("multi", self.user), ("sha", self.user), ("b64", self.user)]
        else:
            tries = [("sha", ""), ("multi", "admin"), ("b64", ""), ("sha", "admin")]
        last, wrong, worst = "3", 0, None
        for mode, user in tries:
            if mode in ("multi", "sha"):
                ld = _zte_text(self.get(["LD"]).get("LD"), 128).upper()   # cambia a ogni accesso
                if not ld:
                    continue
                first = hashlib.sha256(self.password.encode()).hexdigest().upper()
                pw = hashlib.sha256((first + ld).encode()).hexdigest().upper()
            else:
                pw = base64.b64encode(self.password.encode()).decode()
            if mode == "multi":
                form = {"isTest": "false", "goformId": "LOGIN_MULTI_USER", "user": user, "password": pw}
            else:
                form = {"isTest": "false", "goformId": "LOGIN", "password": pw}
                if user:
                    form["username"] = user
            last = str(self.post(form).get("result", ""))
            if last in ("0", "4"):
                self.variant, self.login_error = (mode, user), None
                return
            if last in ("2", "5"):
                break                     # un altro accesso aperto o router bloccato: inutile insistere
            if last != "failure":
                wrong += 1                # risposta che il router conta come errore
                worst = last
                # LOGIN_MULTI_USER riconosciuto ma password rifiutata: gli altri modi (LOGIN) non servono
                if wrong >= ZTE_LOGIN_TRIES or mode == "multi":
                    break
        last = worst or last              # il messaggio dice la risposta più utile, non l'ultimo «failure»
        self.login_error = ZTE_RESULTS.get(last, ZTE_RESULTS["failure"] + f" (risposta {last or 'vuota'})")
        if last == "3" and mode == "multi":
            self.login_error = ZTE_RESULTS["3multi"]
        self.bad_until = time.monotonic() + ZTE_LOGIN_RETRY
        raise ZteError(self.login_error)

    @staticmethod
    def _authed(data):
        if data.get("loginfo") == "ok":
            return True
        # firmware che non dicono se l'accesso c'è: bastano i campi che senza accesso restano vuoti
        return not data.get("loginfo") and any(data.get(k) not in (None, "")
                                               for k in ("monthly_rx_bytes", "lte_rsrp", "Z5g_rsrp"))

    def read(self, fields):
        """Campi del router; se servono e c'è la password, fa l'accesso e rilegge.
        Per non sovraccaricare il router (la sua pagina web è debole): se non risponde, pausa crescente
        (ZTE_BACKOFF_MIN raddoppiata fino a ZTE_BACKOFF_MAX) senza nessuna richiesta; al massimo un
        accesso ogni ZTE_LOGIN_EVERY secondi, anche se il router chiude la sessione più spesso."""
        with self.lock:
            now = time.monotonic()
            if now < self.down_until:
                raise ZteError(f"il router non rispondeva: nuova prova tra {max(1, round((self.down_until - now) / 60))} min")
            try:
                data = self.get(fields)
                if self._authed(data) or not self.password:
                    self._ok()
                    if self._authed(data):
                        self.authed_at = now
                    return data, None
                # Il router tiene una sola sessione: se la nostra è caduta poco dopo l'ultima lettura riuscita,
                # qualcuno è entrato nella pagina web del router. Un nostro accesso lo scollegherebbe: per
                # ZTE_YIELD secondi la sonda non rientra (legge solo i campi aperti a tutti).
                if self.authed_at and now - self.authed_at < ZTE_TAKEOVER_WINDOW:
                    self.yield_until, self.authed_at = now + ZTE_YIELD, 0.0
                if now < self.yield_until:
                    self._ok()
                    return data, ("la pagina web del router è aperta da un altro accesso: per non scollegarlo la sonda "
                                  f"non rientra per {max(1, round((self.yield_until - now) / 60))} min")
                if self.last_login and now - self.last_login < ZTE_LOGIN_EVERY:
                    self._ok()
                    return data, "il router ha chiuso la sessione: nuovo accesso tra qualche minuto"
                self.last_login = now
                try:
                    self.login()
                except ZteError as exc:
                    self._ok()
                    return data, str(exc)
                data = self.get(fields)
                self._ok()
                if self._authed(data):
                    self.authed_at = time.monotonic()
                return data, None
            except OSError:
                self.backoff = min(ZTE_BACKOFF_MAX, max(ZTE_BACKOFF_MIN, self.backoff * 2))
                self.down_until = time.monotonic() + self.backoff
                raise

    def _ok(self):
        self.backoff = 0

    def summary(self):
        """Riepilogo: una sola richiesta al router (più l'accesso, se serve). Contiene anche i contatori
        del traffico, che il campionatore prende da qui (counters_snapshot) senza altre richieste."""
        data, err = self.read(ZTE_FIELDS)
        out = zte_summary_from(data)
        tx, rx = _zte_int(data.get("realtime_tx_bytes")), _zte_int(data.get("realtime_rx_bytes"))
        if tx is not None or rx is not None:
            self.snapshot = (time.time(), tx, rx, _zte_int(data.get("realtime_tx_thrpt")),
                             _zte_int(data.get("realtime_rx_thrpt")))
        if self._authed(data):
            self.last_good = (time.time(), out)
        elif err and self.last_good and time.time() - self.last_good[0] < 3600:
            # senza sessione il router dà pochi campi: restano gli ultimi valori completi, con la loro ora
            when, good = self.last_good
            out = {**good, **{k: v for k, v in out.items() if v not in (None, "", {}, [])},
                   "stale_at": when}
        if err:
            out["login_error"] = err
        elif not self.password and not self._authed(data):
            out["login_error"] = "senza password il router dà solo pochi dati: indicala nella pagina della sonda"
        return out

    def counters_snapshot(self):
        """Ultimi contatori letti dal riepilogo (istante, byte inviati, ricevuti, velocità), o None."""
        return self.snapshot

    def counters(self):
        """(istante, byte inviati, byte ricevuti, velocità di invio e ricezione in byte/s) per il traffico."""
        data, _ = self.read(ZTE_COUNTERS)
        return (time.time(), _zte_int(data.get("realtime_tx_bytes")), _zte_int(data.get("realtime_rx_bytes")),
                _zte_int(data.get("realtime_tx_thrpt")), _zte_int(data.get("realtime_rx_thrpt")))


def _NoRedirect():
    import urllib.request

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None                   # il router non porta altrove la password
    return NoRedirect()


def zte_network(n):
    """Tipo di rete come lo scrive il router (ENDC, SA, LTE…) in parole note, come nel pannello."""
    k = re.sub(r"[^A-Z0-9]", "", str(n or "").upper())
    if not k:
        return ""
    if "ENDC" in k or "NSA" in k:
        return "5G NSA"
    if k.endswith("SA") or "NR5G" in k or k == "NR" or "5G" in k:
        return "5G SA"
    if "LTE" in k or "4G" in k:
        return "4G"
    if any(x in k for x in ("WCDMA", "UMTS", "HSPA", "3G")):
        return "3G"
    return str(n)


def zte_test(host, password, user=""):
    """Prova dalla pagina locale: accesso e un piccolo riepilogo, oppure il motivo dell'errore."""
    try:
        s = ZteRouter(host, password, user).summary()
    except ZteError as exc:
        return {"ok": False, "error": str(exc)}
    except OSError as exc:
        reason = getattr(exc, "reason", exc)
        return {"ok": False, "error": f"router non raggiungibile a questo indirizzo ({_zte_text(reason, 80)})"}
    if s.get("login_error"):
        return {"ok": False, "error": s["login_error"]}
    sig = s.get("nr") or s.get("lte") or {}
    return {"ok": True, "network": zte_network(s.get("network")), "operator": s.get("operator"), "firmware": s.get("firmware"),
            "rsrp": sig.get("rsrp"), "sinr": sig.get("sinr")}

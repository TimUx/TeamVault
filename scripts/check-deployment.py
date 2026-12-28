"""Read-only acceptance checks. See docs/operations-acceptance.md."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
from urllib.parse import urlsplit


def require(ok, message):
    if not ok:
        raise ValueError(message)


def encrypted(path):
    # Support simple Linux dm-crypt stacks only. An unknown layout needs review.
    device = subprocess.check_output(
        ["findmnt", "-n", "-o", "MAJ:MIN", "-T", str(path)], text=True
    ).strip()
    require(re.fullmatch(r"\d+:\d+", device), "Gerät nicht eindeutig")
    types = subprocess.check_output(
        ["lsblk", "-snro", "TYPE", "/dev/block/" + device], text=True
    ).split()
    require("crypt" in types and types.count("disk") == 1 and
            set(types) <= {"disk", "part", "crypt", "lvm"},
            f"Verschlüsselung nicht eindeutig nachweisbar für {path}")


def storage(logs):
    folders = []
    for name in ("DATA", "BACKUP", "UNLOCK_KEY"):
        value = os.environ.get("TEAMVAULT_" + name + "_HOST", "")
        p = Path(value)
        require(p.is_absolute() and p.resolve(strict=True) == p, f"{name} benötigt absoluten Pfad ohne Links")
        if name == "UNLOCK_KEY":
            s = p.stat()
            require(p.is_file() and s.st_size >= 32 and s.st_nlink == 1, "Schlüsseldatei prüfen")
            require(stat.S_IMODE(s.st_mode) in (0o400, 0o600, 0o444, 0o644) and
                    (s.st_uid == 65532 or s.st_mode & stat.S_IROTH), "Leserechte für Container-UID prüfen")
            p = p.parent
        else:
            require(p.stat().st_uid == 65532, f"{name} muss der Container-UID 65532 gehören")
        folders.append(p)
    for value in logs:
        p = Path(value)
        require(p.is_absolute() and p.resolve(strict=True) == p, "Log-Pfad prüfen")
        folders.append(p)
    for i, folder in enumerate(folders):
        require(folder.is_dir() and stat.S_IMODE(folder.stat().st_mode) == 0o700,
                f"Privates Verzeichnis mit Modus 0700 erforderlich für {folder}")
        for other in folders[:i]:
            require(not (folder.samefile(other) or folder in other.parents or other in folder.parents),
                    "Pfade müssen getrennt sein")
        encrypted(folder)
    require(folders[0].stat().st_dev != folders[1].stat().st_dev,
            "Daten und Sicherung benötigen getrennte Dateisysteme")


def https(url, ca):
    u = urlsplit(url)
    require(u.scheme == "https" and u.hostname and u.username is None and not u.query and not u.fragment,
            "Öffentliche HTTPS-Basisadresse ohne Anmeldedaten angeben")
    conn = http.client.HTTPSConnection(u.hostname, u.port, timeout=10,
                                       context=ssl.create_default_context(cafile=ca))
    try:
        conn.request("GET", u.path.rstrip("/") + "/api/health")
        response = conn.getresponse()
        require(response.status == 200, "Health-Endpunkt ohne Umleitung erforderlich")
        require(re.search(r"(?:^|;)\s*max-age=[1-9]\d*(?:;|$)",
                          response.getheader("Strict-Transport-Security", ""), re.I), "HSTS prüfen")
        require(response.getheader("Content-Security-Policy"), "CSP fehlt")
        health = json.loads(response.read(65536))
        require(isinstance(health, dict) and health.get("initialized") is True
                and health.get("ok") is True, "Instanz meldet sich nicht betriebsbereit")
    finally:
        conn.close()


def bundle(directory, digest):
    # The digest MUST be received separately from the transfer medium.
    require(re.fullmatch("[0-9a-f]{64}", digest), "Freigegebener Manifest-Hash fehlt")
    root = Path(directory)
    raw = (root / "SHA256SUMS.docker").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == digest, "Unbekanntes Manifest")
    for filename in ("docker-compose.yml", ".env.example"):
        path = root / filename
        require(path.is_file() and not path.is_symlink(), f"Datei prüfen: {filename}")
        expected = hashlib.sha256(path.read_bytes()).hexdigest()
        require(raw.decode("ascii").splitlines().count(expected + "  " + filename) == 1,
                f"Abweichende Datei: {filename}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="check", required=True)
    s = commands.add_parser("storage")
    s.add_argument("--logs", action="append", default=[])
    h = commands.add_parser("https")
    h.add_argument("url")
    h.add_argument("--ca")
    b = commands.add_parser("bundle")
    b.add_argument("directory")
    b.add_argument("digest")
    args = parser.parse_args()
    try:
        if args.check == "storage":
            storage(args.logs)
        elif args.check == "https":
            https(args.url, args.ca)
        else:
            bundle(args.directory, args.digest)
    except (ValueError, OSError, subprocess.SubprocessError, http.client.HTTPException) as exc:
        sys.exit(f"STOP ({args.check}): {exc}")
    print("OK", args.check)


if __name__ == "__main__":
    main()

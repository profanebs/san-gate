"""Local evidence for a single executable. Never load or invoke the target."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

REVIEW_DIR = Path.home() / ".san-gate" / "reviews-v1"
TTL = 7 * 86400
MAX_BYTES = 512 * 1024 * 1024

# Fixed script and trusted host path. No target string in PowerShell source.
_SIGNATURE = r"""
$ErrorActionPreference='Stop'
$s=Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $env:SG_FILE
if ($s.Status -eq 'HashMismatch') { 'mismatch' }
elseif ($s.Status -eq 'NotSigned') { 'unsigned' }
elseif ($s.Status -ne 'Valid') { 'unverified' }
elseif ($s.IsOSBinary -and $s.SignerCertificate.GetNameInfo('SimpleName',$false) -ceq 'Microsoft Windows') { 'windows' }
else { 'signed' }
"""


def system_directory():
    if os.name == "nt":
        import ctypes
        buf = ctypes.create_unicode_buffer(32768)
        if 0 < ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf)) < len(buf):
            return Path(buf.value)
    return None


def signature(path, system):
    if not system:
        return "unavailable"
    host = system / "WindowsPowerShell" / "v1.0"
    env = {k: os.environ[k] for k in ("TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "ProgramFiles")
           if k in os.environ}
    env.update(SystemRoot=str(system.parent), WINDIR=str(system.parent), PATH=str(system),
               PSModulePath=str(host / "Modules"), SG_FILE=str(path))
    try:
        p = subprocess.run([str(host / "powershell.exe"), "-NoProfile", "-NonInteractive",
                            "-NoLogo", "-Command", _SIGNATURE], cwd=system, env=env,
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        value = p.stdout.strip().decode("ascii")
        if not p.returncode and value in {"windows", "signed", "mismatch", "unsigned", "unverified"}:
            return value
    except (OSError, subprocess.SubprocessError, UnicodeError):
        pass
    return "unavailable"


def digest(path):
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            size += len(block)
            if size > MAX_BYTES:
                raise ValueError("executable exceeds hash budget")
            h.update(block)
    return h.hexdigest()


def add_options(parser):
    parser.add_argument("--source", help="independently verified HTTPS release URL")
    parser.add_argument("--purpose", help="specific intended use of the standalone exe")
    parser.add_argument("--sha256", help="expected digest from a trusted independent release record")
    parser.add_argument("--remember", action="store_true", help="reuse a matched release pin for seven days")


def validate(args, parser):
    if args.remember and not args.sha256:
        parser.error("--remember requires --sha256")
    if args.sha256 is not None and not re.fullmatch("[0-9a-fA-F]{64}", args.sha256):
        parser.error("expected a 64-character SHA-256")
    if any(v is not None for v in (args.source, args.purpose, args.sha256)):
        try:
            url = urlsplit(args.source or "")
            valid = (url.scheme == "https" and url.hostname and not url.username and
                     not url.password and not url.query and not url.fragment)
        except ValueError:
            valid = False
        if not valid or not (args.purpose or "").strip():
            parser.error("provide both --source (HTTPS without credentials/query) and --purpose")
        if not args.target.lower().endswith(".exe") or not os.path.isfile(args.target):
            parser.error("release checks require a single local .exe")


def receipt(path, args):
    # The trusted user's profile, never the target or its metadata, supplies receipts.
    identity = json.dumps([str(path), args.source, args.purpose]).encode()
    return REVIEW_DIR / (hashlib.sha256(identity).hexdigest() + ".json")


def matches(record, sha):
    try:
        if not record.is_file() or record.is_symlink() or record.stat().st_size > 1024:
            return False
        with record.open("rb") as fh:
            data = json.loads(fh.read(1024))
        return data["sha256"] == sha and 0 <= time.time() - data["checked"] < TTL
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        return False


def remember(record, sha):
    record.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=record.parent, mode="w", delete=False) as fh:
        json.dump({"sha256": sha, "checked": time.time()}, fh)
    try:
        os.replace(fh.name, record)
    finally:
        Path(fh.name).unlink(missing_ok=True)


def assess(args):
    """Caller restricts this to a standalone .exe with no other actionable hits."""
    path = Path(os.path.abspath(args.target))
    resolved = path.resolve(strict=True)
    if path != resolved or str(path).startswith("\\\\") or ":" in str(path)[len(path.drive):]:
        return "hold", "indirect or non-local path"
    system = system_directory()
    before = digest(path)
    sig = signature(path, system)
    details = "signature=%s sha256=%s" % (sig, before)
    if sig == "mismatch" or before != digest(path):
        return "block", "signature mismatch or file changed during verification"
    if args.sha256 and before != args.sha256.lower():
        return "block", "release digest mismatch; " + details
    if sig == "windows" and path.parent == system and path.name.isascii() and not args.source:
        return "system", "verified Windows component in system directory; " + details
    if sig == "unverified" or (system and sig == "unavailable"):
        return "hold", details
    if args.source:
        record = receipt(path, args)
        if args.sha256:
            if args.remember:
                remember(record, before)
            return "release", "matched supplied release digest; " + details
        if matches(record, before):
            return "release", "matched recent release review; " + details
    return "hold", details

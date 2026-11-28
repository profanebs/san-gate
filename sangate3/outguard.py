#!/usr/bin/env python3
"""san-gate outbound - scan local content before it leaves the machine.

Deterministic rules only. No network, no model judgement, and no matched
text in the output: findings carry a rule id and a reason, never the bytes.

A hook (script, editor, mailer) calls:

    san-gate.py out <file> --json --quiet

and blocks the send when the verdict is RED. A human override is explicit:

    san-gate.py out <file> --force --reason "why this is safe"

Exit codes: 0 GREEN (or forced), 1 YELLOW, 2 RED, 3 ERROR.

ASCII source only: this file is mirrored as sangate3/outguard.py in the
public repo. Keep both copies byte-identical.
"""

from __future__ import annotations

import json
import hashlib
import os
import re
import sys
import time
import zipfile

VERSION = "3.0.0"

GREEN, YELLOW, RED = "GREEN", "YELLOW", "RED"
RANK = {GREEN: 0, YELLOW: 1, RED: 2}
COVERAGE_RANK = {"full": 0, "partial": 1, "none": 2}

MAX_TEXT_BYTES = 8 * 1024 * 1024
MAX_ZIP_ENTRIES = 2000
MAX_ZIP_BYTES = 64 * 1024 * 1024
MAX_DIR_FILES = 2000

HERE = os.path.dirname(os.path.abspath(__file__))
PATTERN_CANDIDATES = (
    os.path.join(os.path.dirname(HERE), "config", "patterns-out.json"),
    os.path.join(HERE, "data", "patterns-out.json"),
)
STATE_CANDIDATES = (
    os.path.join(os.path.dirname(HERE), "config", "state.json"),
    os.path.join(os.path.expanduser("~"), ".san-gate", "state.json"),
)

ALLOW_TTL_SECONDS = 24 * 60 * 60


def state_dir():
    for path in STATE_CANDIDATES:
        if os.path.isfile(path):
            return os.path.dirname(path)
    return os.path.dirname(STATE_CANDIDATES[0])


def out_log_path():
    return os.environ.get("SAN_GATE_OUT_LOG") or os.path.join(state_dir(), "out-log.jsonl")


def out_allow_path():
    return os.environ.get("SAN_GATE_OUT_ALLOW") or os.path.join(state_dir(), "out-allow.jsonl")

TEXT_EXT = {
    ".md", ".txt", ".rst", ".log", ".csv", ".tsv", ".json", ".jsonl",
    ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".xml", ".html",
    ".htm", ".css", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py",
    ".ps1", ".psm1", ".bat", ".cmd", ".sh", ".bash", ".zsh", ".fish",
    ".rb", ".php", ".pl", ".lua", ".go", ".rs", ".java", ".kt", ".cs",
    ".sql", ".tex", ".bib", ".env", ".properties", ".gitignore", ".srt",
    ".vtt", ".svg",
}

CONTAINER_EXT = {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".epub", ".odt"}

BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".ico", ".tif",
    ".tiff", ".psd", ".mp3", ".wav", ".ogg", ".opus", ".m4a", ".flac",
    ".mp4", ".mov", ".avi", ".mkv", ".webm", ".woff", ".woff2", ".ttf",
    ".otf", ".eot", ".exe", ".dll", ".so", ".dylib", ".bin", ".iso",
    ".7z", ".rar", ".gz", ".bz2", ".xz",
}


class Finding:
    __slots__ = ("level", "rule", "where", "detail")

    def __init__(self, level, rule, where, detail):
        self.level = level
        self.rule = rule
        self.where = where
        self.detail = detail

    def as_dict(self):
        return {
            "level": self.level,
            "rule": self.rule,
            "where": self.where,
            "detail": self.detail,
        }


def load_rules():
    for path in PATTERN_CANDIDATES:
        if not os.path.isfile(path):
            continue
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        for rule in data.get("path", []) + data.get("text", []):
            rule["_re"] = re.compile(rule["pattern"], re.MULTILINE)
        return data
    raise RuntimeError("patterns-out.json not found next to outguard.py")


def out_enforced():
    """Outbound gate stays armed even when the inbound gate is off."""
    for path in STATE_CANDIDATES:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as fh:
                state = json.load(fh)
        except Exception:
            return True
        return state.get("out_mode", "on") != "off"
    return True


def normalize(path):
    return path.replace("\\", "/")


def scan_path_rules(path, rules, findings):
    """Path rules run before any content is read. Returns True on a RED hit."""
    norm = normalize(path)
    red = False
    for rule in rules.get("path", []):
        if rule["_re"].search(norm):
            findings.append(Finding(rule["level"], rule["id"], "path", rule.get("why", "")))
            if rule["level"] == RED:
                red = True
    return red


def scan_text(text, where, rules, findings):
    for rule in rules.get("text", []):
        need = int(rule.get("min_count", 1))
        seen = 0
        for _match in rule["_re"].finditer(text):
            seen += 1
            if seen >= need:
                detail = rule.get("why", "")
                if need > 1:
                    detail = "%s (at least %d)" % (detail, need)
                findings.append(Finding(rule["level"], rule["id"], where, detail))
                break


def decode(raw):
    return raw.decode("utf-8", "replace")


def scan_zip(path, rules, findings):
    coverage = "full"
    try:
        with zipfile.ZipFile(path) as zf:
            total = 0
            for index, info in enumerate(zf.infolist()):
                if info.is_dir():
                    continue
                if index >= MAX_ZIP_ENTRIES:
                    coverage = "partial"
                    break
                total += info.file_size
                if total > MAX_ZIP_BYTES:
                    coverage = "partial"
                    break
                name = info.filename
                if os.path.splitext(name)[1].lower() not in TEXT_EXT:
                    continue
                if info.file_size > MAX_TEXT_BYTES:
                    coverage = "partial"
                    continue
                try:
                    raw = zf.read(info)
                except Exception:
                    coverage = "partial"
                    continue
                scan_text(decode(raw), "zip:" + name, rules, findings)
    except Exception:
        coverage = "none"
    return coverage


def scan_file(path, rules, findings):
    coverage = "full"
    if not os.path.isfile(path):
        return "none"
    if scan_path_rules(path, rules, findings):
        # Do not read content once a path rule already forbids the file.
        return "full"
    size = os.path.getsize(path)
    if size == 0:
        return "full"
    ext = os.path.splitext(path)[1].lower()
    if ext in CONTAINER_EXT:
        return scan_zip(path, rules, findings)
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_TEXT_BYTES + 1)
    except OSError:
        return "none"
    if ext == ".pdf":
        scan_text(raw.decode("latin-1", "replace"), "pdf-bytes", rules, findings)
        return "partial"
    if ext in BINARY_EXT:
        return "none"
    if b"\x00" in raw[:4096] and ext not in TEXT_EXT:
        return "none"
    if len(raw) > MAX_TEXT_BYTES:
        raw = raw[:MAX_TEXT_BYTES]
        coverage = "partial"
    scan_text(decode(raw), "content", rules, findings)
    return coverage


def scan_dir(path, rules, findings):
    coverage = "full"
    count = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            count += 1
            if count > MAX_DIR_FILES:
                coverage = "partial"
                break
            sub = scan_file(os.path.join(root, name), rules, findings)
            if COVERAGE_RANK[sub] > COVERAGE_RANK[coverage]:
                coverage = sub
        if count > MAX_DIR_FILES:
            break
    return coverage


def decide(findings, coverage):
    level = GREEN
    for item in findings:
        if RANK[item.level] > RANK[level]:
            level = item.level
    if level == GREEN and coverage != "full":
        reason = "binary content is not text-scannable" if coverage == "none" else "only part of the content was scanned"
        findings.append(Finding(YELLOW, "coverage-" + coverage, "file", reason))
        level = YELLOW
    return level


def append_log(record):
    path = out_log_path()
    record = dict(record)
    record["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    record["sender"] = os.environ.get("SAN_GATE_SENDER", "")
    try:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        try:
            if os.path.getsize(path) > 5 * 1024 * 1024:
                os.replace(path, path + ".1")
        except OSError:
            pass
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=True) + "\n")
    except OSError:
        pass


def sha256_file(path):
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return ""
    return digest.hexdigest()


def read_allow_entries():
    path = out_allow_path()
    entries = []
    if not os.path.isfile(path):
        return entries
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except ValueError:
                    continue
    except OSError:
        return []
    return entries[-1000:]


def allow_key(path):
    """Windows paths are case-insensitive; compare the canonical key, not the raw string."""
    return os.path.normcase(os.path.abspath(path))


def find_allow(path, digest):
    """One human override covers one absolute path with one exact content hash."""
    if not digest:
        return None
    now = time.time()
    wanted = allow_key(path)
    for entry in reversed(read_allow_entries()):
        if entry.get("path") != wanted:
            continue
        if entry.get("sha256") != digest:
            continue
        try:
            if float(entry.get("expires", 0)) < now:
                continue
        except (TypeError, ValueError):
            continue
        return entry
    return None


def write_allow(path, digest, reason):
    entry = {
        "path": allow_key(path),
        "sha256": digest,
        "reason": str(reason)[:200],
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "expires": time.time() + ALLOW_TTL_SECONDS,
    }
    target = out_allow_path()
    try:
        parent = os.path.dirname(target)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=True) + "\n")
    except OSError:
        return None
    return entry


def parse_args(argv):
    opts = {
        "target": None,
        "stdin": False,
        "json": False,
        "quiet": False,
        "force": False,
        "reason": "",
    }
    index = 0
    while index < len(argv):
        token = argv[index]
        if token == "--json":
            opts["json"] = True
        elif token == "--quiet":
            opts["quiet"] = True
        elif token == "--stdin":
            opts["stdin"] = True
        elif token == "--force":
            opts["force"] = True
        elif token == "--reason":
            index += 1
            if index >= len(argv):
                return None, "usage: out <file> [--stdin] [--json] [--quiet] [--force --reason TEXT]"
            opts["reason"] = argv[index]
        elif token.startswith("--reason="):
            opts["reason"] = token.split("=", 1)[1]
        elif token.startswith("-"):
            return None, "unknown flag: %s" % token
        elif opts["target"] is None:
            opts["target"] = token
        else:
            return None, "only one target is accepted"
        index += 1
    if not opts["target"] and not opts["stdin"]:
        return None, "usage: out <file> [--stdin] [--json] [--quiet] [--force --reason TEXT]"
    if opts["force"] and not opts["reason"].strip():
        return None, "--force requires --reason TEXT"
    if opts["force"] and opts["stdin"]:
        return None, "--force needs a file, not --stdin"
    return opts, ""


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0

    opts, error = parse_args(argv)
    if error:
        print(error, file=sys.stderr)
        return 3

    try:
        rules = load_rules()
    except Exception as exc:
        print("san-gate out: cannot load rules: %s" % exc, file=sys.stderr)
        return 3

    findings = []
    if opts["stdin"]:
        raw = sys.stdin.buffer.read()
        scan_text(decode(raw), "stdin", rules, findings)
        coverage = "full"
        target = "<stdin>"
    else:
        target = opts["target"]
        if opts["force"] and os.path.isdir(target):
            print("san-gate out: --force needs a single file, not a directory", file=sys.stderr)
            return 3
        if os.path.isdir(target):
            coverage = scan_dir(target, rules, findings)
        elif os.path.isfile(target):
            coverage = scan_file(target, rules, findings)
        else:
            print("san-gate out: not found: %s" % target, file=sys.stderr)
            return 3

    digest = "" if opts["stdin"] else sha256_file(target)
    level = decide(findings, coverage)
    enforced = out_enforced()
    allow_entry = find_allow(target, digest) if (not opts["stdin"] and level == RED) else None
    if opts["force"] and level == RED:
        allow_entry = write_allow(target, digest, opts["reason"])
        if not allow_entry:
            print("san-gate out: cannot write the override entry", file=sys.stderr)
            return 3
    allowed = bool(allow_entry)
    forced = allowed and level == RED

    append_log({
        "target": target,
        "verdict": level,
        "coverage": coverage,
        "enforced": enforced,
        "allowed": allowed,
        "forced": forced,
        "reason": opts["reason"] if forced else (allow_entry or {}).get("reason", ""),
        "sha256": digest[:16],
        "rules": [item.rule for item in findings],
    })

    if opts["json"]:
        print(json.dumps({
            "verdict": level,
            "coverage": coverage,
            "enforced": enforced,
            "allowed": allowed,
            "forced": forced,
            "sha256": digest,
            "findings": [item.as_dict() for item in findings],
        }, ensure_ascii=True))
    elif opts["quiet"]:
        print("FORCED" if forced else level)
    else:
        head = "FORCED" if forced else level
        print("%s  %s" % (head, target))
        print("  coverage: %s   enforced: %s" % (coverage, "yes" if enforced else "no (out gate disabled)"))
        for item in findings:
            print("  [%s] %s (%s): %s" % (item.level, item.rule, item.where, item.detail))
        if allowed:
            print("  override: %s (expires %.0f)" % (allow_entry.get("reason", ""), allow_entry.get("expires", 0)))

    if forced or level == GREEN:
        return 0
    return 1 if level == YELLOW else 2


if __name__ == "__main__":
    sys.exit(main())

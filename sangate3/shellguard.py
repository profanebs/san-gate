#!/usr/bin/env python3
"""san-gate shell - narrow gate for shell commands.

Only asks when one command looks like egress AND carries a sensitive
feature. Denies commands that read secrets, SSH keys or .env files.
Normal networking (npm install, fetching docs) passes.

Usage:

  san-gate.py shell "<command string>" [--json]
  san-gate.py shell -- <command tokens...> [--json]

Decisions and exit codes:

  ALLOW  (0)  neither deny nor both egress+sensitive
  ASK    (2)  egress verb AND a sensitive feature
  DENY   (3)  reads _config/opencode/secrets/, ~/.ssh, .env or key files

Output never echoes the command itself; only the decision, rule names and
a sha256 of the command.

ASCII source only, standard library only.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys

VERSION = "1.0.0"

ALLOW, ASK, DENY = "ALLOW", "ASK", "DENY"
EXIT = {ALLOW: 0, ASK: 2, DENY: 3}

# Rule 1: DENY - command reads secrets, SSH keys, or .env files.
DENY_RULES = (
    ("rule:secrets_path", re.compile(
        r"(?i)(?:\bsecrets[\\/]|[\\/]secrets\b|_config[\\/]opencode[\\/]secrets)")),
    ("rule:ssh_key", re.compile(
        r"(?i)(?:[\\/~]\.ssh\b|\bid_rsa\b|\bid_ed25519\b|\bid_ecdsa\b)")),
    ("rule:env_file", re.compile(r"(?i)(?:^|[^A-Za-z0-9_.-])\.env\b")),
)

# Rule 2a: egress verbs. Matched only at the start of a shell segment
# (command start, pipe, ;, &&, ||, etc) so `echo curl` does not hit.
EGRESS_NAMES = {
    "curl", "wget", "invoke-webrequest", "iwr", "invoke-restmethod", "irm",
    "ssh", "scp", "sftp", "nc", "ncat", "socat", "telnet", "ftp", "rsync",
}
PYTHON_NAMES = {"python", "python3", "py"}
HTTP_SERVER_RE = re.compile(r"(?i)\s-m\s+http\.server\b|\s-m\s+simplehttpserver\b")

SEGMENT_SPLIT_RE = re.compile(r"[;&|()\n\r`]")
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

# Rule 2b: sensitive features.
ENV_COLON_RE = re.compile(r"(?i)\$env:")
BRACE_RE = re.compile(r"\$\{")
CAPS_VAR_RE = re.compile(r"\$[A-Z_][A-Z0-9_]*\b")
KEY_LIT_RE = re.compile(r"(?:^|[^A-Za-z0-9])(?:sk-|ghp_|xoxb-|AKIA)|-----BEGIN")
DATA_FILE_RE = re.compile(
    r"(?i)(?:(?:^|\s)(?:-d|--data)\s+@|(?:^|\s)-F(?:\s|$)|(?:^|\s)--form(?:\s|$))")


def _first_word(segment):
    """First real token of a shell segment, lowercased, basename only."""
    for tok in segment.strip().split():
        tok = tok.strip("'\"")
        if not tok:
            continue
        if ENV_ASSIGN_RE.match(tok):
            continue
        tok = re.split(r"[\\/]", tok)[-1]
        tok = tok.lower()
        if tok.endswith(".exe"):
            tok = tok[:-4]
        return tok
    return ""


def has_egress(command):
    for segment in SEGMENT_SPLIT_RE.split(command):
        name = _first_word(segment)
        if not name:
            continue
        if name in EGRESS_NAMES:
            return True
        if name in PYTHON_NAMES and HTTP_SERVER_RE.search(segment):
            return True
    return False


def has_sensitive(command):
    reasons = []
    if (ENV_COLON_RE.search(command) or BRACE_RE.search(command)
            or CAPS_VAR_RE.search(command)):
        reasons.append("rule:env_var")
    if KEY_LIT_RE.search(command):
        reasons.append("rule:key_literal")
    if DATA_FILE_RE.search(command):
        reasons.append("rule:data_file")
    return reasons


def evaluate(command):
    deny = [name for name, rx in DENY_RULES if rx.search(command)]
    if deny:
        return DENY, deny
    sensitive = has_sensitive(command)
    if sensitive and has_egress(command):
        return ASK, ["rule:egress_verb"] + sensitive
    return ALLOW, []


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    as_json = False
    if "--" in argv:
        idx = argv.index("--")
        before, tokens = argv[:idx], argv[idx + 1:]
        for arg in before:
            if arg == "--json":
                as_json = True
            else:
                print("san-gate shell: unknown option: %s" % arg, file=sys.stderr)
                return 3
        command = " ".join(tokens)
    else:
        as_json = "--json" in argv
        tokens = [a for a in argv if a != "--json"]
        command = " ".join(tokens)
    if not command.strip():
        print("usage: san-gate.py shell \"<command>\" [--json]", file=sys.stderr)
        return 3
    decision, reasons = evaluate(command)
    digest = hashlib.sha256(command.encode("utf-8", errors="replace")).hexdigest()
    if as_json:
        print(json.dumps({
            "decision": decision.lower(),
            "reasons": reasons,
            "command_sha256": digest,
        }, ensure_ascii=True))
    elif reasons:
        print("%s %s" % (decision, " ".join(reasons)))
    else:
        print(decision)
    return EXIT[decision]


if __name__ == "__main__":
    sys.exit(main())

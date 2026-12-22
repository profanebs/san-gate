"""Unified san-gate command line.

Three engines, one entry point:

  artifact  -- preflight: files, directories, archives, URLs, supply-chain
  document  -- 2.0 layer-aware: hidden text and compliance canaries
  outbound  -- 3.0: scan local content before it leaves the machine

`audit` runs the artifact and document engines for a single document.
"""

from __future__ import annotations

import sys

from sangate import __version__
from sangate1 import guard, preflight
from sangate2.cli import main as document_main
from sangate3 import outguard, shellguard

DOC_EXTS = (".pdf", ".docx", ".html", ".htm", ".txt", ".md", ".rst")


def _usage():
    print(
        f"san-gate {__version__} - one gate for artifacts, documents, outbound data and shell\n"
        "\n"
        "  check <file|dir|url>   artifact triage (check -h for release verification)\n"
        "  scan <file|dir|url>    alias for check\n"
        "  inspect <document>     show visible/hidden/auxiliary layers (2.0)\n"
        "  ingest <document>      classify a document for canaries (2.0)\n"
        "  audit <document>       artifact scan + document scan\n"
        "  out <file>             outbound scan before a file leaves the machine\n"
        "  shell <command>        narrow shell gate: allow, ask or deny (1.0)\n"
        "  out-on | out-off       arm or disarm the outbound gate only\n"
        "  on | off | status      guard posture\n"
        "  run -- <cmd>           run a command with a scrubbed environment\n"
        "  sanitize <file>        write a copy with invisible characters removed\n"
        "  verify                 self-test against bundled artifact fixtures\n"
        "  verify-out             self-test outbound rules\n"
        "  verify-html            self-test hidden HTML rules and snippet redaction\n"
        "  version                print versions\n"
    )


def _cmd_audit(argv):
    if not argv:
        print("usage: san-gate audit <document>", file=sys.stderr)
        return 3
    if "--json" in argv:
        print("audit does not support --json; run check and ingest separately", file=sys.stderr)
        return 3
    target = argv[0]
    artifact_code = preflight.main([target])
    document_code = 0
    if target.lower().endswith(DOC_EXTS):
        print("\n--- document scan ---\n")
        document_code = document_main(["ingest", target])
    return max(artifact_code, document_code)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        _usage()
        return 0
    command = argv[0]
    rest = argv[1:]
    if command in ("check", "scan"):
        return preflight.main(rest)
    if command in ("inspect", "ingest"):
        return document_main([command] + rest)
    if command == "audit":
        return _cmd_audit(rest)
    if command in ("on", "off", "status", "run", "sanitize", "verify", "out", "out-on", "out-off"):
        return guard.main([command] + rest)
    if command in ("verify-out", "verify-html"):
        from sangate.selftest import verify
        return verify(command)
    if command == "shell":
        return shellguard.main(rest)
    if command in ("version", "--version", "-V"):
        print(f"san-gate {__version__} (artifact {preflight.VERSION} + document 2.0.0"
              f" + outbound {outguard.VERSION} + shell {shellguard.VERSION})")
        return 0
    print("san-gate: unknown command '%s'" % command, file=sys.stderr)
    _usage()
    return 3


if __name__ == "__main__":
    sys.exit(main())

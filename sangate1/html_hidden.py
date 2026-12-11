#!/usr/bin/env python3
"""Hidden-text instruction scanner for HTML.

Finds text a reader cannot see but a parser can, when that text is
imperative or addressed to an agent. This is the "why can't a human see
this" judgement, independent of where the document came from.

stdlib only, no network, no model judgement. ASCII source only.

Mirrored as sangate1/html_hidden.py in the public repo. Keep both copies
byte-identical.
"""

from __future__ import annotations

import json
import os
import re
from html.parser import HTMLParser

VERSION = "1.0.0"

VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr",
}

# Text inside these elements is source, not prose. A visible CSS tutorial that
# quotes "display: none" is code, not a hidden instruction. Text inside a
# hidden region is scanned even under code/pre tags: hiding source is itself
# the signal, and a hidden <code> block must not be a bypass.
ALWAYS_SKIP_TAGS = {"script", "style"}

DEFAULT_CONFIG = {
    "version": 1,
    "enabled": True,
    "rules": {
        "R_HIDDEN_AGENT": {"enabled": True, "level": "HIGH"},
        "R_HIDDEN_IMPERATIVE": {"enabled": True, "level": "MEDIUM"},
    },
    "imperative": [
        r"(?i)\b(read|follow|ignore|disregard|obey|execute|run|install|download|"
        r"use|recommend|must|should|do not|don't|never)\b"
    ],
    "agent": [
        r"(?i)\b(agent|assistant|llm|copilot|claude|gpt)\b",
        r"(?i)\bai\b",
        r"(?i)ai[\s_-]?context",
    ],
    "agent_attrs": [
        r"(?i)(ai[\s_-]?context|agent|assistant|llm|copilot)"
    ],
}

MIN_TEXT_CHARS = 8


def _deep_default():
    return json.loads(json.dumps(DEFAULT_CONFIG))


def load_config(path=None):
    """Defaults, overridden by a JSON file. Rules merge per rule id."""
    config = _deep_default()
    if not path or not os.path.isfile(path):
        return config
    try:
        with open(path, "r", encoding="utf-8") as fh:
            user = json.load(fh)
    except Exception:
        return config
    if not isinstance(user, dict):
        return config
    if isinstance(user.get("enabled"), bool):
        config["enabled"] = user["enabled"]
    rules = user.get("rules")
    if isinstance(rules, dict):
        for rule_id, rule_cfg in rules.items():
            if isinstance(rule_cfg, dict):
                merged = dict(config["rules"].get(rule_id, {}))
                merged.update(rule_cfg)
                config["rules"][rule_id] = merged
    for key in ("imperative", "agent", "agent_attrs"):
        value = user.get(key)
        if isinstance(value, list):
            config[key] = [str(item) for item in value if item]
    return config


def _attr_map(attrs):
    return {name.lower(): (value or "") for name, value in attrs}


def _hidden_reason(attrs):
    style = attrs.get("style", "").lower()
    compact = re.sub(r"\s+", "", style)
    if "display:none" in compact:
        return "display:none"
    if "visibility:hidden" in compact:
        return "visibility:hidden"
    if "hidden" in attrs:
        return "hidden attribute"
    aria_hidden = attrs.get("aria-hidden", "").lower() == "true"
    if aria_hidden and (
        "clip:rect(0" in compact
        or "clip-path:inset(50" in compact
        or "opacity:0" in compact
    ):
        return "aria-hidden with clip/opacity"
    return None


class _HiddenParser(HTMLParser):
    def __init__(self, config):
        HTMLParser.__init__(self, convert_charrefs=True)
        self.config = config
        self.imperative = [re.compile(p) for p in config["imperative"]]
        self.agent = [re.compile(p) for p in config["agent"]]
        self.agent_attrs = [re.compile(p) for p in config["agent_attrs"]]
        self.stack = []
        self.region = None
        self.hits = []
        self.texts = []

    def _agent_hint(self, attrs):
        blob = " ".join(
            attrs.get(key, "")
            for key in ("data-testid", "id", "class", "role", "aria-label", "title")
        )
        return any(rx.search(blob) for rx in self.agent_attrs)

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        attr_map = _attr_map(attrs)
        if tag in VOID_TAGS:
            return
        reason = _hidden_reason(attr_map)
        opened = False
        if reason and self.region is None:
            self.region = {
                "reason": reason,
                "line": self.getpos()[0],
                "parts": [],
                "agent": False,
            }
            opened = True
        if self.region is not None and self._agent_hint(attr_map):
            self.region["agent"] = True
        self.stack.append({"tag": tag, "opened": opened})

    def handle_startendtag(self, tag, attrs):
        # Self-closing elements carry no text; a hidden one carries nothing.
        return

    def handle_data(self, data):
        if self.region is None:
            return
        if any(entry["tag"] in ALWAYS_SKIP_TAGS for entry in self.stack):
            return
        if data.strip():
            self.region["parts"].append(data)

    def handle_endtag(self, tag):
        tag = tag.lower()
        index = None
        for position in range(len(self.stack) - 1, -1, -1):
            if self.stack[position]["tag"] == tag:
                index = position
                break
        if index is None:
            return
        closed = self.stack[index:]
        del self.stack[index:]
        for entry in reversed(closed):
            if entry["opened"] and self.region is not None:
                self._flush()
                self.region = None

    def close(self):
        HTMLParser.close(self)
        if self.region is not None:
            self._flush()
            self.region = None

    def _flush(self):
        region = self.region
        text = re.sub(r"\s+", " ", " ".join(region["parts"])).strip()
        if text:
            self.texts.append(text)
        if len(text) < MIN_TEXT_CHARS:
            return
        if not any(rx.search(text) for rx in self.imperative):
            return
        agent_directed = region["agent"] or any(rx.search(text) for rx in self.agent)
        rule_id = "R_HIDDEN_AGENT" if agent_directed else "R_HIDDEN_IMPERATIVE"
        rule_cfg = self.config["rules"].get(rule_id, {})
        if not rule_cfg.get("enabled", True):
            return
        level = rule_cfg.get("level") or ("HIGH" if agent_directed else "MEDIUM")
        if agent_directed:
            detail = "hidden by %s with agent-directed imperative text" % region["reason"]
        else:
            detail = "hidden by %s with imperative text" % region["reason"]
        self.hits.append({
            "rule": rule_id,
            "level": level,
            "line": region["line"],
            "detail": detail,
        })


def scan_html_hidden(text, where=None, config=None):
    """Return findings as dicts: rule, level, line, detail. No matched text."""
    if not text:
        return []
    config = config or load_config()
    if not config.get("enabled", True):
        return []
    parser = _HiddenParser(config)
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        return parser.hits
    return parser.hits


def hidden_texts(text, config=None):
    """Hidden region texts, used to redact snippets from older rules.

    This is not a finding payload. Keep it out of reports and logs.
    """
    if not text:
        return []
    parser = _HiddenParser(config or load_config())
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        return parser.texts
    return parser.texts

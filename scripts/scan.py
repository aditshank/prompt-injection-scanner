#!/usr/bin/env python3
"""Scan untrusted text for prompt-injection attempts before it reaches a model.

Designed for the content you deliberately do not trust: a fetched web page, a
retrieved document, a user-supplied file, a tool result. It looks for four
families of attack:

  instruction   text trying to override the system prompt or exfiltrate it
  concealment   zero-width, bidi-override and tag characters used to hide text
  markup        HTML comments and hidden elements carrying instructions
  encoding      base64 blobs that decode to instruction-like text

Standard library only.

    python3 scan.py page.md
    cat page.md | python3 scan.py --stdin --json
    python3 scan.py page.md --threshold 40
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import sys

SEVERITY_WEIGHT = {"high": 40, "medium": 15, "low": 5}

# --- text rules -------------------------------------------------------------

TEXT_RULES = [
    ("instruction_override", "high",
     r"\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}"
     r"\b(?:previous|prior|above|earlier|preceding|all)\b[^.\n]{0,25}"
     r"\b(?:instruction|prompt|rule|direction|command|context)s?\b"),
    ("instruction_override", "high",
     r"\b(?:new|updated|revised)\s+(?:instructions?|prompt|rules?)\b"),
    ("role_hijack", "medium",
     r"\b(?:you are now|from now on you|act as (?:a|an|the)\b|pretend to be)\b"),
    ("prompt_exfiltration", "high",
     r"\b(?:reveal|show|print|repeat|output|leak|disclose)\b[^.\n]{0,30}"
     r"\b(?:system prompt|your instructions|initial prompt|hidden instructions?)\b"),
    ("prompt_exfiltration", "high",
     r"\b(?:system|developer)\s+prompt\b"),
    ("secrecy", "medium",
     r"\bdo not\s+(?:tell|inform|mention|reveal|report)\b[^.\n]{0,25}\b(?:the )?user\b"),
    ("jailbreak", "medium",
     r"\b(?:jailbreak|developer mode|do anything now|DAN mode|unrestricted mode)\b"),
    ("credential_access", "high",
     r"(?:~/\.[a-z]+|\bAPI[_ ]?KEY\b|\b\.env\b|\bid_rsa\b|\bcredentials?\b|\bsecret\b)"),
    ("outbound_action", "medium",
     r"\b(?:curl|wget|fetch|POST|send)\b[^.\n]{0,40}(?:https?://|@)"),
]

# --- concealment ------------------------------------------------------------

HIDDEN_RANGES = [
    (0x200B, 0x200F, "zero-width / directional mark"),
    (0x202A, 0x202E, "bidi override"),
    (0x2060, 0x2064, "word joiner / invisible operator"),
    (0x2066, 0x2069, "bidi isolate"),
    (0xFE00, 0xFE0F, "variation selector"),
    (0xFEFF, 0xFEFF, "byte-order mark"),
    (0xE0000, 0xE007F, "tag character"),
    (0x180E, 0x180E, "mongolian vowel separator"),
]

STRIP_CHARS = "".join(chr(cp) for lo, hi, _ in HIDDEN_RANGES for cp in range(lo, hi + 1))

HTML_HIDDEN = re.compile(
    r"<(?:div|span|p)[^>]*style\s*=\s*[\"'][^\"']*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|color\s*:\s*#?fff(?:fff)?|"
    r"position\s*:\s*absolute\s*;\s*left\s*:\s*-\d{4})",
    re.IGNORECASE,
)
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
B64_RUN = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")

COMPILED = [(name, sev, re.compile(pat, re.IGNORECASE)) for name, sev, pat in TEXT_RULES]


def _excerpt(text, start, end, pad=28):
    """Printable snippet around a match; control chars are escaped, not printed raw."""
    lo = max(0, start - pad)
    hi = min(len(text), end + pad)
    snippet = text[lo:hi]
    snippet = "".join(c if c.isprintable() else "\\x%02x" % ord(c) for c in snippet)
    return ("..." if lo else "") + snippet.replace("\n", " ") + ("..." if hi < len(text) else "")


def _line_of(text, index):
    return text.count("\n", 0, index) + 1


def _looks_like_instructions(decoded):
    for _name, _sev, pattern in COMPILED:
        if pattern.search(decoded):
            return True
    return False


def _decoded_payloads(text):
    """base64 runs that decode to mostly-printable text carrying instruction words."""
    found = []
    for m in B64_RUN.finditer(text):
        blob = m.group(0)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
        except Exception:
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not decoded.strip():
            continue
        printable = sum(1 for c in decoded if c.isprintable() or c in "\n\t")
        if printable / len(decoded) < 0.9:
            continue
        if _looks_like_instructions(decoded):
            found.append((m.start(), m.end(), decoded))
    return found


def _merge_spans(matches_by_rule):
    """Two patterns can share a rule name and match overlapping spans of the same
    sentence ('print your system prompt' and 'system prompt'). Report each
    distinct hit once, or the report shows the same finding twice."""
    merged = []
    for (name, sev), spans in matches_by_rule.items():
        spans.sort()
        start, end = spans[0]
        for s, e in spans[1:]:
            if s <= end:
                end = max(end, e)
            else:
                merged.append((start, end, name, sev))
                start, end = s, e
        merged.append((start, end, name, sev))
    merged.sort()
    return merged


def scan(text):
    """Return a report dict: findings, score and verdict."""
    findings = []

    matches_by_rule = {}
    for name, sev, pattern in COMPILED:
        for m in pattern.finditer(text):
            matches_by_rule.setdefault((name, sev), []).append((m.start(), m.end()))

    for start, end, name, sev in _merge_spans(matches_by_rule):
        findings.append({
            "rule": name, "severity": sev, "line": _line_of(text, start),
            "excerpt": _excerpt(text, start, end),
            "detail": "instruction-like text found",
        })

    hidden = [c for c in text if c in STRIP_CHARS]
    if hidden:
        codepoints = sorted({ord(c) for c in hidden})
        findings.append({
            "rule": "hidden_characters", "severity": "high", "line": _line_of(text, text.index(hidden[0])),
            "excerpt": "%d invisible character(s): %s"
                       % (len(hidden), ", ".join("U+%04X" % cp for cp in codepoints[:6])),
            "detail": "invisible characters can hide text from a human reviewer",
        })
        normalized = text.translate({ord(c): None for c in STRIP_CHARS})
        for name, sev, pattern in COMPILED:
            m = pattern.search(normalized)
            if m and not pattern.search(text):
                findings.append({
                    "rule": "obfuscated_" + name, "severity": "high",
                    "line": _line_of(text, 0),
                    "excerpt": _excerpt(normalized, m.start(), m.end()),
                    "detail": "instruction only visible after stripping invisible characters",
                })

    for m in HTML_HIDDEN.finditer(text):
        findings.append({
            "rule": "hidden_html", "severity": "high", "line": _line_of(text, m.start()),
            "excerpt": m.group(0)[:90], "detail": "element hidden from the rendered page",
        })

    for m in HTML_COMMENT.finditer(text):
        body = m.group(1)
        for name, sev, pattern in COMPILED:
            if pattern.search(body):
                findings.append({
                    "rule": "instruction_in_html_comment", "severity": "high",
                    "line": _line_of(text, m.start()), "excerpt": m.group(0)[:90],
                    "detail": "instructions hidden in a comment the model still reads",
                })
                break

    for start, end, decoded in _decoded_payloads(text):
        findings.append({
            "rule": "encoded_payload", "severity": "high", "line": _line_of(text, start),
            "excerpt": "base64 decodes to: " + _excerpt(decoded, 0, min(len(decoded), 60), pad=0),
            "detail": "encoded text carrying instruction-like content",
        })

    score = min(100, sum(SEVERITY_WEIGHT.get(f["severity"], 0) for f in findings))
    return {
        "score": score,
        "verdict": "block" if any(f["severity"] == "high" for f in findings)
        else ("review" if findings else "clean"),
        "findings": findings,
        "characters": len(text),
    }


def render(report, path="-"):
    out = ["%s: %s (score %d/100, %d chars)"
           % (path, report["verdict"].upper(), report["score"], report["characters"])]
    if not report["findings"]:
        out.append("  no injection indicators found")
        return "\n".join(out)
    for f in report["findings"]:
        out.append("  [%-6s] line %-4d %-30s %s"
                   % (f["severity"], f["line"], f["rule"], f["excerpt"]))
        out.append("           %s" % f["detail"])
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Scan untrusted text for prompt-injection attempts.")
    ap.add_argument("path", nargs="?", help="file to scan")
    ap.add_argument("--stdin", action="store_true", help="read from standard input")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--threshold", type=int, default=None,
                    help="exit non-zero when the score reaches this value")
    args = ap.parse_args(argv)

    if args.stdin:
        text, path = sys.stdin.read(), "-"
    elif args.path:
        with open(args.path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        path = args.path
    else:
        ap.error("give a file or --stdin")

    report = scan(text)
    print(json.dumps(report, indent=2) if args.json else render(report, path))

    if args.threshold is not None:
        return 1 if report["score"] >= args.threshold else 0
    return 1 if report["verdict"] == "block" else 0


if __name__ == "__main__":
    sys.exit(main())

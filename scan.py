#!/usr/bin/env python3
"""AmanDigital Check: flag leaked secrets and scam patterns in a repo.

Derived from AmanDigital (Indonesian digital-safety literacy): the same
patterns that mark a scam message to a user — asking for OTP/password,
seed phrases, suspicious APK/short links — should never ship in code,
docs, or copy. Runs on every pull request via Chainguard Checks.
Exit 1 if any finding, 0 if clean. No network, no dependencies.
"""
import re, sys, pathlib

RULES = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("seed-phrase-ask", re.compile(r"(?i)(enter|send|share|input).{0,30}(seed phrase|mnemonic|recovery phrase)")),
    ("otp-ask", re.compile(r"(?i)(send|share|give|enter).{0,30}\b(otp|one[- ]time (?:code|password)|verification code)\b")),
    ("password-ask", re.compile(r"(?i)(send|share|tell us).{0,30}\b(password|kata sandi)\b")),
    ("apk-link", re.compile(r"https?://\S+\.apk\b", re.I)),
    ("short-link", re.compile(r"https?://(bit\.ly|tinyurl\.com|t\.co|rb\.gy|cutt\.ly)/\S+", re.I)),
    ("aws-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("generic-secret", re.compile(r"(?i)\b(api[_-]?key|secret|token)\s*=\s*['\"][A-Za-z0-9_\-]{20,}['\"]")),
    ("guaranteed-profit", re.compile(r"(?i)(guaranteed|pasti|dijamin).{0,30}(profit|untung|cuan|return)")),
]
SKIP_DIRS = {".git", "node_modules", "__pycache__"}
SKIP_FILES = {"scan.py"}  # this file contains the patterns themselves
TEXT_EXT = {".py",".js",".ts",".md",".txt",".html",".json",".yaml",".yml",".sh",".env",""}

def scan(root):
    findings = []
    for p in sorted(pathlib.Path(root).rglob("*")):
        if not p.is_file() or any(d in p.parts for d in SKIP_DIRS):
            continue
        if p.name in SKIP_FILES or p.suffix.lower() not in TEXT_EXT:
            continue
        if "tests" in p.parts or "examples" in p.parts:
            continue
        try:
            text = p.read_text(errors="ignore")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            for name, rx in RULES:
                if rx.search(line):
                    findings.append(f"{p}:{i}: [{name}] {line.strip()[:120]}")
    return findings

if __name__ == "__main__":
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    found = scan(root)
    if found:
        print("AmanDigital Check FAILED — fix before merge:")
        print("\n".join(found))
        sys.exit(1)
    print("AmanDigital Check passed: no leaked secrets or scam patterns.")

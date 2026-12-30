# AmanDigital Check

A Chainguard Check that runs on every pull request and flags leaked
secrets and scam patterns before they merge: private keys, requests for
OTP/password/seed phrase, direct APK download links, URL shorteners,
hardcoded API keys, and profit-guarantee claims.

Derived from AmanDigital, an Indonesian digital-safety literacy tool:
patterns that mark a scam message to a user should never ship in code,
docs, or marketing copy.

## Use it
Copy `.chainguard/ci.yaml` and `scan.py` into your repo. Chainguard
Checks runs `python3 scan.py .` on each pull request; a finding fails
the check with file and line.

## Run locally
    python3 scan.py .
    python3 tests/test_scan.py

No network, no dependencies, Python 3 standard library only.
MIT licence.

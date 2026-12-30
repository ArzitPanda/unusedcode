#!/usr/bin/env python3
"""
PII / secrets detector for source code.

Detects sensitive data that should NOT live in code:
  * Aadhaar (Indian 12-digit UID, with Verhoeff validation)
  * PAN (Indian Permanent Account Number)
  * Mobile numbers (Indian +91 and international forms)
  * Credit/debit cards (Luhn-validated, or Visa/MasterCard/Amex/Discover patterns)
  * Email addresses
  * Generic secrets: API keys, passwords, tokens, private keys
  * Social security numbers (US SSN)
  * Bank account numbers (IFSC + account)

All patterns are conservative and report the *match text* (masked where
possible), the file, line, column, a category and a confidence. Nothing here
attempts to modify files; it only reports candidates for review.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from math import log2
from pathlib import Path
from typing import Any, Iterable


# --------------------------------------------------------------------------- #
# Finding model
# --------------------------------------------------------------------------- #
@dataclass
class PiiFinding:
    category: str
    evidence: str          # evidence text (masked or full, per scan option)
    file: str
    line: int
    column: int
    confidence: str = "High"
    severity: str = "Medium"
    remediation: str = "Remove from source; rotate the credential and store it in a secrets manager or environment variable."
    details: str = ""
    raw: str = ""          # always the full, unmasked value (for the unmask toggle)


# --------------------------------------------------------------------------- #
# Validators
# --------------------------------------------------------------------------- #
def _verhoeff_check(num: str) -> bool:
    """Validate an Aadhaar number using the Verhoeff checksum algorithm."""
    num = num.replace(" ", "")
    if len(num) != 12 or not num.isdigit():
        return False

    d = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
        [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
        [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
        [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
        [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
        [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    ]
    p = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
        [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
        [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
        [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
        [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
        [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
        [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
    ]
    inv = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]

    c = 0
    for i, ch in enumerate(reversed(num)):
        c = d[c][p[i % 8][int(ch)]]
    return c == 0


def _luhn_check(num: str) -> bool:
    """Luhn checksum validation for card / account numbers."""
    num = num.replace(" ", "").replace("-", "")
    if len(num) < 13 or not num.isdigit():
        return False
    total = 0
    alt = False
    for ch in reversed(num):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


# --------------------------------------------------------------------------- #
# Regex patterns (compiled with flags)
# --------------------------------------------------------------------------- #
_EMAIL_RE = re.compile(
    r"(?<![a-zA-Z0-9._%+-])"
    r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"
)

# Indian PAN: 5 letters + 4 digits + 1 letter (e.g. ABCDE1234F)
_PAN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Za-z0-9])")

# Aadhaar: 12 digits, often grouped as 4-4-4
_AADHAAR_RE = re.compile(r"(?<![0-9])([0-9][0-9\s-]{10,19}[0-9])(?![0-9])")

# Indian mobile: +91 / 91 / 0 followed by 10 digits
_IN_MOBILE_RE = re.compile(
    r"(?<![0-9])(?:\+?91[\s-]?|0)?[6-9][0-9]{9}(?![0-9])"
)

# US SSN: XXX-XX-XXXX or 9 digits (with word boundaries)
_SSN_RE = re.compile(r"(?<![0-9])([0-9]{3}-[0-9]{2}-[0-9]{4})(?![0-9])")

# IFSC code: 4 letters + 0 + 6 alphanumerics (Indian bank branch)
_IFSC_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Za-z0-9])")

# Card number: 13-19 digits, with optional spaces/dashes (groups of 4)
_CARD_RE = re.compile(
    r"(?<![0-9])(?:\d[ -]?){13,19}(?![0-9])"
)

# Card brands to refine confidence/validation
_CARD_BRAND_RE = {
    "VISA": re.compile(r"^4[0-9]{12}(?:[0-9]{3})?$"),
    "MASTERCARD": re.compile(r"^(?:5[1-5][0-9]{14}|2(?:2[2-9]|[3-6][0-9]|7[01]|720)[0-9]{12})$"),
    "AMEX": re.compile(r"^3[47][0-9]{13}$"),
    "DISCOVER": re.compile(r"^6(?:011|5[0-9]{2})[0-9]{12}$"),
}


def _card_brand(num: str) -> str | None:
    clean = num.replace(" ", "").replace("-", "")
    for brand, rx in _CARD_BRAND_RE.items():
        if rx.match(clean):
            return brand
    return None


# Generic secrets: assignments of the form KEY = value in many languages
_SECRET_KEY_RE = re.compile(
    r"(?i)\b("
    r"api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret|"
    r"private[_-]?key|aes[_-]?key|app[_-]?secret|auth[_-]?token|"
    r"bearer[_-]?token|access[_-]?token|refresh[_-]?token|"
    r"password|passwd|pwd|db[_-]?password|database[_-]?password"
    r")\b\s*(?::=|=>|=|:)\s*['\"]?([^'\"\s,;}]+)"
)

_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey)\b"
    r"\s*(?::=|=>|=|:)\s*(['\"])([^'\"]{4,})\2"
)

# Common private-key / PEM headers
_PEM_RE = re.compile(r"-----BEGIN (RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----")

# --- Cloud / service credentials ---
# AWS Access Key ID (AKIA / ASIA prefixes)
_AWS_ACCESS_KEY_RE = re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])")

# AWS Secret Access Key: 40-char base64-ish, only when a secret-ish context
# keyword precedes it (conservative).
_AWS_SECRET_KEY_RE = re.compile(
    r"(?i)(?:aws[_-]?secret|secret[_-]?access[_-]?key|aws[_-]?access[_-]?key|secret)"
    r"[^\w'\"=]{0,20}['\"]?([A-Za-z0-9/+=]{40})['\"]?"
)

# Google API Key
_GOOGLE_API_KEY_RE = re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z\-_]{35}(?![A-Za-z0-9])")

# Google OAuth client ID
_GOOGLE_OAUTH_RE = re.compile(
    r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com"
)

# GitHub tokens (fine-grained + OAuth + user + server + refresh)
_GITHUB_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])gh[pousr]_[0-9A-Za-z]{36,}(?![A-Za-z0-9])"
)

# Slack tokens
_SLACK_TOKEN_RE = re.compile(
    r"xox[baprs]-[0-9A-Za-z-]{10,}"
)

# Stripe keys
_STRIPE_KEY_RE = re.compile(
    r"(?i)\b(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b"
)

# JWT: header.payload.signature with base64url `eyJ` header
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_\-.])"
    r"eyJ[A-Za-z0-9_-]{1,}\.[A-Za-z0-9_-]{1,}\.[A-Za-z0-9_-]{1,}"
    r"(?![A-Za-z0-9_\-.])"
)

# IBAN: two letters + two digits + 10-30 alphanumeric (no checksum validation)
_IBAN_RE = re.compile(r"(?<![A-Z0-9])[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}(?![A-Z0-9])")

# Public IPv4 address
_IPV4_RE = re.compile(r"(?<![\d.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\d.])")

# Secret-ish variable names for the entropy-based detector.
_SECRET_NAME_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|"
    r"access[_-]?key|client[_-]?secret|auth[_-]?token|private[_-]?key|"
    r"credential|key)\b"
)

# High-entropy string literal: 32+ chars of base64/alnum assigned to a
# secret-ish variable. Captured as one group for entropy computation.
_HIGH_ENTROPY_ASSIGN_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|"
    r"access[_-]?key|client[_-]?secret|auth[_-]?token|private[_-]?key|"
    r"credential|key)\b"
    r"\s*(?::=|=>|=|:)\s*['\"]([A-Za-z0-9+/=_-]{32,})['\"]"
)


# --------------------------------------------------------------------------- #
# Severity / remediation mapping
# --------------------------------------------------------------------------- #
_SEVERITY_MAP: dict[str, str] = {
    # Critical
    "Private Key": "Critical",
    "AWS Access Key": "Critical",
    "AWS Secret Key": "Critical",
    "Google API Key": "Critical",
    "Stripe Key": "Critical",
    "Card Number": "Critical",
    "Aadhaar": "Critical",
    "PAN": "Critical",
    # High
    "Secret": "High",
    "GitHub Token": "High",
    "Slack Token": "High",
    "SSN": "High",
    "Google OAuth Client ID": "High",
    "JWT": "High",
    # Medium
    "Email": "Medium",
    "Mobile": "Medium",
    "Bank IFSC": "Medium",
    "IBAN": "Medium",
    "IP Address": "Medium",
    # Low
    "High-Entropy String": "Low",
}

_REMEDIATION_MAP: dict[str, str] = {
    "Private Key": "Remove the private key immediately; it is compromised if ever committed. Rotate and store in a secrets manager / HSM.",
    "AWS Access Key": "Revoke and rotate the AWS access key; move credentials to a secrets manager or IAM roles.",
    "AWS Secret Key": "Revoke and rotate the AWS secret key; move credentials to a secrets manager or IAM roles.",
    "Google API Key": "Rotate the Google API key and restrict it by referrer/IP; store via a secrets manager or environment variable.",
    "Google OAuth Client ID": "This is public by design, but confirm no client secret is alongside it; keep secrets out of source.",
    "GitHub Token": "Revoke and rotate the GitHub token; store it in a secrets manager or environment variable.",
    "Slack Token": "Revoke and rotate the Slack token; store it in a secrets manager or environment variable.",
    "Stripe Key": "Roll the Stripe API key (especially live keys); use environment variables or a secrets manager.",
    "JWT": "A token in source may leak sessions/signing material; rotate signing keys and remove the token.",
    "Card Number": "Remove card data from source and tokenize/PII-redact per PCI-DSS.",
    "Aadhaar": "Remove the Aadhaar number; store only a masked/encrypted reference, per data-protection law.",
    "PAN": "Remove the PAN from source and use encryption/tokenization at rest.",
    "SSN": "Remove the SSN from source and redact/mask in logs and code.",
    "IBAN": "Remove the IBAN from source; store encrypted or via a secure vault.",
    "Secret": "Remove from source; rotate and use a secrets manager / environment variable.",
    "Email": "Remove personal email from source or replace with a config placeholder.",
    "Mobile": "Remove personal phone number from source or replace with a config placeholder.",
    "Bank IFSC": "Remove the bank identifier from source or move to configuration.",
    "IP Address": "Review hard-coded IP; prefer a hostname/config value.",
    "High-Entropy String": "Review the high-entropy value; if a real secret, rotate and move to a secrets manager.",
}

_DEFAULT_REMEDIATION = "Remove from source; rotate and use a secrets manager / environment variable."


def _severity_for(category: str) -> str:
    return _SEVERITY_MAP.get(category, "Medium")


def _remediation_for(category: str) -> str:
    return _REMEDIATION_MAP.get(category, _DEFAULT_REMEDIATION)


# --------------------------------------------------------------------------- #
# Masking
# --------------------------------------------------------------------------- #
def mask_value(value: str, keep: int = 4) -> str:
    """Mask a secret, keeping the last `keep` characters visible."""
    value = value.strip()
    if len(value) <= keep:
        return "*" * len(value)
    return "*" * (len(value) - keep) + value[-keep:]


# --------------------------------------------------------------------------- #
# Main detection
# --------------------------------------------------------------------------- #
def _line_col(text: str, index: int) -> tuple[int, int]:
    line = text.count("\n", 0, index) + 1
    last_nl = text.rfind("\n", 0, index)
    col = index - last_nl
    return line, col


def _shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum(
        (c / length) * log2(c / length) for c in counts.values()
    )


def detect_pii(source: str, relpath: str, mask: bool = True) -> list[PiiFinding]:
    """Scan a single file's source text for PII/secrets.

    If `mask` is True, `evidence` is masked (last 4 chars visible) and the full
    value is preserved in `raw`. If False, `evidence` holds the full value.
    """
    findings: list[PiiFinding] = []

    def add(category: str, evidence: str, start: int, end: int,
            confidence: str = "High", details: str = "") -> None:
        line, col = _line_col(source, start)
        findings.append(PiiFinding(
            category=category,
            evidence=mask_value(evidence) if mask else evidence,
            file=relpath,
            line=line,
            column=col,
            confidence=confidence,
            severity=_severity_for(category),
            remediation=_remediation_for(category),
            details=details,
            raw=evidence,
        ))

    # --- Aadhaar ---
    for m in _AADHAAR_RE.finditer(source):
        digits = re.sub(r"\D", "", m.group(1))
        if len(digits) == 12 and _verhoeff_check(digits):
            add("Aadhaar", digits, m.start(1), m.end(1),
                details="Valid Verhoeff checksum")

    # --- PAN ---
    for m in _PAN_RE.finditer(source):
        add("PAN", m.group(0), m.start(), m.end())

    # --- IFSC / bank ---
    for m in _IFSC_RE.finditer(source):
        add("Bank IFSC", m.group(0), m.start(), m.end(), confidence="Medium")

    # --- Cards ---
    for m in _CARD_RE.finditer(source):
        candidate = m.group(0)
        digits = re.sub(r"\D", "", candidate)
        brand = _card_brand(digits)
        luhn_ok = _luhn_check(digits)
        if brand or (luhn_ok and 13 <= len(digits) <= 19):
            add("Card Number", digits, m.start(), m.end(),
                details=f"{brand or 'Unknown'} brand" + (" (Luhn valid)" if luhn_ok else ""))

    # --- Email ---
    for m in _EMAIL_RE.finditer(source):
        add("Email", m.group(0), m.start(), m.end(), confidence="Medium")

    # --- Indian mobile ---
    for m in _IN_MOBILE_RE.finditer(source):
        add("Mobile", m.group(0), m.start(), m.end(), confidence="Medium",
            details="Possible Indian mobile number")

    # --- US SSN ---
    for m in _SSN_RE.finditer(source):
        add("SSN", m.group(0), m.start(), m.end())

    # --- Generic secrets (KEY = value) ---
    for m in _SECRET_KEY_RE.finditer(source):
        key_part, value = m.group(1), m.group(2)
        add("Secret", value, m.start(2), m.end(2), confidence="High",
            details=f"'{key_part}' assignment")

    # --- PEM private keys ---
    for m in _PEM_RE.finditer(source):
        add("Private Key", m.group(0), m.start(), m.end(),
            details="PEM private key header")

    # --- AWS Access Key ID ---
    for m in _AWS_ACCESS_KEY_RE.finditer(source):
        add("AWS Access Key", m.group(0), m.start(), m.end(),
            details="AWS access key ID (AKIA/ASIA prefix)")

    # --- AWS Secret Access Key ---
    for m in _AWS_SECRET_KEY_RE.finditer(source):
        value = m.group(1)
        add("AWS Secret Key", value, m.start(1), m.end(1),
            details="40-char AWS secret access key")

    # --- Google API Key ---
    for m in _GOOGLE_API_KEY_RE.finditer(source):
        add("Google API Key", m.group(0), m.start(), m.end(),
            details="Google API key (AIza prefix)")

    # --- Google OAuth Client ID ---
    for m in _GOOGLE_OAUTH_RE.finditer(source):
        add("Google OAuth Client ID", m.group(0), m.start(), m.end(),
            confidence="Medium",
            details="Google OAuth client ID")

    # --- GitHub tokens ---
    for m in _GITHUB_TOKEN_RE.finditer(source):
        add("GitHub Token", m.group(0), m.start(), m.end(),
            details=f"GitHub token ({m.group(0)[:3]} prefix)")

    # --- Slack tokens ---
    for m in _SLACK_TOKEN_RE.finditer(source):
        add("Slack Token", m.group(0), m.start(), m.end(),
            details="Slack API token")

    # --- Stripe keys ---
    for m in _STRIPE_KEY_RE.finditer(source):
        is_test = "_test_" in m.group(0)
        add("Stripe Key", m.group(0), m.start(), m.end(),
            confidence="High",
            details="Stripe test/live API key" + (" (test)" if is_test else " (live)"))

    # --- JWT ---
    for m in _JWT_RE.finditer(source):
        add("JWT", m.group(0), m.start(), m.end(), confidence="High",
            details="JSON Web Token (base64url segments)")

    # --- IBAN ---
    for m in _IBAN_RE.finditer(source):
        add("IBAN", m.group(0), m.start(), m.end(), confidence="Medium",
            details="International Bank Account Number")

    # --- Public IPv4 address ---
    for m in _IPV4_RE.finditer(source):
        # Skip loopback/private/link-local ranges to reduce noise.
        octets = [int(o) for o in m.group(0).split(".") if o.isdigit() and int(o) <= 255]
        if len(octets) != 4:
            continue
        a, b = octets[0], octets[1]
        if a == 0 or a == 10 or a == 127 or a >= 224:
            continue
        if a == 172 and 16 <= b <= 31:
            continue
        if a == 192 and b == 168:
            continue
        if a == 169 and b == 254:
            continue
        add("IP Address", m.group(0), m.start(), m.end(), confidence="Low",
            details="Hard-coded public IPv4 address")

    # --- Generic high-entropy string (entropy-based) ---
    for m in _HIGH_ENTROPY_ASSIGN_RE.finditer(source):
        value = m.group(2)
        # Require some character-class diversity: at least one upper, lower, digit.
        has_upper = any(ch.isupper() for ch in value)
        has_lower = any(ch.islower() for ch in value)
        has_digit = any(ch.isdigit() for ch in value)
        if not (has_upper and has_lower and has_digit):
            continue
        if _shannon_entropy(value) > 3.5:
            add("High-Entropy String", value, m.start(2), m.end(2),
                confidence="Low",
                details="High-entropy literal (32+ chars) assigned to a secret-like name")

    # Deduplicate by (category, file, line) and sort by location.
    seen: set[tuple] = set()
    unique: list[PiiFinding] = []
    for f in findings:
        key = (f.category, f.file, f.line, f.column)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    unique.sort(key=lambda f: (f.file, f.line, f.column))
    return unique


def scan_directory(root_dir: Path, include_tests: bool = False,
                   mask: bool = True, progress=None,
                   cancel_check=None) -> list[PiiFinding]:
    """Scan every text-ish file under `root_dir` for PII/secrets.

    `progress` is an optional `progress(message, done, total)` callback used by
    the GUI for live logging / ETA. `cancel_check` is an optional zero-arg
    callable that raises when the user aborts the scan.
    """
    from code_scanner import SKIP_DIRS, SKIP_FILENAMES, TEST_DIRS, TEXT_SUFFIXES

    # Pre-collect files so we can report progress accurately.
    files: list[Path] = []
    for path in root_dir.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.name in SKIP_FILENAMES:
            continue
        if not include_tests and any(part.lower() in TEST_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        files.append(path)
    files.sort()

    all_findings: list[PiiFinding] = []
    total = len(files)
    for idx, path in enumerate(files, start=1):
        if cancel_check is not None:
            cancel_check()
        relpath = str(path.relative_to(root_dir))
        if progress is not None:
            progress(f"Scanning for secrets: {relpath}", idx, total)
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        all_findings.extend(detect_pii(source, relpath, mask=mask))
    return all_findings


if __name__ == "__main__":
    import sys
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    for f in scan_directory(root):
        print(f"[{f.severity}/{f.confidence}] {f.category}: {f.evidence} -> {f.file}:{f.line}")
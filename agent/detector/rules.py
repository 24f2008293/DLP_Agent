"""Detection rules: regex + extra validation + redaction (plan Step 6).

The detector is a pure function: text in, redacted matches out. Full values
never leave this module; only a count and one redacted sample do.

Rules cover the plan's core identifiers (card, Aadhaar, PAN) plus data a GST /
audit / CA firm typically holds on laptops: client GSTINs, TANs, CINs, bank
account and IFSC details, Udyam numbers, director KYC (passport, voter ID),
saved portal passwords, and confidential financial documents.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable

from .checksums import GST_STATE_CODES, gstin_valid, luhn_valid, verhoeff_valid

# Digit boundaries that also reject "1234 5678" style runs continuing a longer number
_ND_BEFORE = r"(?<!\d)(?<!\d[ -])"
_ND_AFTER = r"(?!\d)(?![ -]\d)"
_PAN_HOLDER_TYPES = "PCHFATBLJG"


@dataclass(frozen=True)
class Rule:
    name: str
    description: str
    pattern: re.Pattern
    severity: str = "critical"              # default; policy.yaml can override
    validate: Callable[[str], bool] = lambda v: True
    redact: Callable[[str], str] = lambda v: _mask_middle(v, 2, 2)
    group: int = 0                           # regex group that holds the value
    alt: tuple = ()                          # extra (pattern, group) pairs for the same rule
    enabled_by_default: bool = True
    category: str = "personal"


@dataclass
class Match:
    rule: str
    count: int
    redacted_sample: str
    severity: str
    category: str
    samples: list[str] = field(default_factory=list)   # up to 3 redacted samples
    obfuscated: int = 0                                  # how many were hidden (invisible chars / odd separators)


# --- redaction helpers -------------------------------------------------------

def _mask_middle(v: str, keep_start: int, keep_end: int, mask: str = "X") -> str:
    if len(v) <= keep_start + keep_end:
        return mask * len(v)
    return v[:keep_start] + mask * (len(v) - keep_start - keep_end) + v[-keep_end:]


def _digits(v: str) -> str:
    return re.sub(r"\D", "", v)


def _redact_card(v: str) -> str:
    d = _digits(v)
    middle = "XXXX-" * ((len(d) - 8 + 3) // 4)
    return f"{d[:4]}-{middle}{d[-4:]}"


def _redact_aadhaar(v: str) -> str:            # UIDAI masking style: last 4 only
    return "XXXX XXXX " + _digits(v)[-4:]


def _redact_last4(v: str) -> str:
    d = _digits(v)
    return "X" * (len(d) - 4) + d[-4:]


def _redact_password(v: str) -> str:
    key = re.split(r"\s*[:=]\s*", v, maxsplit=1)[0]
    return f"{key}=********"


# --- validators --------------------------------------------------------------

def _card_ok(v: str) -> bool:
    d = _digits(v)
    return 13 <= len(d) <= 19 and len(set(d)) > 1 and luhn_valid(d)


def _aadhaar_ok(v: str) -> bool:
    d = _digits(v)
    return len(d) == 12 and len(set(d)) > 2 and verhoeff_valid(d)


def _udyam_ok(v: str) -> bool:
    return v.split("-")[1] in GST_STATE_CODES_ALPHA


# Udyam uses 2-letter state abbreviations
GST_STATE_CODES_ALPHA = {
    "AN", "AP", "AR", "AS", "BR", "CH", "CG", "DD", "DH", "DL", "DN", "GA", "GJ", "HP", "HR",
    "JH", "JK", "KA", "KL", "LA", "LD", "MH", "ML", "MN", "MP", "MZ", "NL", "OD", "OR", "PB",
    "PY", "RJ", "SK", "TG", "TN", "TR", "TS", "UK", "UP", "WB",
}


RULES: dict[str, Rule] = {r.name: r for r in [
    # ---- plan's core rules ---------------------------------------------------
    Rule("credit_card_number", "Credit/debit card number (Luhn checked)",
         re.compile(_ND_BEFORE + r"(?:\d[ -]?){12,18}\d" + _ND_AFTER),
         validate=_card_ok, redact=_redact_card, category="financial"),
    # Written as 1234 5678 9012 anywhere; as 12 plain digits only next to an
    # "Aadhaar"/"UID" label (about 1 in 10 random 12-digit numbers pass Verhoeff).
    Rule("aadhaar_number", "Aadhaar number (Verhoeff checked)",
         re.compile(_ND_BEFORE + r"[2-9]\d{3}[ -]\d{4}[ -]\d{4}" + _ND_AFTER),
         validate=_aadhaar_ok, redact=_redact_aadhaar,
         alt=((re.compile(r"(?i)\b(?:aadha?ar|uid(?:ai)?)\b[^\d\n]{0,30}(?<!\d)([2-9]\d{11})(?!\d)"), 1),)),
    Rule("pan_number", "Income-tax PAN (holder type checked)",
         re.compile(r"\b[A-Z]{3}[" + _PAN_HOLDER_TYPES + r"][A-Z]\d{4}[A-Z]\b"),
         redact=lambda v: _mask_middle(v, 3, 1), category="tax"),

    # ---- GST / tax / company identifiers -------------------------------------
    Rule("gstin", "GST registration number (state code + mod-36 checksum)",
         re.compile(r"\b\d{2}[A-Z]{3}[" + _PAN_HOLDER_TYPES + r"][A-Z]\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b"),
         severity="warning", validate=gstin_valid,
         redact=lambda v: _mask_middle(v, 2, 3), category="tax"),
    Rule("tan_number", "Tax deduction account number (TAN)",
         re.compile(r"\b[A-Z]{4}\d{5}[A-Z]\b"),
         severity="warning", redact=lambda v: _mask_middle(v, 4, 1), category="tax"),
    Rule("cin_number", "Corporate Identity Number (CIN)",
         re.compile(r"\b[LU]\d{5}[A-Z]{2}(?:19|20)\d{2}(?:PLC|PTC|GOI|SGC|FLC|FTC|GAP|GAT|NPL|ULL|ULT|OPC)\d{6}\b"),
         severity="info", redact=lambda v: _mask_middle(v, 6, 3), category="company"),
    Rule("udyam_number", "Udyam (MSME) registration number",
         re.compile(r"\bUDYAM-[A-Z]{2}-\d{2}-\d{7}\b"),
         severity="info", validate=_udyam_ok, redact=lambda v: _mask_middle(v, 9, 3), category="company"),
    Rule("ifsc_code", "Bank IFSC code",
         re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"),
         severity="info", redact=lambda v: v[:4] + "0XXXXXX", category="financial"),
    Rule("bank_account_number", "Bank account number (next to an 'A/c' / 'account no' label)",
         re.compile(r"(?i)\b(?:a/c|acct|account)\s*(?:no\.?|number|num|#)?\s*[:.\-]?\s*(\d{9,18})(?!\d)"),
         group=1, redact=_redact_last4, category="financial"),

    # ---- director / partner KYC ----------------------------------------------
    Rule("passport_number", "Indian passport number (next to a 'passport' label)",
         re.compile(r"(?i)passport\s*(?:no\.?|number|#)?\s*[:.\-]?\s*([A-Z][1-9]\d{5}[1-9])\b"),
         group=1, redact=lambda v: _mask_middle(v, 1, 2)),
    Rule("voter_id", "Voter ID (EPIC) number",
         re.compile(r"\b[A-Z]{3}\d{7}\b"),
         severity="warning", redact=lambda v: _mask_middle(v, 3, 2)),

    # ---- secrets -------------------------------------------------------------
    Rule("saved_password", "Password written in a file (e.g. GST / income-tax portal logins)",
         re.compile(r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*\S{4,}"),
         redact=_redact_password, category="credential"),
    Rule("private_key", "Private key (PEM)",
         re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
         redact=lambda v: "-----BEGIN PRIVATE KEY-----", category="credential"),

    # ---- confidential financial documents ------------------------------------
    Rule("financial_document", "Confidential financial / audit document markers",
         re.compile(r"(?i)\b(?:GSTR-?(?:1|2A|2B|3B|9C?)|Form\s*26AS|Form\s*3CD|Tax\s+Audit\s+Report|"
                    r"Balance\s+Sheet|Profit\s+(?:and|&)\s+Loss|Trial\s+Balance|"
                    r"Statutory\s+Audit|Strictly\s+Confidential)\b"),
         severity="warning", redact=lambda v: v, category="document"),

    # ---- plan Tier 3 (off by default, enable in policy.yaml) ------------------
    Rule("email_address", "Email address",
         re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
         severity="info", redact=lambda v: v[0] + "***@" + v.split("@")[1],
         enabled_by_default=False),
    Rule("phone_india", "Indian mobile number",
         re.compile(r"(?<![\d+])(?:\+91[ -]?|0)?[6-9]\d{9}(?!\d)"),
         severity="info", redact=lambda v: "XXXXXX" + _digits(v)[-4:], enabled_by_default=False),
]}

DEFAULT_ENABLED = [r.name for r in RULES.values() if r.enabled_by_default]

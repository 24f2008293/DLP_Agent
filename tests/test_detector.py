"""Step 6: detector, including false-positive tests."""

import pytest

from agent.detector import DEFAULT_ENABLED, RULES, detect
from agent.detector.checksums import (gstin_check_char, gstin_valid, luhn_valid,
                                      verhoeff_check_digit, verhoeff_valid)


def found(text, rule=None):
    ms = {m.rule: m for m in detect(text, [rule] if rule else None)}
    return ms.get(rule) if rule else ms


def aadhaar(base11="23456789012"):
    return base11 + verhoeff_check_digit(base11)


# ---- checksums -------------------------------------------------------------

def test_luhn():
    assert luhn_valid("4111111111111111") and luhn_valid("5500000000000004")
    assert not luhn_valid("4111111111111112")


def test_verhoeff_standard_vector_and_generator():
    assert verhoeff_valid("2363")
    a = aadhaar()
    assert verhoeff_valid(a)
    assert not verhoeff_valid(a[:-1] + str((int(a[-1]) + 1) % 10))


def test_gstin_checksum_known_samples():
    assert gstin_valid("27AAPFU0939F1ZV") and gstin_valid("29AAGCB7383J1Z4")
    assert not gstin_valid("27AAPFU0939F1ZX")          # wrong check char
    assert not gstin_valid("45AAPFU0939F1Z" + gstin_check_char("45AAPFU0939F1Z"))  # no state 45


# ---- core rules --------------------------------------------------------------

@pytest.mark.parametrize("text", ["4111 1111 1111 1111", "4111-1111-1111-1111", "4111111111111111"])
def test_card_spacing_variants(text):
    m = found(f"card {text} end", "credit_card_number")
    assert m and m.redacted_sample == "4111-XXXX-XXXX-1111"


def test_card_false_positives():
    assert not found("4111111111111112", "credit_card_number")          # fails Luhn
    assert not found("0000000000000000", "credit_card_number")          # all same digit
    assert not found("id 98765411111111111111999", "credit_card_number")  # inside longer number


def test_aadhaar():
    a = aadhaar()
    spaced = f"{a[:4]} {a[4:8]} {a[8:]}"
    m = found(f"Aadhaar: {spaced}", "aadhaar_number")
    assert m and m.redacted_sample == f"XXXX XXXX {a[-4:]}"
    assert found(f"Aadhaar No: {a}", "aadhaar_number")          # plain digits need a label
    assert not found(f"invoice {a}", "aadhaar_number")


def test_aadhaar_false_positives():
    a = aadhaar()
    bad = a[:-1] + str((int(a[-1]) + 1) % 10)
    assert not found(bad, "aadhaar_number")                          # fails Verhoeff
    assert not found("1" + a[1:], "aadhaar_number")                  # starts with 1
    assert not found(f"99{a}77", "aadhaar_number")                   # inside longer number
    assert not found(f"4111 {a[:4]} {a[4:8]} {a[8:]}", "aadhaar_number")  # tail of a longer run


def test_pan():
    assert found("PAN ABCPE1234F", "pan_number").redacted_sample == "ABCXXXXXXF"
    assert not found("ABCXE1234F", "pan_number")       # X is not a holder type
    assert not found("ABCPE12345F", "pan_number")


# ---- GST / audit rules --------------------------------------------------------

def test_gstin_found_and_pan_inside_not_double_counted():
    ms = found("Supplier GSTIN: 27AAPFU0939F1ZV")
    assert ms["gstin"].redacted_sample == "27XXXXXXXXXX1ZV"
    assert "pan_number" not in ms                      # PAN inside a GSTIN is not a separate hit


def test_gstin_bulk_becomes_critical():
    gstins = ["27AAPFU0939F1ZV", "29AAGCB7383J1Z4"]
    text = " ".join(gstins)
    assert detect(text, ["gstin"])[0].severity == "warning"
    assert detect(text, ["gstin"], bulk_thresholds={"gstin": 2})[0].severity == "critical"


def test_tax_and_company_identifiers():
    ms = found("TAN MUMA12345B CIN L17110MH1973PLC019786 UDYAM-MH-26-0012345 IFSC SBIN0001234")
    assert {"tan_number", "cin_number", "udyam_number", "ifsc_code"} <= ms.keys()
    assert not found("UDYAM-ZZ-26-0012345", "udyam_number")    # unknown state


def test_bank_account_needs_label():
    assert found("A/c No: 123456789012", "bank_account_number").redacted_sample == "XXXXXXXX9012"
    assert found("Account Number - 50100234567890", "bank_account_number")
    assert not found("invoice 123456789012", "bank_account_number")


def test_kyc_and_secrets():
    ms = found("Passport No: J8369854 voter ABC1234567 GST portal password: Abc@1234\n"
               "-----BEGIN RSA PRIVATE KEY-----")
    assert ms["passport_number"].redacted_sample == "JXXXXX54"
    assert ms["saved_password"].redacted_sample == "password=********"
    assert {"voter_id", "private_key"} <= ms.keys()


def test_financial_document_markers():
    m = found("Form GSTR-3B for Oct; Tax Audit Report Form 3CD", "financial_document")
    assert m and m.count == 3


def test_tier3_rules_off_by_default():
    assert "email_address" not in DEFAULT_ENABLED and "phone_india" not in DEFAULT_ENABLED
    assert not found("mail a@b.com call 9876543210").get("email_address")
    assert detect("call +91 9876543210", ["phone_india"])[0].redacted_sample == "XXXXXX3210"


# ---- redaction safety ----------------------------------------------------------

def test_no_full_value_ever_in_output():
    a = aadhaar()
    values = ["4111111111111111", a, "ABCPE1234F", "27AAPFU0939F1ZV", "123456789012", "Abc@1234"]
    text = f"card 4111111111111111 aadhaar {a} pan ABCPE1234F gstin 27AAPFU0939F1ZV " \
           f"A/c no 123456789012 password: Abc@1234"
    dump = repr(detect(text))
    assert not any(v in dump for v in values)


def test_random_digits_produce_nothing_critical():
    import random
    rng = random.Random(7)
    text = " ".join(str(rng.randrange(10**11, 10**12)) for _ in range(300))
    crit = [m for m in detect(text) if m.rule in ("credit_card_number",)]
    assert not crit
    assert not detect(text, ["aadhaar_number"])       # plain 12-digit numbers need a label


def test_every_rule_has_description():
    assert all(r.description for r in RULES.values())

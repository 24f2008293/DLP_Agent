"""Create FAKE sample files for testing (all numbers are invented but pass checksums).

    python scripts/make_test_data.py OUTPUT_FOLDER

Files made (typical of a GST / audit firm laptop):
    Client_Master_FY2025-26.xlsx    15 clients: GSTIN, PAN, TAN, CIN, bank a/c, IFSC  -> bulk critical
    GST_Portal_Logins.txt           client GST portal usernames + passwords           -> critical
    Director_KYC_ABC_Pvt_Ltd.docx   Aadhaar, PAN, passport, voter ID of directors     -> critical
    Card_Payments_Dec.csv           customer card payments                            -> critical
    GSTR-3B_Summary_Nov.txt         GSTR-3B working with GSTINs                       -> warning
    Invoice_Register_Clean.csv      only invoice numbers and amounts                  -> NO alert
    Form_26AS_Summary.pdf           PDF with PAN, TAN and a bank account              -> critical
"""

from __future__ import annotations

import random
import string
import sys
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent.detector.checksums import gstin_check_char, luhn_valid, verhoeff_check_digit  # noqa: E402

rng = random.Random(2026)
U = string.ascii_uppercase


def pan(holder="C"):
    return "".join(rng.choices(U, k=3)) + holder + rng.choice(U) + f"{rng.randrange(10000):04d}" + rng.choice(U)


def gstin(state, p):
    first14 = f"{state}{p}1Z"
    return first14 + gstin_check_char(first14)


def aadhaar_spaced():
    base = str(rng.randrange(2, 10)) + "".join(rng.choices(string.digits, k=10))
    a = base + verhoeff_check_digit(base)
    return f"{a[:4]} {a[4:8]} {a[8:]}"


def card(prefix="4"):
    while True:
        n = prefix + "".join(rng.choices(string.digits, k=15 - len(prefix)))
        for d in string.digits:
            if luhn_valid(n + d):
                return n + d


def tan():
    return "".join(rng.choices(U, k=4)) + f"{rng.randrange(100000):05d}" + rng.choice(U)


def cin(state):
    return f"U{rng.randrange(10000, 99999)}{state}20{rng.randrange(10, 25)}PTC{rng.randrange(100000, 999999)}"


def write_xlsx(path: Path, rows: list[list[str]]) -> None:
    def cell(v):
        return f'<c t="inlineStr"><is><t>{escape(str(v))}</t></is></c>'
    sheet = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
             + "".join(f'<row r="{i}">' + "".join(cell(v) for v in r) + "</row>" for i, r in enumerate(rows, 1))
             + "</sheetData></worksheet>")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",
                   '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                   '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>')
        z.writestr("_rels/.rels",
                   '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        z.writestr("xl/workbook.xml",
                   '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                   'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Clients" sheetId="1" r:id="rId1"/></sheets></workbook>')
        z.writestr("xl/_rels/workbook.xml.rels",
                   '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>')
        z.writestr("xl/worksheets/sheet1.xml", sheet)


def write_docx(path: Path, paragraphs: list[str]) -> None:
    body = "".join(f"<w:p><w:r><w:t xml:space=\"preserve\">{escape(p)}</w:t></w:r></w:p>" for p in paragraphs)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",
                   '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        z.writestr("_rels/.rels",
                   '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>')
        z.writestr("word/document.xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
                   + body + "</w:body></w:document>")


def write_pdf(path: Path, lines: list[str], pages: list[list[str]] | None = None) -> None:
    """Minimal text PDF (standard Helvetica font), no extra packages.
    `lines` is page 1; `pages` adds more pages (each a list of lines)."""
    def esc(t):
        return t.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    all_pages = [lines] + list(pages or [])
    n = len(all_pages)
    kids = " ".join(f"{4 + 2 * i} 0 R" for i in range(n))
    objs = ["<< /Type /Catalog /Pages 2 0 R >>",
            f"<< /Type /Pages /Kids [{kids}] /Count {n} >>",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    for i, pg in enumerate(all_pages):
        text = "BT /F1 11 Tf 50 790 Td 14 TL " + " ".join(f"({esc(l)}) Tj T*" for l in pg) + " ET"
        objs.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                    f"/Resources << /Font << /F1 3 0 R >> >> /Contents {5 + 2 * i} 0 R >>")
        objs.append(f"<< /Length {len(text)} >>\nstream\n{text}\nendstream")
    out, offsets = b"%PDF-1.4\n", []
    for i, o in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n{o}\nendobj\n".encode("latin-1")
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    out += "".join(f"{o:010d} 00000 n \n" for o in offsets).encode()
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    path.write_bytes(out)


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    states = [("33", "TN"), ("29", "KA"), ("27", "MH"), ("07", "DL"), ("36", "TG")]
    banks = ["SBIN0001234", "HDFC0000456", "ICIC0007890", "UTIB0001122", "IOBA0003344"]
    rows = [["Client", "GSTIN", "PAN", "TAN", "CIN", "Bank A/c No", "IFSC"]]
    for i in range(15):
        code, st = states[i % 5]
        p = pan("C")
        rows.append([f"Client {i + 1} Pvt Ltd", gstin(code, p), p, tan(), cin(st),
                     f"A/c No {rng.randrange(10**11, 10**12)}", banks[i % 5]])
    write_xlsx(out / "Client_Master_FY2025-26.xlsx", rows)

    with open(out / "GST_Portal_Logins.txt", "w", encoding="utf-8") as f:
        f.write("GST portal logins - do not share\n")
        for r in rows[1:6]:
            f.write(f"{r[0]}  GSTIN {r[1]}  username: {r[0].split()[1].lower()}_gst  password: Gst@{rng.randrange(1000, 9999)}#\n")

    write_docx(out / "Director_KYC_ABC_Pvt_Ltd.docx", [
        "Director KYC - ABC Traders Pvt Ltd (Strictly Confidential)",
        f"Director 1: R. Kumar, PAN {pan('P')}, Aadhaar {aadhaar_spaced()}, Passport No: J{rng.randrange(1000000, 9999999)}",
        f"Director 2: S. Devi, PAN {pan('P')}, Aadhaar {aadhaar_spaced()}, Voter ID {''.join(rng.choices(U, k=3))}{rng.randrange(10**6, 10**7)}",
    ])

    with open(out / "Card_Payments_Dec.csv", "w", encoding="utf-8") as f:
        f.write("customer,card_number,amount\n")
        for i in range(5):
            c = card(rng.choice(["4", "51", "6"]))
            f.write(f"Customer {i + 1},{c[:4]} {c[4:8]} {c[8:12]} {c[12:]},{rng.randrange(1000, 90000)}\n")

    with open(out / "GSTR-3B_Summary_Nov.txt", "w", encoding="utf-8") as f:
        f.write("Form GSTR-3B working - November\n")
        for r in rows[1:4]:
            f.write(f"{r[1]}  Outward taxable supplies {rng.randrange(10**5, 10**7)}\n")

    with open(out / "Invoice_Register_Clean.csv", "w", encoding="utf-8") as f:
        f.write("invoice_no,amount,date\n")
        for i in range(200):
            f.write(f"INV{rng.randrange(10**11, 10**12)},{rng.randrange(100, 999999)},2026-11-{rng.randrange(1, 29):02d}\n")

    write_pdf(out / "Form_26AS_Summary.pdf", [
        "Form 26AS - Annual Tax Statement (FY 2025-26)",
        f"PAN of deductee: {pan('P')}",
        f"TAN of deductor: {tan()}   Deductor: Client 3 Pvt Ltd",
        f"Refund credited to A/c No: {rng.randrange(10**11, 10**12)}  IFSC SBIN0001234",
    ])

    print(f"Fake test files written to {out}")
    for p in sorted(out.iterdir()):
        print("  ", p.name)


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "test_data"))

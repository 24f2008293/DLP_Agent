"""Turn a file into text for the detector: plain text, Word (.docx), Excel (.xlsx), PDF.

Office files are zip archives of XML, so they are read with the standard
library only (no Office install needed). Excel cells in a row are joined with
spaces and rows with newlines, so "A/c No" in one cell and the number in the
next cell are still seen together.
"""

from __future__ import annotations

import html
import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

_TAG = re.compile(r"<[^>]+>")
_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


class UnsupportedFile(Exception):
    pass


def decode_text(data: bytes) -> str:
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def _docx_text(z: zipfile.ZipFile) -> str:
    parts = []
    for name in z.namelist():
        if re.fullmatch(r"word/(document|header\d*|footer\d*|footnotes|comments)\.xml", name):
            xml = z.read(name).decode("utf-8", errors="replace")
            xml = re.sub(r"</w:p>|<w:br/>|<w:tab/>", "\n", xml)
            parts.append(html.unescape(_TAG.sub("", xml)))
    return "\n".join(parts)


def _xlsx_text(z: zipfile.ZipFile) -> str:
    shared: list[str] = []
    if "xl/sharedStrings.xml" in z.namelist():
        root = ET.fromstring(z.read("xl/sharedStrings.xml"))
        for si in root.iter(_NS + "si"):
            shared.append("".join(t.text or "" for t in si.iter(_NS + "t")))
    lines = []
    sheets = sorted(n for n in z.namelist() if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n))
    for name in sheets:
        root = ET.fromstring(z.read(name))
        for row in root.iter(_NS + "row"):
            cells = []
            for c in row.iter(_NS + "c"):
                t = c.get("t")
                if t == "inlineStr":
                    cells.append("".join(x.text or "" for x in c.iter(_NS + "t")))
                    continue
                v = c.find(_NS + "v")
                if v is None or v.text is None:
                    continue
                if t == "s":
                    i = int(v.text)
                    cells.append(shared[i] if i < len(shared) else "")
                else:
                    cells.append(v.text)
            if cells:
                lines.append(" ".join(cells))
    return "\n".join(lines)


def _pdf_text(path: Path, max_pages: int = 200) -> str:
    try:
        from pypdf import PdfReader
        from pypdf.errors import PdfReadError
    except ImportError as e:
        raise UnsupportedFile("PDF support needs the pypdf package") from e
    try:
        reader = PdfReader(str(path))
        if reader.is_encrypted:
            try:
                if not reader.decrypt(""):           # owner-password-only PDFs open with ""
                    raise UnsupportedFile("encrypted PDF")
            except Exception as e:
                raise UnsupportedFile("encrypted PDF") from e
        return "\n".join((page.extract_text() or "") for page in reader.pages[:max_pages])
    except UnsupportedFile:
        raise
    except (PdfReadError, ValueError, KeyError, TypeError) as e:
        raise UnsupportedFile(f"not a readable PDF: {e}") from e


def extract_text(path: Path, max_bytes: int) -> str:
    """Return the file's text. Raises UnsupportedFile if it can't be read as text."""
    path = Path(path)
    size = path.stat().st_size
    if size > max_bytes:
        raise UnsupportedFile(f"larger than limit ({size} > {max_bytes} bytes)")
    ext = path.suffix.lower()
    if ext == ".pdf":
        return _pdf_text(path)             # scanned (image-only) PDFs give no text: OCR is out of scope
    if ext in (".docx", ".xlsx"):
        try:
            with zipfile.ZipFile(path) as z:
                return _docx_text(z) if ext == ".docx" else _xlsx_text(z)
        except (zipfile.BadZipFile, ET.ParseError, KeyError) as e:
            raise UnsupportedFile(f"not a readable {ext} file: {e}") from e
    data = path.read_bytes()
    if b"\x00" in data[:4096] and not data.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise UnsupportedFile("binary file")
    return decode_text(data)

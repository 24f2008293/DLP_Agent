"""Turn a file into text for the detector: plain text, Word (.docx), Excel (.xlsx), PDF.

extract() also reports what it could NOT read, so the agent can alert on it:
- EncryptedFile: password-protected PDF / Word / Excel / zip (cannot be inspected)
- pages_total > pages_scanned: a PDF longer than the page limit (partial scan)
- the size limit is checked before anything is read, so oversized files are
  never loaded into memory

Office files are zip archives of XML, so they are read with the standard
library only (no Office install needed). Excel cells in a row are joined with
spaces and rows with newlines, so "A/c No" in one cell and the number in the
next cell are still seen together.
"""

from __future__ import annotations

import html
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree as ET

_TAG = re.compile(r"<[^>]+>")
_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


class UnsupportedFile(Exception):
    pass


class EncryptedFile(UnsupportedFile):
    """Password-protected: the agent cannot see what is inside."""
    def __init__(self, kind: str):
        super().__init__(f"password-protected {kind}")
        self.kind = kind


class TooLarge(UnsupportedFile):
    def __init__(self, size: int, limit: int):
        super().__init__(f"larger than limit ({size} > {limit} bytes)")
        self.size, self.limit = size, limit


@dataclass
class Extracted:
    text: str
    pages_total: int | None = None      # PDFs only
    pages_scanned: int | None = None

    @property
    def partial(self) -> bool:
        return self.pages_total is not None and self.pages_scanned is not None \
            and self.pages_scanned < self.pages_total


_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"     # password-protected .docx/.xlsx are OLE files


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


def _pdf_text(path: Path, max_pages: int = 200) -> Extracted:
    try:
        from pypdf import PdfReader
        from pypdf.errors import PdfReadError
    except ImportError as e:
        raise UnsupportedFile("PDF support needs the pypdf package") from e
    try:
        reader = PdfReader(str(path))
        if reader.is_encrypted:
            try:
                ok = reader.decrypt("")              # owner-password-only PDFs open with ""
            except Exception as e:
                raise EncryptedFile("PDF") from e
            if not ok:
                raise EncryptedFile("PDF")
        total = len(reader.pages)
        n = min(total, max_pages)
        text = "\n".join((reader.pages[i].extract_text() or "") for i in range(n))
        return Extracted(text, pages_total=total, pages_scanned=n)
    except UnsupportedFile:
        raise
    except (PdfReadError, ValueError, KeyError, TypeError) as e:
        raise UnsupportedFile(f"not a readable PDF: {e}") from e


def _zip_encrypted(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path) as z:
            return any(i.flag_bits & 0x1 for i in z.infolist())
    except zipfile.BadZipFile:
        return False


def extract(path: Path, max_bytes: int, max_pdf_pages: int = 200) -> Extracted:
    """Text of the file plus what was left unread. Raises UnsupportedFile (or the
    EncryptedFile / TooLarge subclasses) when the content cannot be inspected."""
    path = Path(path)
    size = path.stat().st_size
    if size > max_bytes:                     # checked before ANY read: never loads big files
        raise TooLarge(size, max_bytes)
    ext = path.suffix.lower()
    with open(path, "rb") as f:
        head = f.read(8)
    if ext == ".pdf":
        return _pdf_text(path, max_pdf_pages)   # scanned (image-only) PDFs give no text: OCR is out of scope
    if ext in (".docx", ".xlsx"):
        if head == _OLE_MAGIC:
            raise EncryptedFile("Word document" if ext == ".docx" else "Excel workbook")
        try:
            with zipfile.ZipFile(path) as z:
                return Extracted(_docx_text(z) if ext == ".docx" else _xlsx_text(z))
        except (zipfile.BadZipFile, ET.ParseError, KeyError) as e:
            raise UnsupportedFile(f"not a readable {ext} file: {e}") from e
    if ext == ".zip":
        if _zip_encrypted(path):
            raise EncryptedFile("zip archive")
        raise UnsupportedFile("archive (contents not scanned)")
    data = path.read_bytes()                 # safe: size already checked
    if b"\x00" in data[:4096] and not data.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise UnsupportedFile("binary file")
    return Extracted(decode_text(data))


def extract_text(path: Path, max_bytes: int, max_pdf_pages: int = 200) -> str:
    """Return the file's text. Raises UnsupportedFile if it can't be read as text."""
    return extract(path, max_bytes, max_pdf_pages).text

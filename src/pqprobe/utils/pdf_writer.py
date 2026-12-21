from __future__ import annotations

import textwrap
import zlib
from dataclasses import dataclass, field

RGB = tuple[float, float, float]

PAGE_W = 595.0
PAGE_H = 842.0
MARGIN_X = 42.0
MARGIN_TOP = 42.0
MARGIN_BOTTOM = 48.0
CONTENT_W = PAGE_W - (2 * MARGIN_X)


def sanitize_pdf_text(text: str) -> str:
    """Convert text to clean WinAnsi-safe ASCII and escape PDF string delimiters."""
    replacements = {
        "\u2014": "-",
        "\u2013": "-",
        "\u00b7": "|",
        "\u2022": "-",
        "\u2192": "->",
        "\u21b3": "->",
        "\u2713": "OK",
        "\u2717": "X",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
    }
    for src, dst in replacements.items():
        text = text.replace(src, dst)
    ascii_text = text.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


@dataclass(slots=True)
class PDFPage:
    commands: list[str] = field(default_factory=list)


class PDFDocument:
    """Minimal zero-dependency vector PDF 1.4 writer with top-down coordinates."""

    def __init__(self, footer_left: str = "pqprobe") -> None:
        self.footer_left = footer_left
        self.pages: list[PDFPage] = [PDFPage()]
        self.y: float = MARGIN_TOP

    @property
    def _page(self) -> PDFPage:
        return self.pages[-1]

    def new_page(self) -> None:
        self.pages.append(PDFPage())
        self.y = MARGIN_TOP

    def ensure_space(self, height: float) -> None:
        if self.y + height > PAGE_H - MARGIN_BOTTOM:
            self.new_page()

    def _pdf_y(self, top_y: float) -> float:
        return PAGE_H - top_y

    def fill_rect(self, x: float, y: float, w: float, h: float, rgb: RGB) -> None:
        r, g, b = rgb
        py = self._pdf_y(y + h)
        self._page.commands.append(f"{r:.3f} {g:.3f} {b:.3f} rg {x:.2f} {py:.2f} {w:.2f} {h:.2f} re f")

    def stroke_rect(self, x: float, y: float, w: float, h: float, rgb: RGB, line_width: float = 0.6) -> None:
        r, g, b = rgb
        py = self._pdf_y(y + h)
        self._page.commands.append(
            f"{line_width:.2f} w {r:.3f} {g:.3f} {b:.3f} RG {x:.2f} {py:.2f} {w:.2f} {h:.2f} re S"
        )

    def line(self, x1: float, y1: float, x2: float, y2: float, rgb: RGB, line_width: float = 0.6) -> None:
        r, g, b = rgb
        self._page.commands.append(
            f"{line_width:.2f} w {r:.3f} {g:.3f} {b:.3f} RG "
            f"{x1:.2f} {self._pdf_y(y1):.2f} m {x2:.2f} {self._pdf_y(y2):.2f} l S"
        )

    def text(
        self,
        x: float,
        y: float,
        content: str,
        font: str = "F1",
        size: float = 9.5,
        rgb: RGB = (0.12, 0.16, 0.23),
    ) -> None:
        r, g, b = rgb
        safe = sanitize_pdf_text(content)
        baseline = self._pdf_y(y)
        self._page.commands.append(
            f"BT /{font} {size:.1f} Tf {r:.3f} {g:.3f} {b:.3f} rg 1 0 0 1 {x:.2f} {baseline:.2f} Tm ({safe}) Tj ET"
        )

    def badge(
        self,
        x: float,
        y: float,
        label: str,
        bg: RGB,
        fg: RGB = (1.0, 1.0, 1.0),
        size: float = 7.2,
        min_width: float = 0.0,
    ) -> float:
        w = max(min_width, len(label) * (size * 0.62) + 10.0)
        h = size + 5.5
        self.fill_rect(x, y, w, h, bg)
        self.text(x + 5.0, y + h - 3.6, label, font="F2", size=size, rgb=fg)
        return w

    def wrapped_text(
        self,
        x: float,
        content: str,
        max_chars: int,
        font: str = "F1",
        size: float = 8.8,
        line_height: float = 12.0,
        rgb: RGB = (0.20, 0.25, 0.33),
    ) -> None:
        for para in content.splitlines():
            lines = textwrap.wrap(para, width=max_chars) or [""]
            for line in lines:
                self.ensure_space(line_height)
                self.text(x, self.y + size, line, font=font, size=size, rgb=rgb)
                self.y += line_height

    def to_bytes(self) -> bytes:
        total_pages = len(self.pages)
        # Stamp page footers onto every page before serializing
        for idx, page in enumerate(self.pages, start=1):
            fy = PAGE_H - 26.0
            footer_cmds = [
                f"0.50 w 0.850 0.880 0.910 RG {MARGIN_X:.2f} {PAGE_H - (fy - 10):.2f} m "
                f"{PAGE_W - MARGIN_X:.2f} {PAGE_H - (fy - 10):.2f} l S",
                f"BT /F1 8.0 Tf 0.450 0.500 0.570 rg 1 0 0 1 {MARGIN_X:.2f} {PAGE_H - fy:.2f} Tm "
                f"({sanitize_pdf_text(self.footer_left)}) Tj ET",
                f"BT /F1 8.0 Tf 0.450 0.500 0.570 rg 1 0 0 1 {PAGE_W - MARGIN_X - 52:.2f} {PAGE_H - fy:.2f} Tm "
                f"(Page {idx} of {total_pages}) Tj ET",
            ]
            page.commands.extend(footer_cmds)

        # Object numbers: 1=Catalog, 2=Pages, 3=F1, 4=F2, 5=F3, then pairs (Page, Content)
        objects: list[bytes] = []
        page_obj_ids = [6 + i * 2 for i in range(total_pages)]
        kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)

        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        objects.append(f"<< /Type /Pages /Count {total_pages} /Kids [ {kids_str} ] >>".encode("ascii"))
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")

        for idx, page in enumerate(self.pages):
            content_id = 7 + idx * 2
            stream_raw = ("\n".join(page.commands) + "\n").encode("latin-1", errors="replace")
            compressed = zlib.compress(stream_raw, level=6)
            page_dict = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:.0f} {PAGE_H:.0f}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii")
            content_obj = (
                f"<< /Length {len(compressed)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                + compressed
                + b"\nendstream"
            )
            objects.append(page_dict)
            objects.append(content_obj)

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for obj_id, body in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{obj_id} 0 obj\n".encode("ascii"))
            out.extend(body)
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

        out.extend(
            (
                f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
                f"startxref\n{xref_pos}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(out)

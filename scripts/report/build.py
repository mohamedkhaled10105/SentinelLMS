"""Fill the KH6000CMD report template with the SentinelLMS report.

    python build.py <template.docx> <out.docx>

Content lives in content_*.py as a list of blocks; this file only knows how to draw them in the
template's own look (navy headings, blue sub-headings, navy table headers, Calibri).
"""
import copy
import re
import sys
from pathlib import Path

from docx import Document
from docx.enum.section import WD_ORIENT
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

HERE = Path(__file__).parent
REPO = Path(r"C:\Users\hp\Desktop\SentinelLMS")
NAVY, BLUE, GREY = RGBColor(0x0F, 0x2C, 0x59), RGBColor(0x00, 0x66, 0xB2), RGBColor(0x5A, 0x65, 0x77)
BORDER = "CBD5E1"
FIG = [0]
TAB = [0]


# ----------------------------------------------------------------------------- low-level helpers
def shade(cell, fill):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    tcPr.append(shd)


def cell_margins(cell, top=50, side=70):
    tcPr = cell._tc.get_or_add_tcPr()
    mar = OxmlElement("w:tcMar")
    for k, v in (("top", top), ("left", side), ("bottom", top), ("right", side)):
        e = OxmlElement(f"w:{k}")
        e.set(qn("w:w"), str(v))
        e.set(qn("w:type"), "dxa")
        mar.append(e)
    tcPr.append(mar)


def table_borders(table):
    tblPr = table._tbl.tblPr
    b = OxmlElement("w:tblBorders")
    for k in ("top", "left", "bottom", "right", "insideH", "insideV"):
        e = OxmlElement(f"w:{k}")
        e.set(qn("w:val"), "single")
        e.set(qn("w:sz"), "4")
        e.set(qn("w:space"), "0")
        e.set(qn("w:color"), BORDER)
        b.append(e)
    tblPr.append(b)


def repeat_header(row):
    trPr = row._tr.get_or_add_trPr()
    e = OxmlElement("w:tblHeader")
    e.set(qn("w:val"), "true")
    trPr.append(e)


def no_split(row):
    trPr = row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:cantSplit"))


def add_runs(par, text, size=None, color=None, base_bold=False, mono=False):
    """**bold**, *italic* and `code` inline markup."""
    for part in re.split(r"(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)", text):
        if not part:
            continue
        bold, ital, code = base_bold, False, mono
        if part.startswith("**") and part.endswith("**"):
            part, bold = part[2:-2], True
        elif part.startswith("`") and part.endswith("`"):
            part, code = part[1:-1], True
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            part, ital = part[1:-1], True
        r = par.add_run(part)
        r.bold = bold or None
        r.italic = ital or None
        if code:
            r.font.name = "Consolas"
            r._element.rPr.rFonts.set(qn("w:eastAsia"), "Consolas")
            r.font.size = Pt((size or 10.5) - 1)
        elif size:
            r.font.size = Pt(size)
        if color is not None:
            r.font.color.rgb = color
    return par


# ----------------------------------------------------------------------------- the renderer
class Report:
    def __init__(self, template):
        self.doc = Document(template)
        d = self.doc
        body = d.element.body
        info = d.tables[1]._tbl
        # drop the instructions box and everything after the cover's information table
        d.tables[0]._tbl.getparent().remove(d.tables[0]._tbl)
        after = False
        for el in list(body):
            if el is info:
                after = True
                continue
            if after and el.tag != qn("w:sectPr"):
                body.remove(el)
        self.info = d.tables[0]
        self._styles()

    def _styles(self):
        st = self.doc.styles
        st["Normal"].font.name = "Calibri"
        st["Normal"].font.size = Pt(11)
        st["Normal"].paragraph_format.space_after = Pt(6)
        st["Normal"].paragraph_format.line_spacing = 1.1
        for name, size, color, before, after in (("Heading 1", 14, NAVY, 18, 4), ("Heading 2", 11.5, BLUE, 12, 4),
                                                 ("Heading 3", 11, NAVY, 10, 3)):
            s = st[name]
            s.font.name = "Calibri"
            s._element.rPr.rFonts.set(qn("w:asciiTheme"), "") if False else None
            rpr = s.element.get_or_add_rPr()
            fonts = rpr.find(qn("w:rFonts"))
            if fonts is None:
                fonts = OxmlElement("w:rFonts")
                rpr.append(fonts)
            for k in ("w:ascii", "w:hAnsi", "w:cs"):
                fonts.set(qn(k), "Calibri")
            for k in ("w:asciiTheme", "w:hAnsiTheme", "w:cstheme", "w:eastAsiaTheme"):
                if fonts.get(qn(k)) is not None:
                    del fonts.attrib[qn(k)]
            s.font.size = Pt(size)
            s.font.bold = True
            s.font.italic = False
            s.font.color.rgb = color
            pf = s.paragraph_format
            pf.space_before, pf.space_after, pf.keep_with_next = Pt(before), Pt(after), True
        cap = st["Caption"]
        cap.font.name, cap.font.size, cap.font.italic, cap.font.bold = "Calibri", Pt(9), True, False
        cap.font.color.rgb = GREY
        cap.paragraph_format.space_after = Pt(10)

    # ---- cover
    def cover(self, values):
        for row in self.info.rows:
            key = row.cells[0].text.strip()
            if key in values:
                c = row.cells[1]
                for p in c.paragraphs[1:]:
                    p._p.getparent().remove(p._p)
                p = c.paragraphs[0]
                for r in list(p.runs):
                    r._element.getparent().remove(r._element)
                add_runs(p, values[key], size=10.5)

    # ---- blocks
    def render(self, blocks):
        d = self.doc
        prev, n = None, 0
        for b in blocks:
            kind = b[0]
            if kind == "pagebreak":
                d.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
            elif kind in ("h1", "h2", "h3"):
                d.add_heading(b[1], level=int(kind[1]))
            elif kind == "mlo":
                p = d.add_paragraph()
                add_runs(p, b[1], size=9.5, color=BLUE)
                p.runs[0].italic = True
                p.paragraph_format.space_after = Pt(4)
            elif kind == "p":
                add_runs(d.add_paragraph(), b[1])
            elif kind == "bl":  # bullet, optional bold label
                p = d.add_paragraph(style="List Bullet")
                if len(b) == 3:
                    add_runs(p, f"**{b[1]}:** {b[2]}")
                else:
                    add_runs(p, b[1])
                p.paragraph_format.space_after = Pt(3)
            elif kind == "num":
                n = n + 1 if prev == "num" else 1
                p = d.add_paragraph()
                add_runs(p, f"{n}.	{b[1]}")
                pf = p.paragraph_format
                pf.left_indent, pf.first_line_indent, pf.space_after = Inches(0.5), Inches(-0.25), Pt(3)
                pf.tab_stops.add_tab_stop(Inches(0.5))
            elif kind == "code":
                self._code(b[1], b[2] if len(b) > 2 else None)
            elif kind == "table":
                self._table(*b[1:])
            elif kind == "img":
                self._img(*b[1:])
            elif kind == "toc":
                self._toc()
            elif kind == "ref":
                p = d.add_paragraph()
                add_runs(p, b[1], size=10)
                pf = p.paragraph_format
                pf.left_indent, pf.first_line_indent, pf.space_after = Inches(0.35), Inches(-0.35), Pt(4)
            else:
                raise ValueError(kind)
            prev = kind

    def _code(self, text, caption):
        d = self.doc
        t = d.add_table(rows=1, cols=1)
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        c = t.rows[0].cells[0]
        c.width = Inches(6.6)
        shade(c, "F1F5F9")
        cell_margins(c, 80, 120)
        table_borders(t)
        lines = text.strip("\n").split("\n")
        p = c.paragraphs[0]
        for i, line in enumerate(lines):
            if i:
                p = c.add_paragraph()
            p.paragraph_format.space_after = Pt(0)
            p.paragraph_format.line_spacing = 1.0
            r = p.add_run(line if line else " ")
            r.font.name = "Consolas"
            r._element.rPr.rFonts.set(qn("w:eastAsia"), "Consolas")
            r.font.size = Pt(7.5)
            if line.lstrip().startswith(("#", "--", "//")):
                r.font.color.rgb = RGBColor(0x2F, 0x7D, 0x32)
        if caption:
            self._caption("Code", caption)
        else:
            d.add_paragraph().paragraph_format.space_after = Pt(2)

    def _caption(self, kind, text):
        if kind == "Figure":
            FIG[0] += 1
            n = FIG[0]
        elif kind == "Table":
            TAB[0] += 1
            n = TAB[0]
        else:
            n = None
        p = self.doc.add_paragraph(style="Caption")
        label = f"{kind} {n}. " if n else f"{kind}. "
        add_runs(p, f"{label}{text}")
        return p

    def _table(self, headers, rows, widths, caption=None, font=9, first_bold=False, level_col=None):
        d = self.doc
        if caption:  # caption above tables
            cp = self._caption("Table", caption)
            cp.paragraph_format.keep_with_next = True
            cp.paragraph_format.space_after = Pt(3)
        t = d.add_table(rows=1, cols=len(headers))
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        t.autofit = False
        table_borders(t)
        level_fill = {"Critical": "FECACA", "High": "FED7AA", "Medium": "FEF08A", "Low": "BBF7D0"}
        for i, h in enumerate(headers):
            c = t.rows[0].cells[i]
            c.width = Inches(widths[i])
            shade(c, "0F2C59")
            cell_margins(c)
            p = c.paragraphs[0]
            p.paragraph_format.space_after = Pt(0)
            add_runs(p, h, size=font, color=RGBColor(0xFF, 0xFF, 0xFF), base_bold=True)
        repeat_header(t.rows[0])
        for ri, row in enumerate(rows):
            cells = t.add_row().cells
            no_split(t.rows[-1])
            for i, val in enumerate(row):
                c = cells[i]
                c.width = Inches(widths[i])
                cell_margins(c)
                val = str(val)
                if level_col is not None and i in (level_col if isinstance(level_col, (list, tuple)) else [level_col]):
                    key = val.split()[-1] if val else ""
                    if key in level_fill:
                        shade(c, level_fill[key])
                elif ri % 2 == 1:
                    shade(c, "F8FAFC")
                for j, line in enumerate(val.split("\n")):
                    p = c.paragraphs[0] if j == 0 else c.add_paragraph()
                    p.paragraph_format.space_after = Pt(0)
                    p.paragraph_format.line_spacing = 1.0
                    add_runs(p, line, size=font, base_bold=(first_bold and i == 0))
        sp = d.add_paragraph()
        sp.paragraph_format.space_after = Pt(4)

    def _img(self, path, caption, width=6.5):
        d = self.doc
        p = d.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.keep_with_next = True
        p.paragraph_format.space_after = Pt(2)
        p.add_run().add_picture(str(path), width=Inches(width))
        c = self._caption("Figure", caption)
        c.alignment = WD_ALIGN_PARAGRAPH.CENTER

    def _toc(self):
        d = self.doc
        h = d.add_paragraph()
        add_runs(h, "Contents", size=14, color=NAVY, base_bold=True)
        p = d.add_paragraph()
        r = p.add_run()
        for tag, text in (("begin", None), (None, 'TOC \\o "1-2" \\h \\z \\u'), ("separate", None), (None, None),
                          ("end", None)):
            if tag:
                fc = OxmlElement("w:fldChar")
                fc.set(qn("w:fldCharType"), tag)
                if tag == "begin":
                    fc.set(qn("w:dirty"), "true")
                r._element.append(fc)
            elif text:
                it = OxmlElement("w:instrText")
                it.set(qn("xml:space"), "preserve")
                it.text = text
                r._element.append(it)
            else:
                t = OxmlElement("w:t")
                t.text = "Right-click and choose Update Field to build the table of contents."
                r._element.append(t)

    def footer_page_numbers(self):
        for hp in self.doc.sections[0].header.paragraphs:
            for r in hp.runs:
                r.text = r.text.replace("Report Template (2026/27)", "Report (2026/27)")
        for s in self.doc.sections[:1]:  # later sections are linked to the first
            p = s.footer.paragraphs[0] if s.footer.paragraphs else s.footer.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            add_runs(p, "  |  CU2300114  |  Page ", size=8.5, color=GREY)
            r = p.add_run()
            for tag, text in (("begin", None), (None, "PAGE"), ("end", None)):
                if tag:
                    fc = OxmlElement("w:fldChar")
                    fc.set(qn("w:fldCharType"), tag)
                    r._element.append(fc)
                else:
                    it = OxmlElement("w:instrText")
                    it.set(qn("xml:space"), "preserve")
                    it.text = text
                    r._element.append(it)
            r.font.size = Pt(8.5)
            r.font.color.rgb = GREY

    def landscape_section(self):
        s = self.doc.add_section()
        s.orientation = WD_ORIENT.LANDSCAPE
        s.page_width, s.page_height = s.page_height, s.page_width
        return s

    def portrait_section(self):
        s = self.doc.add_section()
        s.orientation = WD_ORIENT.PORTRAIT
        s.page_width, s.page_height = s.page_height, s.page_width
        return s

    def save(self, out):
        self.doc.settings.element.append(self._update_fields())
        self.doc.save(out)

    @staticmethod
    def _update_fields():
        e = OxmlElement("w:updateFields")
        e.set(qn("w:val"), "true")
        return e


if __name__ == "__main__":
    sys.path.insert(0, str(HERE))
    import content_a, content_b, content_c, content_d  # noqa: E401

    rep = Report(sys.argv[1])
    rep.cover(content_a.COVER)
    rep.render(content_a.BLOCKS)
    rep.render(content_b.BLOCKS)
    rep.render(content_c.BLOCKS)
    rep.render(content_d.BLOCKS)
    rep.landscape_section()
    rep.render(content_d.APPENDIX_A)
    rep.portrait_section()
    rep.render(content_d.APPENDIX_REST)
    rep.footer_page_numbers()
    rep.save(sys.argv[2])
    print("figures", FIG[0], "tables", TAB[0])

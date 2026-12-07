"""docs/REPORT.md -> docs/PromptShield_Report.pdf (headless Chromium)."""
from pathlib import Path

import markdown
from playwright.sync_api import sync_playwright

DOCS = Path(__file__).resolve().parents[1] / "docs"
body = markdown.markdown((DOCS / "REPORT.md").read_text(), extensions=["tables", "fenced_code"])
css = """
@page { size: A4; margin: 18mm 16mm 18mm 16mm; }
body { font-family: 'Georgia', 'DejaVu Serif', serif; font-size: 10.6pt; line-height: 1.45; color: #1b1b1b; }
h1 { font-size: 19pt; margin: 0 0 4pt; } h2 { font-size: 13.5pt; margin: 16pt 0 5pt; border-bottom: 1px solid #ccc; padding-bottom: 2pt; }
h3 { font-size: 11.5pt; margin: 11pt 0 4pt; }
table { border-collapse: collapse; margin: 6pt 0 10pt; font-size: 9.2pt; width: 100%; page-break-inside: avoid; }
th, td { border: 1px solid #d6d6d6; padding: 3pt 5pt; } th { background: #f1f4f8; }
img { max-width: 100%; display: block; margin: 6pt auto; page-break-inside: avoid; }
code { font-size: 9pt; } hr { border: 0; border-top: 1px solid #ccc; }
p, li { text-align: justify; }
"""
html = f"<html><head><meta charset='utf-8'><style>{css}</style></head><body>{body}</body></html>"
tmp = DOCS / "_report.html"
tmp.write_text(html)
with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page()
    pg.goto(tmp.resolve().as_uri())
    pg.wait_for_timeout(500)
    pg.pdf(path=str(DOCS / "PromptShield_Report.pdf"), format="A4", print_background=True,
           display_header_footer=True, header_template="<span></span>",
           footer_template="<div style='font-size:8px;width:100%;text-align:center;color:#888'>PromptShield — technical report · <span class='pageNumber'></span>/<span class='totalPages'></span></div>",
           margin={"top": "16mm", "bottom": "16mm", "left": "15mm", "right": "15mm"})
    b.close()
tmp.unlink()
print("ok")

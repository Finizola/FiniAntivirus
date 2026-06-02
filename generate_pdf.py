import markdown
import subprocess
import os
import tempfile

README = r"C:\Users\leofi\Documents\PROJETOS\Fini Antivirus\README.md"
OUTPUT = r"C:\Users\leofi\Documents\PROJETOS\Fini Antivirus\FiniSCANNER_Manual.pdf"
EDGE   = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"

with open(README, encoding="utf-8") as f:
    md_text = f.read()

body = markdown.markdown(
    md_text,
    extensions=["tables", "fenced_code", "codehilite", "toc"]
)

html = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<title>FiniSCANNER — Manual</title>
<style>
  @media print {{
    @page {{ size: A4; margin: 2cm 2.2cm; }}
    pre {{ page-break-inside: avoid; }}
    table {{ page-break-inside: avoid; }}
    h2 {{ page-break-before: auto; }}
  }}
  body {{
    font-family: "Segoe UI", Arial, sans-serif;
    font-size: 10.5pt;
    line-height: 1.65;
    color: #1a1a1a;
    max-width: 860px;
    margin: 0 auto;
    padding: 20px;
  }}
  h1 {{
    font-size: 22pt;
    color: #1a3a5c;
    border-bottom: 3px solid #1a3a5c;
    padding-bottom: 8px;
    margin-top: 0;
  }}
  h2 {{
    font-size: 14pt;
    color: #1a3a5c;
    border-bottom: 1px solid #b0c8e0;
    padding-bottom: 4px;
    margin-top: 32px;
  }}
  h3 {{
    font-size: 11.5pt;
    color: #2a5080;
    margin-top: 20px;
  }}
  code {{
    font-family: Consolas, "Courier New", monospace;
    font-size: 9pt;
    background: #f0f4f8;
    padding: 1px 5px;
    border-radius: 3px;
    color: #c0392b;
  }}
  pre {{
    background: #1e2a38;
    color: #e8f0fe;
    padding: 13px 16px;
    border-radius: 6px;
    font-size: 8.5pt;
    line-height: 1.5;
    overflow-x: auto;
  }}
  pre code {{
    background: none;
    color: inherit;
    padding: 0;
    font-size: inherit;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    margin: 14px 0;
    font-size: 9.5pt;
  }}
  th {{
    background: #1a3a5c;
    color: white;
    padding: 7px 10px;
    text-align: left;
  }}
  td {{
    padding: 6px 10px;
    border-bottom: 1px solid #dde4ec;
  }}
  tr:nth-child(even) td {{ background: #f5f8fc; }}
  blockquote {{
    border-left: 4px solid #1a3a5c;
    background: #eef4fb;
    margin: 10px 0;
    padding: 8px 14px;
    color: #2a4060;
    border-radius: 0 4px 4px 0;
  }}
  a {{ color: #1a6ab2; }}
  ul, ol {{ padding-left: 22px; margin: 6px 0; }}
  li {{ margin: 3px 0; }}
  hr {{ border: none; border-top: 1px solid #c0d0e0; margin: 22px 0; }}
</style>
</head>
<body>
{body}
</body>
</html>"""

# Salva HTML temporário
tmp_html = os.path.join(tempfile.gettempdir(), "finiscanner_manual.html")
with open(tmp_html, "w", encoding="utf-8") as f:
    f.write(html)

file_url = "file:///" + tmp_html.replace("\\", "/")

result = subprocess.run([
    EDGE,
    "--headless=new",
    "--disable-gpu",
    "--no-sandbox",
    f"--print-to-pdf={OUTPUT}",
    "--print-to-pdf-no-header",
    file_url
], capture_output=True, text=True, timeout=30)

os.remove(tmp_html)

if os.path.exists(OUTPUT):
    size_kb = os.path.getsize(OUTPUT) // 1024
    print(f"PDF gerado com sucesso: {OUTPUT}  ({size_kb} KB)")
else:
    print("Erro ao gerar PDF.")
    print(result.stderr)

#!/usr/bin/env python3
import re, gzip, pathlib

here = pathlib.Path(__file__).resolve().parent
html = (here / "web_ui.html").read_text(encoding="utf-8").replace("\r\n", "\n")
qr_src = (here / "qr-matrix.mjs").read_text(encoding="utf-8")
qr_lines = []
for line in qr_src.splitlines():
    line = re.sub(r"//.*$", "", line).strip()
    if not line:
        continue
    line = re.sub(r"^export\s+function\s+", "function ", line)
    qr_lines.append(line)

full_html = html.replace("/*__QR_MATRIX_JS__*/", "\n".join(qr_lines), 1)
gz = gzip.compress(full_html.encode("utf-8"), compresslevel=9)

with (here / "web_ui.h").open("w", encoding="utf-8", newline="\n") as f:
    f.write("#ifndef WEB_UI_H\n#define WEB_UI_H\n\n")
    f.write(f"static const unsigned char WEB_UI_HTML_GZ[{len(gz)}] = {{\n")
    for i in range(0, len(gz), 16):
        f.write("  " + ",".join(str(b) for b in gz[i:i+16]) + ",\n")
    f.write("};\n\n#endif\n")
print(f"Generated web_ui.h ({len(full_html.encode())} -> {len(gz)} bytes gzip)")

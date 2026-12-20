#!/usr/bin/env python3
import re, gzip, pathlib

here = pathlib.Path(__file__).resolve().parent
html = (here / "web_ui.html").read_text(encoding="utf-8").replace("\r\n", "\n")
qr_src = (here / "qr-matrix.mjs").read_text(encoding="utf-8")
def strip_line_comment(line: str) -> str:
    in_q = ""
    esc = False
    for i, ch in enumerate(line):
        if in_q:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_q:
                in_q = ""
        else:
            if ch in ("'", '"', "`"):
                in_q = ch
            elif ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
                return line[:i]
    return line

qr_lines = []
for line in qr_src.splitlines():
    line = strip_line_comment(line).strip()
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

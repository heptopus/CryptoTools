#!/usr/bin/env python3
"""Вставляет HTML-страницу в worker.js (строка `const HTML = ...;`).
Использование:  python build_worker.py Cryptool_AES_Edit_vXX.html [worker.js]
"""
import json, re, sys
html_path = sys.argv[1]
worker_path = sys.argv[2] if len(sys.argv) > 2 else "worker.js"
html = open(html_path, encoding="utf-8").read()
src = open(worker_path, encoding="utf-8").read()
new, n = re.subn(r"^const HTML = .*;$", lambda m: "const HTML = " + json.dumps(html, ensure_ascii=False) + ";",
                 src, count=1, flags=re.M)
if n != 1:
    sys.exit("Строка `const HTML = ...;` не найдена в " + worker_path)
open(worker_path, "w", encoding="utf-8", newline="\n").write(new)
print(f"OK: {html_path} -> {worker_path} ({len(new.encode()) // 1024} КБ)")

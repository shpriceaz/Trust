"""save_conversation.py -- export this project's Claude Code conversation to HTML or plain text.

Run from anywhere with:
    py save_conversation.py           # HTML output (default)
    py save_conversation.py --txt     # plain text output
"""

import argparse
import html
import json
import pathlib

JSONL = pathlib.Path(
    r"C:\Users\shpaz\.claude\projects"
    r"\c--Users-shpaz-OneDrive-Documents-Projects-trustpy"
    r"\f1fad56b-d273-4f7e-afca-660e9b9c4c48.jsonl"
)
BASE_OUT = pathlib.Path(r"C:\Users\shpaz\OneDrive\Documents\Projects\trustpy\conversation")

HTML_HEADER = """\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>TrustPy Conversation</title>
<style>
  body { font-family: monospace; white-space: pre-wrap; max-width: 900px; margin: 2em auto; background: #1e1e1e; color: #d4d4d4; }
  .role { font-weight: bold; font-size: 1.05em; }
  .user .role { color: #4ec94e; }
  .assistant .role { color: #9cdcfe; }
  .block { margin-bottom: 1.5em; }
</style>
</head>
<body>
"""

HTML_FOOTER = "</body>\n</html>\n"


def _extract_text(content):
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        parts = [
            block["text"]
            for block in content
            if isinstance(block, dict) and block.get("type") == "text"
        ]
        return "\n".join(parts).strip()
    return ""


def save_html(out: pathlib.Path) -> None:
    with JSONL.open(encoding="utf-8") as f, out.open("w", encoding="utf-8") as o:
        o.write(HTML_HEADER)
        for line in f:
            rec = json.loads(line)
            if rec.get("type") not in ("user", "assistant"):
                continue
            role = rec["type"]
            text = _extract_text(rec.get("message", {}).get("content", ""))
            if text:
                label = f"=== {role.upper()} ==="
                body = html.escape(text)
                o.write(
                    f'<div class="block {role}">'
                    f'<span class="role">{label}</span>\n'
                    f'{body}'
                    f'</div>\n'
                )
        o.write(HTML_FOOTER)


def save_txt(out: pathlib.Path) -> None:
    with JSONL.open(encoding="utf-8") as f, out.open("w", encoding="utf-8") as o:
        for line in f:
            rec = json.loads(line)
            if rec.get("type") not in ("user", "assistant"):
                continue
            role = rec["type"].upper()
            text = _extract_text(rec.get("message", {}).get("content", ""))
            if text:
                o.write(f"=== {role} ===\n{text}\n\n")


def main():
    p = argparse.ArgumentParser(description="Export Claude Code conversation to a file.")
    p.add_argument("--txt", action="store_true", help="output plain text instead of HTML")
    args = p.parse_args()

    if args.txt:
        out = BASE_OUT.with_suffix(".txt")
        save_txt(out)
    else:
        out = BASE_OUT.with_suffix(".html")
        save_html(out)

    print(f"saved {out} ({out.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()

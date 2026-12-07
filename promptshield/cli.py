"""Command line: `promptshield scan ...`, `promptshield serve`."""
from __future__ import annotations

import argparse
import json
import sys

ICON = {"allow": "✅", "flag": "⚠️ ", "block": "⛔", "redact": "✂️ "}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="promptshield", description="Security firewall for LLM applications")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan text (argument or stdin)")
    s.add_argument("text", nargs="?")
    s.add_argument("--mode", choices=["input", "context", "output"], default="input")
    s.add_argument("--json", action="store_true", help="print the full verdict as JSON")
    v = sub.add_parser("serve", help="run the proxy + dashboard")
    v.add_argument("--host", default="127.0.0.1")
    v.add_argument("--port", type=int, default=8000)
    a = ap.parse_args(argv)

    if a.cmd == "serve":
        import uvicorn
        uvicorn.run("promptshield.server:app", host=a.host, port=a.port)
        return 0

    from .firewall import PromptShield
    text = a.text if a.text is not None else sys.stdin.read()
    shield = PromptShield()
    if a.mode == "input":
        r = shield.scan_input(text).to_dict()
    elif a.mode == "context":
        r = shield.scan_context([text])[0][0].to_dict()
    else:
        o = shield.scan_output(text)
        r = {"action": o.action, "findings": [f.__dict__ for f in o.findings], "safe_text": o.safe_text}
    if a.json:
        print(json.dumps(r, indent=2, ensure_ascii=False))
    else:
        extra = f"risk={r['risk']:.2f}  {', '.join(r['categories']) or '-'}" if "risk" in r else \
            ", ".join(f"{f['kind']}:{f['label']}" for f in r["findings"]) or "-"
        print(f"{ICON[r['action']]} {r['action'].upper():6s} {extra}")
    return 2 if r["action"] == "block" else 0


if __name__ == "__main__":
    sys.exit(main())

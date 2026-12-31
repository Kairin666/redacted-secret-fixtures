"""CLI entry point for redacted-secret-fixtures."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .generator import generate_fixtures, redact_text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="secret-fixtures",
        description="Generate zero-real-secret test fixtures and safely redact logs.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("generate", help="Generate deterministic synthetic fixtures.")
    p_gen.add_argument("--count", type=int, default=8)
    p_gen.add_argument("--seed", type=int, default=42)
    p_gen.add_argument("--format", choices=["json", "env", "log"], default="json")
    p_gen.add_argument("--no-raw", action="store_true", help="Omit raw synthetic samples (export redacted only).")
    p_gen.add_argument("--out", type=Path, default=None)

    p_red = sub.add_parser("redact", help="Redact synthetic tokens from a text/log file.")
    p_red.add_argument("input", type=Path)
    p_red.add_argument("--out", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.command == "redact":
        text = args.input.read_text(encoding="utf-8")
        cleaned, hits = redact_text(text)
        if args.out:
            args.out.write_text(cleaned, encoding="utf-8")
            print(f"Redacted {len(hits)} item(s) -> {args.out}")
        else:
            print(cleaned, end="")
        return 0

    rows = generate_fixtures(count=args.count, seed=args.seed)
    if args.no_raw:
        for r in rows:
            r.pop("raw_sample", None)

    if args.format == "env":
        out = "\n".join(f'{r["env_var"]}="{r.get("raw_sample", r["redacted"])}"' for r in rows) + "\n"
    elif args.format == "log":
        out = "\n".join(f'INFO sample={r["id"]} kind={r["kind"]} value={r.get("raw_sample", r["redacted"])}' for r in rows) + "\n"
    else:
        out = json.dumps(rows, indent=2) + "\n"

    if args.out:
        args.out.write_text(out, encoding="utf-8")
        print(f"Wrote {len(rows)} fixture(s) to {args.out}")
    else:
        print(out, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

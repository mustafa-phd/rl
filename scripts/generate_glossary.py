#!/usr/bin/env python3
"""Deterministic generator for GLOSSARY.md from glossary.json."""

from __future__ import annotations

import argparse
import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks.arabic_glossary_registry import (  # noqa: E402
    load_glossary_manifest,
    render_glossary_markdown,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Render GLOSSARY.md deterministically from glossary.json."
    )
    parser.add_argument(
        "--manifest",
        type=pathlib.Path,
        default=REPO_ROOT / "glossary.json",
        help="Path to glossary.json manifest.",
    )
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        default=REPO_ROOT / "GLOSSARY.md",
        help="Path to output GLOSSARY.md.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify GLOSSARY.md matches glossary.json byte-for-byte without writing.",
    )
    args = parser.parse_args(argv)

    manifest = load_glossary_manifest(args.manifest)
    rendered = render_glossary_markdown(manifest)

    if args.check:
        if not args.output.is_file():
            print(f"ERROR: {args.output} does not exist.", file=sys.stderr)
            return 1
        current = args.output.read_text(encoding="utf-8")
        if current != rendered:
            print(
                f"ERROR: {args.output.name} is out of sync with {args.manifest.name}; "
                "run `python3 scripts/generate_glossary.py`.",
                file=sys.stderr,
            )
            return 1
        print(f"OK: {args.output.name} matches {args.manifest.name} byte-for-byte.")
        return 0

    args.output.write_text(rendered, encoding="utf-8")
    print(f"Generated {args.output} from {args.manifest}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

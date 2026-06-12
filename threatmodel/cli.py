"""Command-line interface."""
from __future__ import annotations
import argparse, json, sys, dataclasses
import yaml
from .model import generate
from .render import to_markdown
from . import __version__


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="threatmodel",
        description="Generate a STRIDE threat model (MITRE ATT&CK/ATLAS, OWASP LLM) from a system YAML.")
    p.add_argument("system", help="Path to system description YAML")
    p.add_argument("-o", "--output", help="Output file (default: stdout)")
    p.add_argument("--ai", action="store_true",
                   help="Include AI/LLM threats (OWASP LLM Top 10 + MITRE ATLAS)")
    p.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)

    try:
        with open(args.system, encoding="utf-8") as fh:
            system = yaml.safe_load(fh)
        findings = generate(system, include_ai=args.ai)
    except (OSError, ValueError, yaml.YAMLError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    if args.format == "json":
        out = json.dumps([dataclasses.asdict(f) for f in findings], indent=2)
    else:
        out = to_markdown(system, findings)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out)
        print(f"wrote {len(findings)} findings -> {args.output}", file=sys.stderr)
    else:
        print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

import argparse
import json
import sys

import requests

from . import __version__
from .findings import ORDER
from .report import html_report, print_report
from .scanner import scan


def build_parser():
    parser = argparse.ArgumentParser(prog="headerhawk", description="Passive web security scanner. Authorized use only.")
    parser.add_argument("url", help="Target URL, e.g. https://example.com")
    parser.add_argument("-o", "--output", help="Save report as JSON to this file")
    parser.add_argument("--html", help="Save report as HTML to this file")
    parser.add_argument("--fail-on", choices=["high", "medium", "low"], help="Exit with code 1 if a finding has this severity or worse")
    parser.add_argument("--brief", action="store_true", help="Hide the fix advice in the terminal output")
    parser.add_argument("--skip-files", action="store_true", help="Don't check for exposed files such as /.git/HEAD and /.env")
    parser.add_argument("--authorized", action="store_true", help="Confirm you own or have permission to test the target")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.authorized:
        parser.error("refusing to scan: pass --authorized to confirm you have permission to test this target")
    try:
        report = scan(args.url, check_files=not args.skip_files)
    except requests.RequestException as e:
        print(f"Request failed: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Scan cancelled", file=sys.stderr)
        return 130
    print_report(report, fixes=not args.brief)
    try:
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2)
            print(f"Saved JSON report to {args.output}")
        if args.html:
            with open(args.html, "w", encoding="utf-8") as fh:
                fh.write(html_report(report))
            print(f"Saved HTML report to {args.html}")
    except OSError as e:
        print(f"Could not save report: {e}", file=sys.stderr)
        return 2
    if args.fail_on and any(ORDER[f["severity"]] <= ORDER[args.fail_on] for f in report["findings"]):
        return 1
    return 0

import argparse
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor

import requests

from . import __version__
from .findings import ORDER
from .net import normalize_url, throttle
from .policy import CONFIG_NAME, EMPTY_CONFIG, PolicyError, apply_config, compare, load_baseline, load_config
from .report import html_report, print_overview, print_report
from .scanner import scan


def positive(value):
    try:
        number = int(value)
    except ValueError:
        number = 0
    if number < 1:
        raise argparse.ArgumentTypeError(f"must be a whole number of 1 or more, not '{value}'")
    return number


def build_parser():
    parser = argparse.ArgumentParser(prog="headerhawk", description="Passive web security scanner. Authorized use only.")
    parser.add_argument("url", nargs="?", help="Target URL, e.g. https://example.com")
    parser.add_argument("-f", "--targets", metavar="FILE", help="Scan every URL in this file (one per line, # for comments)")
    parser.add_argument("-o", "--output", metavar="FILE", help="Save the report as JSON to this file")
    parser.add_argument("--html", metavar="FILE", help="Save the report as HTML to this file")
    parser.add_argument("--fail-on", choices=["high", "medium", "low"], help="Exit with code 1 if a finding has this severity or worse")
    parser.add_argument("--baseline", metavar="FILE", help="Compare with an earlier JSON report: show and fail on new findings only")
    parser.add_argument("--config", metavar="FILE", help=f"Read ignore rules and severity changes from this file (default: {CONFIG_NAME})")
    parser.add_argument("--crawl", type=positive, default=1, metavar="N", help="Scan up to N pages per site by following links (default: 1)")
    parser.add_argument("--workers", type=positive, default=4, metavar="N", help="Scan up to N sites at the same time (default: 4)")
    parser.add_argument("--rate", type=positive, default=10, metavar="N",
                        help="Send at most N requests or TLS handshakes per second in total (default: 10)")
    parser.add_argument("--brief", action="store_true", help="Hide the fix advice in the terminal output")
    parser.add_argument("--skip-files", action="store_true", help="Don't request extra paths such as /.env and /.well-known/security.txt")
    parser.add_argument("--no-eol", action="store_true", help="Don't look up end-of-life dates on endoflife.date")
    parser.add_argument("--authorized", action="store_true", help="Confirm you own or have permission to test the targets")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def read_targets(args, parser):
    targets = [args.url] if args.url else []
    if args.targets:
        try:
            with open(args.targets, encoding="utf-8") as fh:
                targets += [line.strip() for line in fh if line.strip() and not line.strip().startswith("#")]
        except OSError as e:
            parser.error(f"could not read {args.targets}: {e.strerror}")
    if not targets:
        parser.error("give a URL to scan, or a file of URLs with --targets")
    return list(dict.fromkeys(map(normalize_url, targets)))


def load_policy(args):
    path = args.config or (CONFIG_NAME if os.path.exists(CONFIG_NAME) else None)
    config = load_config(path) if path else EMPTY_CONFIG
    return config, load_baseline(args.baseline) if args.baseline else None


def save(reports, args, multi):
    if args.output:
        data = {"headerhawk": __version__, "reports": reports} if multi else reports[0]
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        print(f"Saved JSON report to {args.output}")
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(html_report(reports))
        print(f"Saved HTML report to {args.html}")


def fails(report, level, baseline):
    return any(ORDER[f["severity"]] <= ORDER[level] and (baseline is None or f.get("new")) for f in report.get("findings", []))


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.authorized:
        parser.error("refusing to scan: pass --authorized to confirm you have permission to test these targets")
    targets, multi = read_targets(args, parser), args.targets is not None
    try:
        config, baseline = load_policy(args)
    except PolicyError as e:
        print(e, file=sys.stderr)
        return 2
    throttle.set_rate(args.rate)

    def run(target):
        try:
            return scan(target, check_files=not args.skip_files, crawl=args.crawl, check_eol=not args.no_eol)
        except requests.RequestException as e:
            return {"target": target, "error": str(e)}

    reports = []
    pool = ThreadPoolExecutor(max_workers=min(args.workers, len(targets)))
    try:
        for report in pool.map(run, targets):
            if "error" in report:
                where = f" for {report['target']}" if multi else ""
                print(f"Request failed{where}: {report['error']}", file=sys.stderr)
            else:
                for warning in apply_config(report, config):
                    print(f"Warning: {warning}", file=sys.stderr)
                if baseline is not None:
                    compare(report, baseline.get(report["target"]))
                print_report(report, fixes=not args.brief)
            reports.append(report)
    except KeyboardInterrupt:
        pool.shutdown(wait=False, cancel_futures=True)
        print("Scan cancelled", file=sys.stderr)
        return 130
    pool.shutdown()
    if not multi and "error" in reports[0]:
        return 2
    if multi:
        print_overview(reports)
    try:
        save(reports, args, multi)
    except OSError as e:
        print(f"Could not save report: {e}", file=sys.stderr)
        return 2
    if any("error" in r for r in reports):
        return 2
    return 1 if args.fail_on and any(fails(r, args.fail_on, baseline) for r in reports) else 0

import os
import re
import sys
from html import escape
from urllib.parse import urlparse

from .findings import count_severities
from .net import UA
from .rules import SITE_WIDE

CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")
COLORS = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[94m", "info": "\033[90m"}
GRADE_COLORS = {"A": "\033[92m", "B": "\033[92m", "C": "\033[93m", "D": "\033[93m", "F": "\033[91m"}
INDENT = " " * 23


def clean(text):
    return CONTROL_CHARS.sub("?", str(text))


def plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


def use_color(color):
    return sys.stdout.isatty() and "NO_COLOR" not in os.environ if color is None else color


def paint(text, code, color):
    return f"{code}{text}\033[0m" if color else text


def page_list(urls):
    paths = [urlparse(u).path or "/" for u in urls]
    return ", ".join(paths[:3]) + (f" and {len(paths) - 3} more" if len(paths) > 3 else "")


def found_on(f, pages):
    on = [] if f.get("check") in SITE_WIDE else [u for u in f.get("urls", []) if u in pages]
    return on if 0 < len(on) < len(pages) else []


def print_report(report, color=None, fixes=True):
    color = use_color(color)
    pages = report.get("pages", [])
    extra = f" · {plural(len(pages), 'page')}" if len(pages) > 1 else ""
    print(f"\nTarget: {clean(report['target'])} -> {clean(report['final_url'])} [{report['status'] or 'no response'}]{extra}\n")
    baseline = "fixed" in report
    shown = [f for f in report["findings"] if not baseline or f.get("new")]
    for f in shown:
        label = paint(f"[{f['severity'].upper():6}]", COLORS[f["severity"]], color)
        print(f"{label} {f['id']:13} {clean(f['message'])}")
        if fixes and f.get("fix"):
            print(INDENT + paint(f"Fix: {clean(f['fix'])}", "\033[2m", color))
        if found_on(f, pages):
            print(INDENT + f"Only on: {clean(page_list(found_on(f, pages)))}")
    if baseline:
        hidden = len(report["findings"]) - len(shown)
        if hidden:
            print(f"\n{plural(hidden, 'finding')} also in the baseline (hidden)")
        if report["fixed"]:
            print("\nFixed since the baseline:")
            for f in report["fixed"]:
                print(f"  {f['id']:13} {clean(f['message'])}")
    if report.get("ignored"):
        ids = ", ".join(dict.fromkeys(f["id"] for f in report["ignored"]))
        print(f"\nIgnored by config: {plural(len(report['ignored']), 'finding')} ({ids})")
    counts = count_severities(report["findings"])
    summary = f"\nSummary: {counts['high']} high, {counts['medium']} medium, {counts['low']} low"
    if baseline:
        summary += f" · {len(shown)} new, {len(report['fixed'])} fixed"
    print(summary)
    print(f"Grade: {paint(report['grade'], GRADE_COLORS[report['grade']], color)} ({report['score']}/100)\n")


def print_overview(reports, color=None):
    color = use_color(color)
    print("Overview")
    for r in reports:
        if "error" in r:
            print(f"  -  failed   {clean(r['target'])}")
        else:
            print(f"  {paint(r['grade'], GRADE_COLORS[r['grade']], color)}  {r['score']:>3}/100  {clean(r['target'])}")
    print()


CSS = """
:root { --bg: #f6f7f9; --card: #fff; --text: #1d2330; --muted: #667085; --line: #e4e7ec;
  --high: #c0262d; --medium: #b54708; --low: #175cd3; --info: #667085; --good: #067647; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #0f1218; --card: #181c25; --text: #e6e9ef; --muted: #98a2b3; --line: #2a303c;
    --high: #f97066; --medium: #fdb022; --low: #84adff; --info: #98a2b3; --good: #47cd89; } }
* { box-sizing: border-box; }
body { margin: 0; font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; background: var(--bg); color: var(--text); }
main { max-width: 960px; margin: 0 auto; padding: 40px 20px; }
a { color: inherit; }
section.report + section.report { margin-top: 56px; padding-top: 40px; border-top: 1px solid var(--line); }
header { display: flex; justify-content: space-between; align-items: flex-start; gap: 20px; margin-bottom: 28px; }
h1 { margin: 0 0 4px; font-size: 26px; }
h2 { margin: 28px 0 10px; font-size: 17px; }
.meta { color: var(--muted); margin: 0; word-break: break-all; }
.meta b { color: var(--text); font-weight: 600; }
.grade { flex: none; text-align: center; background: var(--card); border: 1px solid var(--line); border-top: 4px solid var(--c);
  border-radius: 10px; padding: 8px 20px; }
.grade .n { font-size: 40px; font-weight: 800; line-height: 1.1; color: var(--c); }
.grade .l { color: var(--muted); font-size: 12px; }
.grade-A, .grade-B { --c: var(--good); } .grade-C, .grade-D { --c: var(--medium); } .grade-F { --c: var(--high); }
.cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 28px; }
.card { background: var(--card); border: 1px solid var(--line); border-top: 4px solid var(--c); border-radius: 10px; padding: 14px 16px; }
.card .n { font-size: 30px; font-weight: 700; color: var(--c); }
.card .l { color: var(--muted); text-transform: uppercase; font-size: 12px; letter-spacing: .06em; }
.filters { display: flex; gap: 8px; margin-bottom: 12px; flex-wrap: wrap; }
.filters button { font: inherit; font-size: 13px; padding: 4px 12px; border-radius: 999px; border: 1px solid var(--line);
  background: var(--card); color: var(--text); cursor: pointer; }
.filters button.on { background: var(--text); color: var(--bg); border-color: var(--text); }
table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--line);
  border-radius: 10px; overflow: hidden; }
th, td { text-align: left; padding: 10px 14px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { font-size: 12px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }
tr:last-child td { border-bottom: 0; }
.badge { display: inline-block; min-width: 64px; text-align: center; font-size: 12px; font-weight: 700; padding: 2px 8px;
  border-radius: 6px; color: var(--c); border: 1px solid var(--c); }
.new-tag { font-size: 11px; font-weight: 700; color: var(--bg); background: var(--text); border-radius: 4px; padding: 1px 6px;
  margin-right: 6px; }
.rule { font-family: ui-monospace, Consolas, monospace; font-size: 13px; white-space: nowrap; }
.rule a { color: var(--muted); }
.cwe { display: block; font-size: 12px; color: var(--muted); }
.pages { display: block; color: var(--muted); font-size: 13px; }
details { margin-top: 4px; color: var(--muted); font-size: 14px; }
summary { cursor: pointer; width: fit-content; }
code { font-family: ui-monospace, Consolas, monospace; font-size: 13px; background: var(--bg); padding: 1px 4px; border-radius: 4px;
  overflow-wrap: anywhere; }
ul.plain { margin: 0; padding-left: 20px; color: var(--muted); }
.high { --c: var(--high); } .medium { --c: var(--medium); } .low { --c: var(--low); } .info { --c: var(--info); }
.overview td:first-child { font-weight: 800; }
footer { color: var(--muted); font-size: 13px; margin-top: 28px; }
@media (max-width: 640px) { .cards { grid-template-columns: repeat(2, 1fr); } }
@media print { .filters { display: none; } }
"""

JS = """
document.querySelectorAll("section.report").forEach(section => {
  const buttons = section.querySelectorAll(".filters button");
  buttons.forEach(b => b.onclick = () => {
    buttons.forEach(x => x.classList.toggle("on", x === b));
    section.querySelectorAll("tbody tr").forEach(r => r.hidden = b.dataset.f !== "all" && !r.classList.contains(b.dataset.f));
  });
});
window.onbeforeprint = () => document.querySelectorAll("details").forEach(d => d.open = true);
"""


def code_html(text):
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", escape(text))


def row_html(f, pages):
    tag = '<span class="new-tag">NEW</span>' if f.get("new") else ""
    cwe = f'<a class="cwe" href="https://cwe.mitre.org/data/definitions/{f["cwe"]}.html">CWE-{f["cwe"]}</a>' if f.get("cwe") else ""
    where = f'<span class="pages">Only on: {escape(page_list(found_on(f, pages)))}</span>' if found_on(f, pages) else ""
    fix = f'<details><summary>How to fix</summary>{code_html(f["fix"])}</details>' if f.get("fix") else ""
    return (f'<tr class="{f["severity"]}{" new" if f.get("new") else ""}"><td><span class="badge">{f["severity"].upper()}</span></td>'
            f'<td class="rule"><a href="{escape(f["docs"])}">{escape(f["id"])}</a>{cwe}</td>'
            f'<td>{tag}{escape(f["message"])}{where}{fix}</td></tr>')


def section_html(report, anchor):
    if "error" in report:
        return f'<section class="report" id="{anchor}"><h1>{escape(report["target"])}</h1><p class="meta">Scan failed: ' \
               f'{escape(report["error"])}</p></section>'
    findings, pages = report["findings"], report.get("pages", [])
    counts = count_severities(findings)
    cards = "".join(f'<div class="card {s}"><div class="n">{n}</div><div class="l">{s}</div></div>' for s, n in counts.items())
    new = sum(bool(f.get("new")) for f in findings)
    buttons = '<button class="on" data-f="all">All</button>' + "".join(
        f'<button data-f="{s}">{s.title()} ({n})</button>' for s, n in counts.items() if n)
    if "fixed" in report:
        buttons += f'<button data-f="new">New ({new})</button>'
    extra = ""
    if report.get("fixed"):
        items = "".join(f"<li>{escape(f['id'])}: {escape(f['message'])}</li>" for f in report["fixed"])
        extra += f'<h2>Fixed since the baseline ({len(report["fixed"])})</h2><ul class="plain">{items}</ul>'
    if report.get("ignored"):
        items = "".join(f"<li>{escape(f['id'])}: {escape(f['message'])} <i>({escape(f['reason'])})</i></li>" for f in report["ignored"])
        extra += f'<h2>Ignored by config ({len(report["ignored"])})</h2><ul class="plain">{items}</ul>'
    scanned = f" &middot; {plural(len(pages), 'page')}" if len(pages) > 1 else ""
    response = f"HTTP {report['status']}" if report["status"] else "no response"
    return f"""<section class="report" id="{anchor}">
<header>
<div>
<h1>Security scan report</h1>
<p class="meta"><b>{escape(report["target"])}</b> &rarr; {escape(report["final_url"])} &middot; {response}{scanned}
&middot; {escape(report["scanned_at"])}</p>
</div>
<div class="grade grade-{report["grade"]}"><div class="n">{report["grade"]}</div><div class="l">{report["score"]}/100</div></div>
</header>
<div class="cards">{cards}</div>
<div class="filters">{buttons}</div>
<table>
<thead><tr><th>Severity</th><th>Rule</th><th>Finding</th></tr></thead>
<tbody>{"".join(row_html(f, pages) for f in findings)}</tbody>
</table>
{extra}
</section>"""


def overview_row(i, r):
    grade, score = ("-", "failed") if "error" in r else (r["grade"], f"{r['score']}/100")
    return f'<tr><td>{grade}</td><td>{score}</td><td><a href="#site-{i}">{escape(r["target"])}</a></td></tr>'


def overview_html(reports):
    rows = "".join(overview_row(i, r) for i, r in enumerate(reports, 1))
    return f'<h1>Security scan of {plural(len(reports), "site")}</h1><table class="overview"><thead><tr><th>Grade</th><th>Score</th>' \
           f'<th>Site</th></tr></thead><tbody>{rows}</tbody></table><br><br>'


def html_report(reports):
    title = reports[0]["target"] if len(reports) == 1 else plural(len(reports), "site")
    overview = overview_html(reports) if len(reports) > 1 else ""
    sections = "\n".join(section_html(r, f"site-{i}") for i, r in enumerate(reports, 1))
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security report: {escape(title)}</title>
<style>{CSS}</style>
</head>
<body>
<main>
{overview}{sections}
<footer>Generated by {UA}. Passive checks only. Scan only systems you own or are authorized to test.</footer>
</main>
<script>{JS}</script>
</body>
</html>
"""

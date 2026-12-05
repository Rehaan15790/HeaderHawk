import os
import re
import sys
from html import escape

from .findings import count_severities
from .net import UA

CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")
COLORS = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[94m", "info": "\033[90m"}
GRADE_COLORS = {"A": "\033[92m", "B": "\033[92m", "C": "\033[93m", "D": "\033[93m", "F": "\033[91m"}


def clean(text):
    return CONTROL_CHARS.sub("?", str(text))


def print_report(report, color=None, fixes=True):
    if color is None:
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    print(f"\nTarget: {clean(report['target'])} -> {clean(report['final_url'])} [{report['status']}]\n")
    for f in report["findings"]:
        label = f"[{f['severity'].upper():6}]"
        if color:
            label = f"{COLORS[f['severity']]}{label}\033[0m"
        print(f"{label} {f['check']:10} {clean(f['message'])}")
        if fixes and f.get("fix"):
            fix = f"Fix: {clean(f['fix'])}"
            print(" " * 20 + (f"\033[2m{fix}\033[0m" if color else fix))
    counts = count_severities(report["findings"])
    print(f"\nSummary: {counts['high']} high, {counts['medium']} medium, {counts['low']} low")
    letter = f"{GRADE_COLORS[report['grade']]}{report['grade']}\033[0m" if color else report["grade"]
    print(f"Grade: {letter} ({report['score']}/100)\n")


CSS = """
:root { --bg: #f6f7f9; --card: #fff; --text: #1d2330; --muted: #667085; --line: #e4e7ec;
  --high: #c0262d; --medium: #b54708; --low: #175cd3; --info: #667085; --good: #067647; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #0f1218; --card: #181c25; --text: #e6e9ef; --muted: #98a2b3; --line: #2a303c;
    --high: #f97066; --medium: #fdb022; --low: #84adff; --info: #98a2b3; --good: #47cd89; } }
* { box-sizing: border-box; }
body { margin: 0; font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; background: var(--bg); color: var(--text); }
main { max-width: 960px; margin: 0 auto; padding: 40px 20px; }
header { display: flex; justify-content: space-between; align-items: flex-start; gap: 20px; margin-bottom: 28px; }
h1 { margin: 0 0 4px; font-size: 26px; }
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
.check { font-family: ui-monospace, Consolas, monospace; font-size: 13px; color: var(--muted); white-space: nowrap; }
details { margin-top: 4px; color: var(--muted); font-size: 14px; }
summary { cursor: pointer; width: fit-content; }
code { font-family: ui-monospace, Consolas, monospace; font-size: 13px; background: var(--bg); padding: 1px 4px; border-radius: 4px;
  overflow-wrap: anywhere; }
.high { --c: var(--high); } .medium { --c: var(--medium); } .low { --c: var(--low); } .info { --c: var(--info); }
footer { color: var(--muted); font-size: 13px; margin-top: 28px; }
@media (max-width: 640px) { .cards { grid-template-columns: repeat(2, 1fr); } }
@media print { .filters { display: none; } }
"""

JS = """
document.querySelectorAll(".filters button").forEach(b => b.onclick = () => {
  document.querySelectorAll(".filters button").forEach(x => x.classList.toggle("on", x === b));
  document.querySelectorAll("tbody tr").forEach(r => r.hidden = b.dataset.f !== "all" && !r.classList.contains(b.dataset.f));
});
window.onbeforeprint = () => document.querySelectorAll("details").forEach(d => d.open = true);
"""


def code_html(text):
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", escape(text))


def html_report(report):
    counts = count_severities(report["findings"])
    cards = "".join(f'<div class="card {s}"><div class="n">{n}</div><div class="l">{s}</div></div>' for s, n in counts.items())
    buttons = '<button class="on" data-f="all">All</button>' + "".join(
        f'<button data-f="{s}">{s.title()} ({n})</button>' for s, n in counts.items() if n)
    rows = "".join(
        f'<tr class="{f["severity"]}"><td><span class="badge">{f["severity"].upper()}</span></td>'
        f'<td class="check">{escape(f["check"])}</td><td>{escape(f["message"])}'
        + (f'<details><summary>How to fix</summary>{code_html(f["fix"])}</details>' if f.get("fix") else "")
        + "</td></tr>"
        for f in report["findings"])
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security report: {escape(report["target"])}</title>
<style>{CSS}</style>
</head>
<body>
<main>
<header>
<div>
<h1>Security scan report</h1>
<p class="meta"><b>{escape(report["target"])}</b> &rarr; {escape(report["final_url"])} &middot; HTTP {report["status"]}
&middot; {escape(report["scanned_at"])}</p>
</div>
<div class="grade grade-{report["grade"]}"><div class="n">{report["grade"]}</div><div class="l">{report["score"]}/100</div></div>
</header>
<div class="cards">{cards}</div>
<div class="filters">{buttons}</div>
<table>
<thead><tr><th>Severity</th><th>Check</th><th>Finding</th></tr></thead>
<tbody>{rows}</tbody>
</table>
<footer>Generated by {UA}. Passive checks only. Scan only systems you own or are authorized to test.</footer>
</main>
<script>{JS}</script>
</body>
</html>
"""

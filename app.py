#!/usr/bin/env python3
"""Local Flask dashboard for FileWatch event logs."""

from pathlib import Path
from flask import Flask, render_template_string
from filewatch import read_events

BASE_DIR = Path(__file__).resolve().parent
LOG_PATH = BASE_DIR / "filewatch.log"
app = Flask(__name__)

PAGE = r'''<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>FileWatch Dashboard</title>
  <style>
    :root { color-scheme: light; --ink:#172033; --muted:#64748b; --line:#e2e8f0; --paper:#f8fafc; }
    * { box-sizing:border-box; }
    body { margin:0; font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif; background:var(--paper); color:var(--ink); }
    main { max-width:1050px; margin:36px auto; padding:0 18px 40px; }
    header { display:flex; justify-content:space-between; align-items:flex-end; gap:18px; flex-wrap:wrap; margin-bottom:22px; }
    h1 { margin:0; font-size:30px; } h2 { margin:0 0 14px; font-size:18px; }
    p { color:var(--muted); margin:5px 0 0; }
    .pill { background:#e0f2fe; color:#075985; padding:5px 10px; border-radius:99px; font-size:12px; font-weight:700; }
    .grid { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:12px; margin:18px 0; }
    .card, section { background:white; border:1px solid var(--line); border-radius:14px; padding:18px; }
    .number { display:block; font-size:30px; font-weight:750; margin-top:6px; }
    .muted { color:var(--muted); font-size:13px; }
    .bars { display:grid; gap:12px; }
    .bar-row { display:grid; grid-template-columns:90px 1fr 40px; gap:10px; align-items:center; font-size:13px; }
    .track { background:#eef2f7; height:10px; border-radius:99px; overflow:hidden; }
    .fill { background:#64748b; height:100%; border-radius:99px; }
    .table-wrap { overflow-x:auto; }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th,td { padding:10px 8px; border-bottom:1px solid var(--line); text-align:left; vertical-align:top; }
    th { color:var(--muted); font-weight:650; }
    code { overflow-wrap:anywhere; }
    .event { font-weight:750; text-transform:uppercase; font-size:11px; letter-spacing:.04em; }
    .empty { padding:20px; color:var(--muted); text-align:center; }
    footer { margin-top:18px; color:var(--muted); font-size:12px; }
    @media(max-width:650px) { .grid { grid-template-columns:repeat(2,minmax(0,1fr)); } h1 {font-size:25px;} }
  </style>
</head>
<body><main>
  <header>
    <div><h1>FileWatch</h1><p>Local file integrity monitoring dashboard</p></div>
    <span class="pill">LOCAL DASHBOARD</span>
  </header>
  <div class="muted">Events are read from <code>filewatch.log</code>. Refresh this page to see new entries.</div>
  <div class="grid">
    {% for label, value in counts.items() %}
    <div class="card"><span class="muted">{{ label|title }}</span><span class="number">{{ value }}</span></div>
    {% endfor %}
  </div>
  <section style="margin-bottom:16px">
    <h2>Events by type</h2>
    <div class="bars">
      {% for item in bars %}
      <div class="bar-row"><span>{{ item.name|title }}</span><div class="track"><div class="fill" style="width:{{ item.percent }}%"></div></div><strong>{{ item.count }}</strong></div>
      {% endfor %}
    </div>
  </section>
  <section>
    <h2>Recent activity</h2>
    {% if events %}
    <div class="table-wrap"><table>
      <thead><tr><th>Time</th><th>Event</th><th>File / details</th></tr></thead>
      <tbody>{% for event in events %}
        <tr><td>{{ event.timestamp or '—' }}</td><td class="event">{{ event.event or '—' }}</td><td><code>{{ event.path or event.message or '—' }}</code></td></tr>
      {% endfor %}</tbody>
    </table></div>
    {% else %}<div class="empty">No events yet. Create a baseline, then run a check or start monitoring.</div>{% endif %}
  </section>
  <footer>For learning and authorized monitoring only. The dashboard binds to localhost and is not intended to be exposed to a public network.</footer>
</main></body></html>'''


@app.get("/")
def index():
    all_events = read_events(LOG_PATH)
    event_types = ("added", "modified", "deleted", "error")
    counts = {name: sum(1 for event in all_events if event.get("event") == name)
              for name in event_types}
    largest = max(counts.values(), default=0) or 1
    bars = [
        {"name": name, "count": count, "percent": round(count / largest * 100)}
        for name, count in counts.items()
    ]
    return render_template_string(PAGE, counts=counts, bars=bars,
                                  events=list(reversed(all_events[-50:])))


if __name__ == "__main__":
    # Keep the dashboard accessible only from this computer.
    app.run(host="127.0.0.1", port=5000, debug=False)

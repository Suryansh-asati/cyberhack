#!/usr/bin/env python3
"""Generate a standalone HTML report from CyberShield JSONL post metadata."""

from __future__ import annotations

import argparse
import base64
import html
import json
import mimetypes
import os
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path, PureWindowsPath
from typing import Any


DEFAULT_METADATA = Path("demo_run/metadata.jsonl")
DEFAULT_OUTPUT = Path("demo_run/cybershield_report.html")
CLASSIFICATIONS = ("SAFE", "HARMFUL", "REVIEW")
IMAGE_MIME_TYPES = {"image/png", "image/jpeg", "image/gif", "image/webp"}


def display_value(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (str, int, float, bool)):
        return str(value)
    return json.dumps(value, ensure_ascii=False)


def load_records(metadata_path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with metadata_path.open("r", encoding="utf-8-sig") as metadata_file:
        for line_number, line in enumerate(metadata_file, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as error:
                print(
                    f"Warning: skipped invalid JSON on line {line_number}: {error}",
                    file=sys.stderr,
                )
                continue
            if not isinstance(record, dict):
                print(
                    f"Warning: skipped non-object JSON on line {line_number}.",
                    file=sys.stderr,
                )
                continue
            records.append(record)
    return records


def get_post_timestamp(record: dict[str, Any]) -> float | None:
    """Extract a post's creation timestamp."""
    for key in (
        "created_at",
        "createdAt",
        "post_created_at",
        "timestamp",
        "date",
    ):
        value = record.get(key)

        if value is None or value == "":
            continue

        try:
            # Unix timestamp (seconds or milliseconds)
            if isinstance(value, (int, float)):
                timestamp = float(value)
                if timestamp > 1e12:
                    timestamp /= 1000
                return timestamp

            value = str(value).strip()

            # Numeric timestamp stored as a string
            try:
                timestamp = float(value)
                if timestamp > 1e12:
                    timestamp /= 1000
                return timestamp
            except ValueError:
                pass

            # ISO 8601 date, including timestamps ending in Z
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

            return parsed.timestamp()

        except (ValueError, TypeError, OverflowError, OSError):
            continue

    return None


def sort_records_newest_first(
    records: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Sort newest posts first; posts without dates go last."""
    return sorted(
        records,
        key=lambda record: (
            get_post_timestamp(record) is not None,
            get_post_timestamp(record) or 0,
        ),
        reverse=True,
    )


def classification(record: dict[str, Any]) -> str:
    value = record.get("status", record.get("classification"))
    label = display_value(value).strip().upper()
    return label or "UNCLASSIFIED"


def find_value(record: dict[str, Any], *keys: str) -> str:
    for key in keys:
        value = display_value(record.get(key)).strip()
        if value:
            return value
    return ""


def screenshot_candidates(raw_path: str, metadata_path: Path) -> list[Path]:
    normalized = raw_path.replace("\\", os.sep)
    path = Path(normalized).expanduser()
    if path.is_absolute() or PureWindowsPath(raw_path).is_absolute():
        return [path]

    metadata_dir = metadata_path.parent.resolve()
    candidates = [metadata_dir / path]

    # Some scraper records store "demo_run\\image.png" even when the metadata
    # file itself is already in demo_run/.
    if path.parts and path.parts[0] == metadata_dir.name:
        candidates.append(metadata_dir.parent / path)

    candidates.append(Path.cwd() / path)
    return candidates


def embed_screenshot(record: dict[str, Any], metadata_path: Path) -> tuple[str, str]:
    for field in ("screenshot", "flagged_screenshot"):
        raw_path = display_value(record.get(field)).strip()
        if not raw_path:
            continue

        for candidate in screenshot_candidates(raw_path, metadata_path):
            try:
                if not candidate.is_file():
                    continue
                mime_type, _ = mimetypes.guess_type(candidate.name)
                if mime_type not in IMAGE_MIME_TYPES:
                    print(
                        f"Warning: unsupported screenshot type: {candidate}",
                        file=sys.stderr,
                    )
                    break
                image_data = base64.b64encode(candidate.read_bytes()).decode("ascii")
                return f"data:{mime_type};base64,{image_data}", candidate.name
            except OSError as error:
                print(f"Warning: could not read screenshot {candidate}: {error}", file=sys.stderr)
                break

    return "", ""


def render_report(records: list[dict[str, Any]], metadata_path: Path) -> str:
    statuses = [classification(record) for record in records]
    counts = Counter(statuses)
    total = len(records)
    screenshots_embedded = 0

    stat_cards = [
        ("Total analyzed", total, "total"),
        ("SAFE", counts["SAFE"], "safe"),
        ("HARMFUL", counts["HARMFUL"], "harmful"),
    ]
    if counts["REVIEW"]:
        stat_cards.append(("REVIEW", counts["REVIEW"], "review"))

    stats_html = "".join(
        f'<div class="stat-card {style}"><span>{html.escape(label)}</span>'
        f'<strong>{count}</strong></div>'
        for label, count, style in stat_cards
    )

    distribution_labels = list(CLASSIFICATIONS)
    distribution_labels.extend(
        label for label in counts if label not in CLASSIFICATIONS
    )
    distribution_html = []
    for label in distribution_labels:
        count = counts[label]
        percentage = (count / total * 100) if total else 0
        style = label.lower() if label in CLASSIFICATIONS else "unclassified"
        distribution_html.append(
            '<div class="distribution-row">'
            f'<span>{html.escape(label)}</span>'
            '<div class="bar-track"><div class="bar '
            f'{style}" style="width:{percentage:.2f}%"></div></div>'
            f'<span class="count">{count} <small>({percentage:.1f}%)</small></span>'
            "</div>"
        )

    cards_html = []
    filter_statuses = sorted(set(statuses))
    for record, status in zip(records, statuses):
        css_status = status.lower() if status in CLASSIFICATIONS else "unclassified"
        username = find_value(record, "user", "username") or "Unknown"
        post_text = find_value(record, "text", "post_text")
        reason = find_value(record, "flag_reason", "detection_reason", "reason")
        confidence = find_value(
            record, "flag_score", "confidence_score", "confidence", "score"
        )
        image_src, image_name = embed_screenshot(record, metadata_path)
        if image_src:
            screenshots_embedded += 1
            evidence_html = (
                '<figure class="evidence">'
                f'<img src="{image_src}" alt="Screenshot evidence: '
                f'{html.escape(image_name, quote=True)}" loading="lazy">'
                f'<figcaption>{html.escape(image_name)}</figcaption></figure>'
            )
        else:
            evidence_html = (
                '<p class="no-evidence">No screenshot evidence available for this post.</p>'
            )

        details = []
        if reason:
            details.append(
                f'<div><dt>Detection reason</dt><dd>{html.escape(reason)}</dd></div>'
            )
        if confidence:
            details.append(
                f'<div><dt>Confidence score</dt><dd>{html.escape(confidence)}</dd></div>'
            )
        details_html = (
            f'<dl class="details">{"".join(details)}</dl>' if details else ""
        )

        cards_html.append(
            f'<article class="post-card {css_status}" '
            f'data-status="{html.escape(status, quote=True)}">'
            '<div class="card-heading">'
            f'<span class="status-pill">{html.escape(status)}</span>'
            '<span class="source-tag">LIVE X COLLECTION</span>'
            "</div>"
            '<div class="username-label">USERNAME</div>'
            f'<h3>{html.escape(username)}</h3>'
            '<div class="post-text">'
            f'{html.escape(post_text) if post_text else "<em>No post text provided.</em>"}'
            "</div>"
            f"{details_html}{evidence_html}</article>"
        )

    if total == 0:
        cards_html.append(
            '<div class="empty-state">No posts were found in this metadata file.</div>'
        )

    filter_options = "".join(
        f'<option value="{html.escape(status, quote=True)}">'
        f"{html.escape(status)}</option>"
        for status in filter_statuses
    )
    generated_at = datetime.now().astimezone().isoformat(timespec="seconds")
    screenshot_note = (
        f"{screenshots_embedded} screenshot(s) embedded."
        if screenshots_embedded
        else "No screenshots are available for these records."
    )
    filter_options_html = '<option value="all">All classifications</option>' + filter_options

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline';">
  <title>CyberShield | X Collection Report</title>
  <style>
    :root {{
      color-scheme: dark;
      --bg: #07111f;
      --panel: #101d2e;
      --panel-2: #142338;
      --line: #26384d;
      --text: #e7eef8;
      --muted: #91a2b8;
      --cyan: #45d6d0;
      --green: #39d98a;
      --red: #ff6577;
      --amber: #f4bd50;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: radial-gradient(ellipse at 12% 0%, #142b42 0, transparent 38%), var(--bg);
      color: var(--text);
      font: 15px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif;
    }}
    .shell {{ width: min(1120px, calc(100% - 36px)); margin: 0 auto; padding: 38px 0 64px; }}
    header {{ display: flex; justify-content: space-between; gap: 24px; align-items: flex-start; margin-bottom: 28px; }}
    .eyebrow, .username-label {{ color: var(--cyan); font-size: .73rem; font-weight: 750; letter-spacing: .14em; }}
    h1 {{ font-size: clamp(2rem, 5vw, 3.2rem); line-height: 1.08; letter-spacing: -.04em; margin: 8px 0; }}
    .subtitle, .muted {{ color: var(--muted); }}
    .report-meta {{ text-align: right; color: var(--muted); font-size: .85rem; white-space: nowrap; }}
    .source-badge {{ display: inline-flex; gap: 8px; align-items: center; border: 1px solid #285665; border-radius: 999px; padding: 7px 12px; color: #a4f3e8; background: #102b38; font-size: .78rem; font-weight: 700; }}
    .source-badge:before {{ content: ""; width: 7px; height: 7px; background: var(--cyan); border-radius: 50%; box-shadow: 0 0 12px var(--cyan); }}
    .section {{ margin-top: 24px; }}
    .section-title {{ font-size: 1.05rem; margin: 0 0 12px; }}
    .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(155px, 1fr)); gap: 12px; }}
    .stat-card, .panel, .post-card {{ background: linear-gradient(145deg, #132238, var(--panel)); border: 1px solid var(--line); border-radius: 15px; }}
    .stat-card {{ padding: 18px 20px; display: flex; flex-direction: column; gap: 4px; color: var(--muted); }}
    .stat-card strong {{ font-size: 2rem; line-height: 1.15; color: var(--text); }}
    .stat-card.safe strong {{ color: var(--green); }}
    .stat-card.harmful strong {{ color: var(--red); }}
    .stat-card.review strong {{ color: var(--amber); }}
    .panel {{ padding: 20px; }}
    .distribution-row {{ display: grid; grid-template-columns: 108px minmax(80px, 1fr) 100px; gap: 12px; align-items: center; margin: 12px 0; font-size: .88rem; }}
    .bar-track {{ height: 9px; overflow: hidden; border-radius: 99px; background: #25364b; }}
    .bar {{ height: 100%; min-width: 0; border-radius: inherit; background: var(--muted); }}
    .bar.safe {{ background: var(--green); }}
    .bar.harmful {{ background: var(--red); }}
    .bar.review {{ background: var(--amber); }}
    .bar.unclassified {{ background: #9aa8bb; }}
    .count {{ text-align: right; color: var(--text); font-variant-numeric: tabular-nums; }}
    .count small {{ color: var(--muted); }}
    .report-note {{ color: var(--muted); margin: 14px 0 0; font-size: .85rem; }}
    .toolbar {{ display: flex; flex-wrap: wrap; gap: 10px; margin: 16px 0; }}
    input, select {{ color: var(--text); background: #0c1929; border: 1px solid var(--line); border-radius: 9px; padding: 10px 12px; font: inherit; }}
    input {{ flex: 1 1 260px; }}
    select {{ flex: 0 1 220px; }}
    input:focus, select:focus {{ outline: 2px solid #45d6d055; border-color: var(--cyan); }}
    .posts {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 430px), 1fr)); gap: 14px; }}
    .post-card {{ padding: 18px; min-width: 0; }}
    .post-card.safe {{ border-top: 3px solid var(--green); }}
    .post-card.harmful {{ border-top: 3px solid var(--red); }}
    .post-card.review {{ border-top: 3px solid var(--amber); }}
    .card-heading {{ display: flex; justify-content: space-between; gap: 10px; align-items: center; margin-bottom: 16px; }}
    .status-pill {{ padding: 4px 10px; border-radius: 999px; font-weight: 800; font-size: .73rem; letter-spacing: .07em; background: #28374a; color: #d3deeb; }}
    .safe .status-pill {{ color: #9bf0c4; background: #12392e; }}
    .harmful .status-pill {{ color: #ffadb6; background: #421f2a; }}
    .review .status-pill {{ color: #ffdb8d; background: #40331b; }}
    .source-tag {{ color: var(--muted); font-size: .66rem; letter-spacing: .1em; }}
    h3 {{ margin: 2px 0 14px; font-size: 1.05rem; overflow-wrap: anywhere; }}
    .post-text {{ white-space: pre-wrap; overflow-wrap: anywhere; color: #d5dfec; background: #0b1726; border: 1px solid #1e3044; border-radius: 10px; padding: 13px; }}
    .post-text em {{ color: var(--muted); }}
    .details {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin: 14px 0 0; }}
    .details div {{ min-width: 0; }}
    dt {{ color: var(--muted); font-size: .72rem; text-transform: uppercase; letter-spacing: .08em; }}
    dd {{ margin: 3px 0 0; overflow-wrap: anywhere; }}
    .evidence {{ margin: 16px 0 0; }}
    .evidence img {{ display: block; max-width: 100%; max-height: 420px; margin: 0 auto; object-fit: contain; border-radius: 9px; border: 1px solid var(--line); }}
    figcaption {{ margin-top: 6px; color: var(--muted); font-size: .75rem; overflow-wrap: anywhere; }}
    .no-evidence {{ margin: 16px 0 0; padding: 10px 12px; border: 1px dashed #34465b; border-radius: 9px; color: var(--muted); font-size: .83rem; }}
    .empty-state {{ grid-column: 1 / -1; color: var(--muted); text-align: center; padding: 40px 18px; border: 1px dashed var(--line); border-radius: 15px; }}
    footer {{ margin-top: 28px; border-top: 1px solid var(--line); padding-top: 14px; color: var(--muted); font-size: .78rem; }}
    @media (max-width: 620px) {{
      .shell {{ width: min(100% - 24px, 1120px); padding-top: 24px; }}
      header {{ flex-direction: column; }}
      .report-meta {{ text-align: left; white-space: normal; }}
      .distribution-row {{ grid-template-columns: 84px minmax(60px, 1fr) 80px; gap: 8px; }}
    }}
  </style>
</head>
<body>
  <main class="shell">
    <header>
      <div>
        <div class="eyebrow">CYBERSHIELD / COLLECTION INTELLIGENCE</div>
        <h1>X Collection Report</h1>
        <div class="subtitle">Post classifications and available evidence</div>
      </div>
      <div class="report-meta">
        <div class="source-badge">LIVE X COLLECTION</div>
        <div style="margin-top:10px">Generated {html.escape(generated_at)}</div>
      </div>
    </header>

    <section class="section" aria-labelledby="summary-title">
      <h2 class="section-title" id="summary-title">Dashboard summary</h2>
      <div class="stats">{stats_html}</div>
    </section>

    <section class="section panel" aria-labelledby="distribution-title">
      <h2 class="section-title" id="distribution-title">Classification distribution</h2>
      {"".join(distribution_html)}
      <p class="report-note">{html.escape(screenshot_note)}</p>
    </section>

    <section class="section" aria-labelledby="posts-title">
      <h2 class="section-title" id="posts-title">Individual posts</h2>
      <div class="toolbar">
        <select id="classification-filter" aria-label="Filter by classification">
          {filter_options_html}
        </select>
        <input id="post-search" type="search" placeholder="Search username or post text" aria-label="Search posts">
      </div>
      <div class="posts" id="posts">
        {"".join(cards_html)}
      </div>
    </section>

    <footer>Source: live X collection metadata. This report displays recorded fields only; no additional analysis is inferred.</footer>
  </main>
  <script>
    const statusFilter = document.getElementById("classification-filter");
    const searchInput = document.getElementById("post-search");
    const postCards = Array.from(document.querySelectorAll(".post-card"));
    function filterPosts() {{
      const selectedStatus = statusFilter.value;
      const query = searchInput.value.trim().toLocaleLowerCase();
      postCards.forEach((card) => {{
        const statusMatches = selectedStatus === "all" || card.dataset.status === selectedStatus;
        const textMatches = !query || card.textContent.toLocaleLowerCase().includes(query);
        card.hidden = !(statusMatches && textMatches);
      }});
    }}
    statusFilter.addEventListener("change", filterPosts);
    searchInput.addEventListener("input", filterPosts);
  </script>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build a standalone HTML report from CyberShield JSONL metadata."
    )
    parser.add_argument(
        "metadata",
        nargs="?",
        type=Path,
        default=DEFAULT_METADATA,
        help=f"input JSONL path (default: {DEFAULT_METADATA})",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"HTML report path (default: {DEFAULT_OUTPUT})",
    )
    args = parser.parse_args()

    try:
        records = load_records(args.metadata)
        records = sort_records_newest_first(records)
    except OSError as error:
        print(f"Error: could not read metadata file {args.metadata}: {error}", file=sys.stderr)
        return 1

    report_html = render_report(records, args.metadata)
    try:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(report_html, encoding="utf-8")
    except OSError as error:
        print(f"Error: could not write report {args.output}: {error}", file=sys.stderr)
        return 1

    print(
        f"Generated {args.output} from {len(records)} post(s); "
        f"{report_html.count('data:image/')} screenshot(s) embedded."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

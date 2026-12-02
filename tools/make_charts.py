"""Draw the README result charts as SVG files in docs/.

The numbers are copied from the "Real-world results" tables in README.md
(`siem stats --days 30` on 2026-12-02, covering 2026-11-19 to 2026-12-02).
Each chart is written twice, for GitHub's light and dark themes; the README
picks one with <picture> and prefers-color-scheme.

    python tools/make_charts.py            # writes docs/*.svg

Standard library only.
"""

from __future__ import annotations

import argparse
from html import escape
from pathlib import Path

PERIOD = "2026-11-19 to 2026-12-02"

USERNAMES = [
    ("root", 3591),
    ("admin", 815),
    ("user", 773),
    ("ubuntu", 770),
    ("debian", 515),
    ("test", 66),
    ("ftpuser", 39),
    ("ubnt", 32),
    ("oracle", 31),
    ("test1", 27),
]

ALERTS_BY_RULE = [
    ("Known scanner user-agent", 418),
    ("Sensitive file probe", 236),
    ("Remote code execution probe", 44),
    ("Path traversal attempt", 35),
    ("Web directory scanning (many 404s)", 25),
    ("SSH brute force", 23),
    ("SSH username enumeration", 12),
]

# Share of suspicious events, top ten countries.
COUNTRIES = [
    ("China", 20.8),
    ("United States", 19.2),
    ("Belgium", 12.1),
    ("Netherlands", 9.4),
    ("France", 4.3),
    ("Germany", 3.8),
    ("India", 3.3),
    ("Sweden", 2.8),
    ("Australia", 2.7),
    ("Andorra", 2.1),
]

THEMES = {
    # Transparent background: GitHub's page (#ffffff / #0d1117) shows through.
    "light": {"bar": "#257de0", "text": "#1f2328", "muted": "#59636e", "rule": "#d1d9e0"},
    "dark": {"bar": "#338ced", "text": "#e6edf3", "muted": "#9198a1", "rule": "#3d444d"},
}

SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"
MONO = "ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, 'Liberation Mono', monospace"

WIDTH = 760
ROW = 28
BAR = 16
TOP = 64
PAD = 8


def bar_path(x: float, y: float, w: float, h: float, r: float = 4) -> str:
    """Bar with a rounded data end and a square baseline end."""
    r = min(r, w, h / 2)
    return (
        f"M{x:.1f},{y:.1f}h{w - r:.1f}a{r},{r} 0 0 1 {r},{r}v{h - 2 * r:.1f}"
        f"a{r},{r} 0 0 1 {-r},{r}h{-(w - r):.1f}z"
    )


def chart(
    title: str,
    subtitle: str,
    rows: list[tuple[str, float]],
    theme: dict[str, str],
    *,
    label_width: int,
    fmt=lambda v: f"{v:,}",
    mono_labels: bool = False,
) -> str:
    height = TOP + len(rows) * ROW + PAD
    x0 = PAD + label_width
    value_room = 64
    span = WIDTH - x0 - value_room - PAD
    top = max(v for _, v in rows)
    font = MONO if mono_labels else SANS

    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" '
        f'viewBox="0 0 {WIDTH} {height}" role="img" aria-label="{escape(title)}">',
        f"<title>{escape(title)}, {escape(subtitle)}</title>",
        f'<text x="{PAD}" y="22" font-family="{SANS}" font-size="15" font-weight="600" '
        f'fill="{theme["text"]}">{escape(title)}</text>',
        f'<text x="{PAD}" y="42" font-family="{SANS}" font-size="12.5" '
        f'fill="{theme["muted"]}">{escape(subtitle)}</text>',
    ]
    for i, (label, value) in enumerate(rows):
        y = TOP + i * ROW
        cy = y + ROW / 2
        w = max(span * value / top, 2)
        out.append(
            f'<text x="{x0 - 12}" y="{cy:.1f}" dy="0.35em" text-anchor="end" '
            f'font-family="{font}" font-size="13" fill="{theme["text"]}">{escape(label)}</text>'
        )
        out.append(f'<path d="{bar_path(x0, cy - BAR / 2, w, BAR)}" fill="{theme["bar"]}"/>')
        out.append(
            f'<text x="{x0 + w + 8:.1f}" y="{cy:.1f}" dy="0.35em" font-family="{SANS}" '
            f'font-size="12.5" fill="{theme["muted"]}">{fmt(value)}</text>'
        )
    # Baseline: the only axis ink.
    out.append(
        f'<line x1="{x0}" y1="{TOP - 2}" x2="{x0}" y2="{TOP + len(rows) * ROW + 2}" '
        f'stroke="{theme["rule"]}" stroke-width="1"/>'
    )
    out.append("</svg>")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "docs"))
    args = p.parse_args(argv)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    total_ssh = 8398
    specs = {
        "usernames": dict(
            title="Most-tried SSH usernames",
            subtitle=f"Login attempts, {PERIOD} ({total_ssh:,} in total)",
            rows=USERNAMES,
            label_width=110,
            mono_labels=True,
        ),
        "alerts": dict(
            title="Alerts by rule",
            subtitle=f"{sum(v for _, v in ALERTS_BY_RULE):,} alerts, {PERIOD}",
            rows=ALERTS_BY_RULE,
            label_width=260,
        ),
        "countries": dict(
            title="Suspicious events by source country",
            subtitle=f"Share of the total, top ten countries, {PERIOD}",
            rows=COUNTRIES,
            label_width=130,
            fmt=lambda v: f"{v:.1f}%",
        ),
    }
    for name, spec in specs.items():
        for mode, theme in THEMES.items():
            path = out / f"chart-{name}-{mode}.svg"
            path.write_text(chart(theme=theme, **spec), encoding="utf-8")
            print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

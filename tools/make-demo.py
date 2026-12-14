#!/usr/bin/env python3
"""Render the README demo (docs/media/demo.svg): an animated terminal session that runs
`rollover scan` and `rollover diff` on the real OpenWrt 21.02.7 and 22.03.5 armvirt/32
root file system images.

    python3 corpus/openwrt.py --require          # downloads and checks the two images
    cargo build --release --locked -p rollover
    python3 tools/make-demo.py [--rollover target/release/rollover] [-o docs/media/demo.svg]

The script runs the commands shown in the animation for real (in a scratch directory
holding copies of the images, so the file names on screen are the real ones) and
renders their actual output. Only the timing is compressed: the typing speed and the
pause that stands for the scan's run time (about 9 s) are fixed. Scanning the images
needs bubblewrap and unblob (docs/USER-GUIDE.md section 1). Standard library only.
"""
import argparse
import html
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
IMAGES = REPO / "corpus" / "out" / "openwrt"
OLD = "openwrt-21.02.7-armvirt-32-rootfs-squashfs.img.gz"
NEW = "openwrt-22.03.5-armvirt-32-rootfs-squashfs.img.gz"

COLS, ROWS = 104, 33
CW, LH, PAD, BAR = 8.4, 18.0, 14, 30  # char width, line height, padding, title bar
FONT = 14

# (command shown and run, lines of output to show, pause before output in seconds,
# clear the screen before the command)
SESSION = [
    (f"rollover scan {OLD} | head -n 27", 27, 2.2, False),
    ("rollover scan --format json -o 21.02 " + OLD + " >/dev/null", 0, 1.6, True),
    ("rollover scan --format json -o 22.03 " + NEW + " >/dev/null", 0, 1.6, False),
    ("rollover diff 21.02/report.json 22.03/report.json | head -n 13", 13, 0.8, False),
]


def run_session(rollover, workdir):
    outputs = []
    env = dict(os.environ, COLUMNS=str(COLS), LC_ALL="C")
    for cmd, keep, _, _ in SESSION:
        shown = cmd.replace("rollover ", f"{rollover} ", 1)
        r = subprocess.run(["sh", "-c", shown], cwd=workdir, env=env, capture_output=True, text=True)
        if r.returncode not in (0, 1) and keep:
            sys.exit(f"make-demo: `{cmd}` failed:\n{r.stderr}")
        outputs.append(r.stdout.splitlines()[:keep])
    return outputs


def wrap(line):
    if not line:
        return [""]
    return [line[i : i + COLS] for i in range(0, len(line), COLS)]


def build_timeline(outputs):
    """Screens of (row, text, kind, start); a screen is cleared before the next command
    whose output would not fit."""
    t = 0.6
    screens, rows = [], []

    def flush(end):
        if rows:
            screens.append((rows[:], end))
            rows.clear()

    for (cmd, _, pause, clear), out in zip(SESSION, outputs):
        need = len(wrap("$ " + cmd)) + sum(len(wrap(x)) for x in out)
        if rows and (clear or len(rows) + need > ROWS):
            t += 2.8  # hold the full screen before clearing it
            flush(t)
            t += 0.3
        # type the command a few characters at a time
        prompt_row = len(rows)
        steps = max(1, len(cmd) // 3)
        typed = []
        for i in range(1, steps + 1):
            typed.append((cmd[: len(cmd) * i // steps], t))
            t += 0.045
        rows.append(("cmd", prompt_row, typed))
        t += pause
        for line in out:
            for part in wrap(line):
                rows.append(("out", len(rows), [(part, t)]))
            t += 0.06
        t += 0.6
    t += 5.0
    flush(t)
    return screens, t + 0.5


def esc(s):
    return html.escape(s, quote=False).replace(" ", " ")


def render(screens, total):
    width = int(PAD * 2 + COLS * CW)
    height = int(BAR + PAD * 2 + ROWS * LH)
    css, body = [], []
    n = 0

    def anim(start, end):
        nonlocal n
        n += 1
        a, b = 100 * start / total, 100 * end / total
        css.append(
            f"@keyframes k{n}{{0%,{a:.3f}%{{opacity:0}}{a + 0.001:.3f}%,{b:.3f}%{{opacity:1}}"
            f"{b + 0.001:.3f}%,100%{{opacity:0}}}}.k{n}{{animation-name:k{n}}}"
        )
        return f"k{n}"

    for rows, end in screens:
        for kind, row, steps in rows:
            y = BAR + PAD + (row + 1) * LH - 4
            for i, (text, start) in enumerate(steps):
                stop = steps[i + 1][1] if i + 1 < len(steps) else end
                cls = anim(start, stop)
                if kind == "cmd":
                    caret = "█" if i + 1 < len(steps) else ""
                    body.append(
                        f'<text class="a {cls}" x="{PAD}" y="{y:.1f}"><tspan class="p">$ </tspan>'
                        f'<tspan class="c">{esc(text)}</tspan>{caret}</text>'
                    )
                else:
                    head = text and not text.startswith(" ") and text.rstrip() in (
                        "System", "System findings", "At risk", "Review",
                    )
                    body.append(f'<text class="a {cls}{" h" if head else ""}" x="{PAD}" y="{y:.1f}">{esc(text)}</text>')
    title = "rollover: OpenWrt 21.02.7 vs 22.03.5 (armvirt/32, real images)"
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="Terminal session: rollover scan and rollover diff on real OpenWrt 21.02.7 and 22.03.5 images">
<title>{html.escape(title)}</title>
<style>
text{{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"DejaVu Sans Mono","Liberation Mono",monospace;font-size:{FONT}px;fill:#d4d4d4;white-space:pre}}
.a{{opacity:0;animation-duration:{total:.2f}s;animation-iteration-count:infinite;animation-timing-function:linear}}
.p{{fill:#6cc644}}.c{{fill:#ffffff}}.h{{fill:#e5c07b;font-weight:bold}}.t{{fill:#9da5b4;font-size:13px}}
{"".join(css)}
</style>
<rect width="{width}" height="{height}" rx="8" fill="#1e1e1e"/>
<rect width="{width}" height="{BAR}" rx="8" fill="#323233"/><rect y="{BAR - 8}" width="{width}" height="8" fill="#323233"/>
<circle cx="18" cy="15" r="6" fill="#ff5f56"/><circle cx="38" cy="15" r="6" fill="#ffbd2e"/><circle cx="58" cy="15" r="6" fill="#27c93f"/>
<text class="t" x="{width / 2:.0f}" y="20" text-anchor="middle">{html.escape(title)}</text>
{chr(10).join(body)}
</svg>
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rollover", default=str(REPO / "target" / "release" / "rollover"))
    ap.add_argument("-o", "--output", default=str(REPO / "docs" / "media" / "demo.svg"))
    a = ap.parse_args()
    rollover = Path(a.rollover).resolve()
    with tempfile.TemporaryDirectory() as tmp:
        for version, name in (("21.02.7", OLD), ("22.03.5", NEW)):
            src = IMAGES / version / name
            if not src.exists():
                sys.exit(f"make-demo: {src} missing; run python3 corpus/openwrt.py --require first")
            shutil.copy(src, Path(tmp) / name)
        outputs = run_session(rollover, tmp)
    screens, total = build_timeline(outputs)
    svg = render(screens, total)
    Path(a.output).write_text(svg)
    print(f"{a.output}: {len(svg.encode())} bytes, {total:.1f} s loop")


if __name__ == "__main__":
    main()

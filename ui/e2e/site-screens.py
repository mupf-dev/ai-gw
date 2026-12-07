# SPDX-FileCopyrightText: 2026 mupf-dev
# SPDX-License-Identifier: FSL-1.1-ALv2
"""Screenshots für die Projekt-Website (static/img/ui/ im Website-Repo): ausgewählte Desktop-Aufnahmen aus
ui/e2e/run.sh (results/screens/<name>-<hell|dunkel>-desktop.png) auf 1200 px verkleinern und als WebP ohne
Metadaten speichern (Ziel: je Bild unter ca. 80 KiB).

Aufruf (Pillow mit WebP nötig):
  python3 ui/e2e/site-screens.py ui/e2e/results/screens ZIEL laeufe-hell lauf-detail-hell freigaben-hell …
"""
import pathlib
import sys

from PIL import Image

src, dst = map(pathlib.Path, sys.argv[1:3])
dst.mkdir(parents=True, exist_ok=True)
for name in sys.argv[3:]:
    img = Image.open(src / f"{name}-desktop.png").convert("RGB")
    if img.width > 1200:
        img = img.resize((1200, round(img.height * 1200 / img.width)), Image.LANCZOS)
    out = dst / f"{name}.webp"
    img.save(out, "WEBP", quality=82, method=6)
    print(f"{out.name}\t{img.width}x{img.height}\t{out.stat().st_size / 1024:.0f} KiB")

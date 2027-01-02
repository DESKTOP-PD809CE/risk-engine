#!/usr/bin/env python3
"""Optional: download external YARA rule packs into data/yara-rules/ (gitignored).

- YARA-Rules/rules: GPL-2.0; keep its LICENSE and do not relicense the rules.
- Neo23x0/signature-base: Detection Rule License 1.1; yara/ + LICENSE.
Rules are optional and loaded read-only by app/yara_engine.py; compile failures of
individual files are skipped. Review licenses before redistribution.
"""
from __future__ import annotations

import argparse
import io
import pathlib
import tarfile
import urllib.request

SOURCES = {
    "yara-rules": ("https://codeload.github.com/Yara-Rules/rules/tar.gz/refs/heads/master", "YARA-Rules/rules (GPL-2.0)"),
    "signature-base": ("https://codeload.github.com/Neo23x0/signature-base/tar.gz/refs/heads/master", "Neo23x0/signature-base (DRL 1.1)"),
}


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--out", default="data/yara-rules")
    p.add_argument("--source", choices=["all", *SOURCES], default="all")
    args = p.parse_args()
    root = pathlib.Path(args.out)
    root.mkdir(parents=True, exist_ok=True)
    names = list(SOURCES) if args.source == "all" else [args.source]
    for name in names:
        url, label = SOURCES[name]
        print(f"fetching {name}: {label}")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "risk-engine-edr-yara-fetch"})
            with urllib.request.urlopen(req, timeout=120) as r:
                blob = r.read()
            dest = root / name
            dest.mkdir(parents=True, exist_ok=True)
            with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
                count = 0
                for member in tar.getmembers():
                    if not member.isfile():
                        continue
                    parts = pathlib.PurePosixPath(member.name).parts
                    if len(parts) < 2:
                        continue
                    # only rule + license files, no symlinks / path traversal
                    if not (member.name.endswith((".yar", ".yara")) or "LICENSE" in parts[-1] or parts[-1] == "README.md"):
                        continue
                    if any(x in parts for x in ("..", "/")):
                        continue
                    here = pathlib.Path(*parts[1:])
                    if name == "signature-base" and not (str(here).startswith("yara/") or here.name == "LICENSE"):
                        continue
                    out = dest / here
                    if root.resolve() not in out.resolve().parents:
                        continue
                    out.parent.mkdir(parents=True, exist_ok=True)
                    with tar.extractfile(member) as fh:
                        if fh is None:
                            continue
                        out.write_bytes(fh.read())
                    count += 1
            print(f"  extracted {count} files -> {dest}")
        except Exception as exc:  # noqa: BLE001
            print(f"  failed: {type(exc).__name__}: {exc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

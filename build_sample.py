from __future__ import annotations

import argparse
import platform
import shutil
import subprocess
from pathlib import Path


def output_path(raw: str | None) -> Path:
    if raw:
        return Path(raw)
    suffix = ".exe" if platform.system().lower().startswith("win") else ""
    return Path("build") / f"crackme{suffix}"


def main() -> None:
    parser = argparse.ArgumentParser(description="构建 agent-lab crackme 样例")
    parser.add_argument("--src", default="samples/crackme.c")
    parser.add_argument("--out", default=None)
    args = parser.parse_args()

    gcc = shutil.which("gcc") or shutil.which("cc")
    if not gcc:
        raise SystemExit("PATH 中未找到 gcc/cc")

    src = Path(args.src)
    out = output_path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)

    cmd = [
        gcc,
        "-O0",
        "-g",
        "-fno-stack-protector",
        "-fno-pie",
        "-no-pie",
        str(src),
        "-o",
        str(out),
    ]
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise SystemExit(proc.stdout)

    print(f"已构建: {out}")


if __name__ == "__main__":
    main()

"""Capture one numbered New-method recovery dataset for all parameter sets."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys


HERE = Path(__file__).resolve().parent
DATASET_SUFFIX = "_4"
CAPTURE_SCRIPTS = (
    HERE / "capture_kyber512_new_method.py",
    HERE / "capture_kyber768_new_method.py",
    HERE / "capture_kyber1024_new_method.py",
)


def main() -> int:
    if not (
        DATASET_SUFFIX.startswith("_")
        and DATASET_SUFFIX[1:].isdigit()
        and int(DATASET_SUFFIX[1:]) >= 1
    ):
        raise ValueError('DATASET_SUFFIX must look like "_1", "_2", and so on')
    for position, script in enumerate(CAPTURE_SCRIPTS, start=1):
        if not script.is_file():
            raise FileNotFoundError(script)

        print(
            f"[{position}/{len(CAPTURE_SCRIPTS)}] starting {script.name}",
            flush=True,
        )
        completed = subprocess.run(
            [
                sys.executable, "-u", str(script),
                "--dataset-suffix", DATASET_SUFFIX,
            ],
            cwd=script.parent,
            check=False,
        )
        if completed.returncode != 0:
            print(
                f"stopped: {script.name} exited with code "
                f"{completed.returncode}",
                flush=True,
            )
            return completed.returncode

        print(f"[{position}/{len(CAPTURE_SCRIPTS)}] completed {script.name}", flush=True)

    print(
        "Kyber512, Kyber768, and Kyber1024 "
        f"{DATASET_SUFFIX} capture complete.",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

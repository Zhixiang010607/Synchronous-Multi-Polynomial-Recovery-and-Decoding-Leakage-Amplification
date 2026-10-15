"""Capture Xu datasets 2 and 3 for Kyber512, Kyber768, and Kyber1024."""

from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import sys


HERE = Path(__file__).resolve().parent
TRACE_ROOT = HERE.parents[1] / "Trace" / "Xu_method"
CAPTURE_SCRIPTS = (
    HERE / "capture_kyber512_Xu_method.py",
    HERE / "capture_kyber768_Xu_method.py",
    HERE / "capture_kyber1024_Xu_method.py",
)
DEFAULT_SUFFIXES = ("_2", "_3")
MIN_FREE_BYTES = 12 * 2**30


def dataset_suffix(value: str) -> str:
    if value.startswith("_") and value[1:].isdigit() and int(value[1:]) >= 2:
        return value
    raise argparse.ArgumentTypeError(
        'dataset suffix must be a numeric suffix such as "_2" or "_3"'
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset-suffix",
        action="append",
        type=dataset_suffix,
        dest="dataset_suffixes",
        help="capture only the specified suffix; may be supplied more than once",
    )
    args = parser.parse_args()
    suffixes = tuple(args.dataset_suffixes or DEFAULT_SUFFIXES)

    TRACE_ROOT.mkdir(parents=True, exist_ok=True)
    free_bytes = shutil.disk_usage(TRACE_ROOT).free
    print(
        f"free storage: {free_bytes / 2**30:.2f} GiB; "
        f"datasets: {', '.join(suffixes)}",
        flush=True,
    )
    if free_bytes < MIN_FREE_BYTES:
        raise RuntimeError(
            "less than 12 GiB is free; capture was not started to avoid "
            "running out of storage during staging and finalization"
        )

    total_jobs = len(suffixes) * len(CAPTURE_SCRIPTS)
    position = 0
    for suffix in suffixes:
        for script in CAPTURE_SCRIPTS:
            position += 1
            if not script.is_file():
                raise FileNotFoundError(script)
            print(
                f"[{position}/{total_jobs}] starting {script.name} "
                f"for dataset {suffix}",
                flush=True,
            )
            completed = subprocess.run(
                [
                    sys.executable,
                    "-u",
                    str(script),
                    "--dataset-suffix",
                    suffix,
                ],
                cwd=HERE,
                check=False,
            )
            if completed.returncode != 0:
                print(
                    f"stopped: {script.name} for {suffix} exited with "
                    f"code {completed.returncode}",
                    flush=True,
                )
                return completed.returncode
            print(
                f"[{position}/{total_jobs}] completed {script.name} "
                f"for dataset {suffix}",
                flush=True,
            )

    print("Xu datasets 2 and 3 are complete.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

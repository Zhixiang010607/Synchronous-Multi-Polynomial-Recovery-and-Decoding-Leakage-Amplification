"""Materialize pqm4 link-stub source trees for firmware compilation."""

from __future__ import annotations

import argparse
from pathlib import Path
import shutil


def resolve_stub(path: Path) -> Path:
    """Follow a one-line relative-path stub and return the source file."""
    seen: set[Path] = set()
    current = path.resolve()
    while True:
        if current in seen:
            raise RuntimeError(f"link-stub cycle detected at {current}")
        seen.add(current)

        if current.is_symlink():
            current = current.resolve()
            continue

        data = current.read_bytes()
        try:
            text = data.decode("utf-8").strip()
        except UnicodeDecodeError:
            return current

        if not text or "\n" in text or "\r" in text:
            return current

        candidate = (current.parent / text).resolve()
        if not candidate.is_file():
            return current
        current = candidate


def materialize(source: Path, output: Path) -> None:
    source = source.resolve()
    output = output.resolve()
    if not source.is_dir():
        raise FileNotFoundError(source)

    output.mkdir(parents=True, exist_ok=True)
    copied: set[Path] = set()
    for source_file in source.rglob("*"):
        if not source_file.is_file():
            continue
        relative = source_file.relative_to(source)
        destination = output / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(resolve_stub(source_file), destination)
        copied.add(relative)

    for output_file in output.rglob("*"):
        if not output_file.is_file() or output_file.name == ".materialized":
            continue
        if output_file.relative_to(output) not in copied:
            output_file.unlink()

    (output / ".materialized").write_text(
        f"source={source}\nfiles={len(copied)}\n",
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    materialize(args.source, args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

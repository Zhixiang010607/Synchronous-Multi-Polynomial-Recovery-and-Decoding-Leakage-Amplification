"""Recover tailored secret keys using only the target first-bit interval.

This entry point reuses the complete secret-key recovery pipeline but selects
the first-bit POIs defined by ``FIRST_BIT_RADIUS`` in ``recover_message.py``.
The CSV stores both coefficient accuracy and the number of fully recovered
keys.  The SVG uses the same basic/longer-codeword layout as the complete-byte
result table.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent
COMPLETE_BYTE_SCRIPT = (
    HERE.parent
    / "secret_key_byte_level"
    / "recover_secret_key_byte_level.py"
)


def load_recovery_engine():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(
        "tailored_secret_key_recovery_engine", COMPLETE_BYTE_SCRIPT
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {COMPLETE_BYTE_SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def main() -> int:
    recovery = load_recovery_engine()
    recovery.FEATURE_MODE = "first-bit"
    recovery.FEATURE_LABEL = "First Bit"
    recovery.RESULT_PATH = HERE / "secret_key_bit_level_results.csv"
    recovery.FIGURE_PATH = HERE / "secret_key_bit_level_table.svg"
    return recovery.main()


if __name__ == "__main__":
    raise SystemExit(main())

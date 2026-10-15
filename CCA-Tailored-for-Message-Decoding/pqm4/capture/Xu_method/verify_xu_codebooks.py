"""Verify the three Xu capture programs against the project-local CSV."""

import ast
import csv
import re
from pathlib import Path


HERE = Path(__file__).resolve().parent
PQM4 = HERE.parents[1]
CSV_PATH = (
    PQM4 / "chosen_ciphertext_prefix_milestones"
    / "chosen_ciphertext_codebooks_001.csv"
)
Q = 3329


def compress_then_decompress(value: int, bits: int) -> int:
    compressed = (((value << bits) + Q // 2) // Q) & ((1 << bits) - 1)
    return (compressed * Q + (1 << (bits - 1))) >> bits


def c_array(source: str, name: str) -> list[int]:
    match = re.search(
        rf"static const uint16_t {name}\[CHOSEN_CIPHERTEXT_COUNT\]\s*=\s*"
        rf"\{{(.*?)\}};",
        source,
        re.DOTALL,
    )
    if match is None:
        raise AssertionError(f"missing C array {name}")
    return [int(value) for value in re.findall(r"(\d+)U", match.group(1))]


def c_uint_define(source: str, name: str) -> int:
    match = re.search(rf"^#define\s+{name}\s+(\d+)U\s*$", source, re.MULTILINE)
    if match is None:
        raise AssertionError(f"missing C integer definition {name}")
    return int(match.group(1))


def python_constants(path: Path) -> dict[str, object]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    result = {}
    wanted = {
        "CIPHERTEXT_DESIGN",
        "KEY_COUNT",
        "POLYNOMIAL_COUNT",
        "CIPHERTEXT_COUNT",
        "REPETITION_COUNT",
    }
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name) and target.id in wanted:
                result[target.id] = ast.literal_eval(node.value)
    return result


def main() -> int:
    with CSV_PATH.open(newline="", encoding="utf-8-sig") as source:
        rows = list(csv.DictReader(source))

    for parameter_set in (512, 768, 1024):
        selected = sorted(
            (row for row in rows
             if row["scheme"] == f"Kyber{parameter_set}"
             and row["construction"] == "original"),
            key=lambda row: int(row["ciphertext_index"]),
        )
        if [int(row["ciphertext_index"]) for row in selected] != list(range(1, 16)):
            raise AssertionError(f"Kyber{parameter_set}: original CSV rows are incomplete")

        u_bits = 11 if parameter_set == 1024 else 10
        v_bits = 5 if parameter_set == 1024 else 4
        for row in selected:
            index = int(row["ciphertext_index"])
            expected_u_decompressed = compress_then_decompress(
                int(row["u_source"]), u_bits
            )
            expected_v_decompressed = compress_then_decompress(
                int(row["v_source"]), v_bits
            )
            if int(row["u_decompressed"]) != expected_u_decompressed:
                raise AssertionError(
                    f"Kyber{parameter_set} row {index}: CSV u_decompressed is wrong"
                )
            if int(row["v_decompressed"]) != expected_v_decompressed:
                raise AssertionError(
                    f"Kyber{parameter_set} row {index}: CSV v_decompressed is wrong"
                )

        firmware_path = HERE / f"firmware_kyber{parameter_set}_Xu_method.c"
        firmware = firmware_path.read_text(encoding="utf-8")
        expected_u = [int(row["u_source"]) for row in selected]
        expected_v = [int(row["v_source"]) for row in selected]
        if c_array(firmware, "chosen_u_raw") != expected_u:
            raise AssertionError(f"Kyber{parameter_set}: C u values differ from CSV")
        if c_array(firmware, "chosen_v_raw") != expected_v:
            raise AssertionError(f"Kyber{parameter_set}: C v values differ from CSV")
        expected_firmware_dimensions = {
            "ATTACK_KEY_COUNT": 10,
            "CHOSEN_CIPHERTEXT_COUNT": 15,
            "TRACES_PER_CHOSEN_CIPHERTEXT": 150,
        }
        actual_firmware_dimensions = {
            name: c_uint_define(firmware, name)
            for name in expected_firmware_dimensions
        }
        if actual_firmware_dimensions != expected_firmware_dimensions:
            raise AssertionError(
                f"Kyber{parameter_set}: C dimensions "
                f"{actual_firmware_dimensions} != {expected_firmware_dimensions}"
            )
        for forbidden in ("ROTATION_COUNT", "condition->rotation", "chosen_v_tail_raw"):
            if forbidden in firmware:
                raise AssertionError(
                    f"Kyber{parameter_set}: forbidden Xu field remains: {forbidden}"
                )

        host_path = HERE / f"capture_kyber{parameter_set}_Xu_method.py"
        constants = python_constants(host_path)
        expected_host = {
            "CIPHERTEXT_DESIGN": (
                f"chosen_ciphertext_codebooks_001:Kyber{parameter_set}:original"
            ),
            "KEY_COUNT": 10,
            "POLYNOMIAL_COUNT": parameter_set // 256,
            "CIPHERTEXT_COUNT": 15,
            "REPETITION_COUNT": 150,
        }
        if constants != expected_host:
            raise AssertionError(
                f"Kyber{parameter_set}: Python constants {constants} != {expected_host}"
            )
        total = 10 * (parameter_set // 256) * 15 * 150
        print(
            f"Kyber{parameter_set}: CSV math/C/Python Xu configuration PASS; "
            f"total={total}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

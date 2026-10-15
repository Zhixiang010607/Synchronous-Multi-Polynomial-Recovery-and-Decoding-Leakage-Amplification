"""Summarize tailored secret-key recovery for three classification methods.

The script uses unfiltered Raw complete-byte leakage without trace alignment.
Known secret keys provide the ground-truth recovery labels.
For each ML-KEM parameter set and classification method, it searches all
available ciphertext-prefix lengths and trace-averaging counts. It reports the
minimum trace count attaining the highest observed full-key recovery count,
and repeats the selection with the ciphertext count fixed to 6, 4, and 4 for
ML-KEM-512, ML-KEM-768, and ML-KEM-1024, respectively. Coefficient-recovery
accuracy is retained in the CSV as a secondary diagnostic.
"""

from __future__ import annotations

import csv
import importlib.util
import sys
from pathlib import Path

import matplotlib
import numpy as np

matplotlib.use("Agg")
import matplotlib.pyplot as plt


HERE = Path(__file__).resolve().parent
MESSAGE_SCRIPT = HERE.parent / "message" / "recover_message.py"
RESULT_PATH = HERE / "secret_key_byte_level_results.csv"
FIGURE_PATH = HERE / "secret_key_byte_level_table.svg"
MINIMUM_CIPHERTEXTS = {512: 6, 768: 4, 1024: 4}
FEATURE_MODE = "complete-byte"
FEATURE_LABEL = "Complete Byte"


def load_message_engine():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(
        "tailored_message_recovery_engine", MESSAGE_SCRIPT
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {MESSAGE_SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


engine = load_message_engine()


def class_costs(
    averaged: np.ndarray,
    model,
    method: str,
    ciphertext_count: int,
) -> np.ndarray:
    selected = averaged[:, :, model.indices]
    costs = np.empty(
        (ciphertext_count, engine.COEFFICIENT_COUNT, 2), dtype=np.float64
    )
    for byte in range(engine.BYTE_COUNT):
        first, last = int(model.offsets[byte]), int(model.offsets[byte + 1])
        samples = selected[:, :, first:last]
        if method == "LDA":
            score = (
                samples @ model.lda_weights[byte]
                + model.lda_intercepts[byte]
            )
            local_costs = np.stack((0.5 * score, -0.5 * score), axis=-1)
        elif method == "Euclidean":
            distance_zero = np.sum(
                (samples - model.mean_zero[None, None, first:last]) ** 2,
                axis=2,
            )
            distance_one = np.sum(
                (samples - model.mean_one[None, None, first:last]) ** 2,
                axis=2,
            )
            local_costs = np.stack((distance_zero, distance_one), axis=-1)
        elif method == "Correlation":
            correlation_zero = engine.correlation_scores(
                samples, model.mean_zero[first:last]
            )
            correlation_one = engine.correlation_scores(
                samples, model.mean_one[first:last]
            )
            local_costs = np.stack(
                (-correlation_zero, -correlation_one), axis=-1
            )
        else:
            raise ValueError(f"unknown classification method: {method}")
        costs[
            :, byte * engine.ROTATION_COUNT:(byte + 1) * engine.ROTATION_COUNT, :
        ] = local_costs
    return costs


def recover_secret(
    costs: np.ndarray,
    codewords: np.ndarray,
    secret_values: np.ndarray,
    ciphertext_count: int,
) -> np.ndarray:
    scores = np.zeros(
        (engine.COEFFICIENT_COUNT, codewords.shape[0]), dtype=np.float64
    )
    for ciphertext in range(ciphertext_count):
        for secret_index in range(codewords.shape[0]):
            scores[:, secret_index] += costs[
                ciphertext, :, codewords[secret_index, ciphertext]
            ]
    return secret_values[np.argmin(scores, axis=1)]


def evaluate_parameter_set(config) -> list[dict[str, object]]:
    pairs = engine.discover_complete_pairs(config)
    points, byte_offsets, period_peaks = engine.load_raw_model(config)
    if FEATURE_MODE == "complete-byte":
        feature_indices = np.arange(points.size, dtype=np.int32)
        feature_offsets = byte_offsets
    elif FEATURE_MODE == "first-bit":
        feature_indices, feature_offsets = engine.first_bit_feature_indices(
            points, byte_offsets, period_peaks
        )
    else:
        raise ValueError(f"unknown feature mode: {FEATURE_MODE}")
    zero, one = engine.load_profiling_features(config, points)
    model = engine.train_feature_model(
        zero, one, feature_indices, feature_offsets, FEATURE_MODE
    )
    del zero, one

    minimum_length = MINIMUM_CIPHERTEXTS[config.parameter_set]
    lengths = tuple(range(minimum_length, config.ciphertext_count + 1))
    total_averages = len(pairs) * engine.REPETITION_COUNT
    correct = {
        method: {
            length: np.zeros(total_averages, dtype=np.int64)
            for length in lengths
        }
        for method in engine.METHODS
    }
    full_key_correct = {
        method: {
            length: np.ones(
                (engine.KEY_COUNT, total_averages), dtype=np.bool_
            )
            for length in lengths
        }
        for method in engine.METHODS
    }
    codewords = engine.load_codebook(config)

    for key in range(engine.KEY_COUNT):
        for polynomial in range(config.polynomial_count):
            secret = engine.load_ground_truth(config, key, polynomial)
            cumulative = np.zeros(
                (config.ciphertext_count, engine.ROTATION_COUNT, points.size),
                dtype=np.float64,
            )
            averaging_count = 0
            for pair, directory in pairs:
                path = directory / f"key{key + 1}_polynomial{polynomial}.npz"
                traces = engine.load_attack_traces(
                    path, config, key, polynomial
                )
                features = np.asarray(
                    traces[:, points], dtype=np.float64
                ).reshape(
                    config.ciphertext_count,
                    engine.ROTATION_COUNT,
                    engine.REPETITION_COUNT,
                    points.size,
                )
                del traces
                for repetition in range(engine.REPETITION_COUNT):
                    cumulative += features[:, :, repetition, :]
                    averaging_count += 1
                    averaged = cumulative / averaging_count
                    for method in engine.METHODS:
                        costs = class_costs(
                            averaged, model, method, config.ciphertext_count
                        )
                        for length in lengths:
                            recovered = recover_secret(
                                costs,
                                codewords,
                                config.secret_values,
                                length,
                            )
                            correct[method][length][averaging_count - 1] += (
                                np.count_nonzero(recovered == secret)
                            )
                            full_key_correct[method][length][
                                key, averaging_count - 1
                            ] &= bool(np.all(recovered == secret))
                del features
                print(
                    f"ML-KEM-{config.parameter_set}: key {key + 1}/{engine.KEY_COUNT}, "
                    f"polynomial {polynomial + 1}/{config.polynomial_count}, "
                    f"pair {pair} complete",
                    flush=True,
                )

    total_coefficients = (
        engine.KEY_COUNT * config.polynomial_count * engine.COEFFICIENT_COUNT
    )
    summary: list[dict[str, object]] = []
    for method in engine.METHODS:
        candidates: list[dict[str, object]] = []
        for length in lengths:
            for index, count in enumerate(correct[method][length]):
                averages = index + 1
                traces_per_key = (
                    config.polynomial_count
                    * length
                    * engine.ROTATION_COUNT
                    * averages
                )
                candidates.append(
                    {
                        "length": length,
                        "averages": averages,
                        "correct": int(count),
                        "accuracy": 100.0 * int(count) / total_coefficients,
                        "full_keys": int(
                            np.count_nonzero(
                                full_key_correct[method][length][:, index]
                            )
                        ),
                        "traces": traces_per_key,
                    }
                )

        best_correct = max(int(row["correct"]) for row in candidates)
        best = min(
            (
                row
                for row in candidates
                if int(row["correct"]) == best_correct
            ),
            key=lambda row: (
                int(row["traces"]),
                int(row["length"]),
                int(row["averages"]),
            ),
        )
        fixed_candidates = [
            row for row in candidates if int(row["length"]) == minimum_length
        ]
        fixed_correct = max(int(row["correct"]) for row in fixed_candidates)
        fixed = min(
            (
                row
                for row in fixed_candidates
                if int(row["correct"]) == fixed_correct
            ),
            key=lambda row: (
                int(row["traces"]),
                int(row["averages"]),
            ),
        )
        summary.append(
            {
                "parameter_set": config.parameter_set,
                "method": method,
                "feature_level": FEATURE_LABEL,
                "filter": engine.FILTER_LABEL,
                "alignment": engine.ALIGNMENT_LABEL,
                "label_source": engine.LABEL_SOURCE,
                "available_pairs": len(pairs),
                "best_accuracy_percent": float(best["accuracy"]),
                "best_full_keys": int(best["full_keys"]),
                "tested_keys": engine.KEY_COUNT,
                "best_ciphertexts": int(best["length"]),
                "best_averages": int(best["averages"]),
                "best_traces_per_key": int(best["traces"]),
                "fixed_ciphertexts": minimum_length,
                "fixed_best_accuracy_percent": float(fixed["accuracy"]),
                "fixed_best_full_keys": int(fixed["full_keys"]),
                "fixed_best_averages": int(fixed["averages"]),
                "fixed_best_traces_per_key": int(fixed["traces"]),
            }
        )
    return summary


def write_results(rows: list[dict[str, object]]) -> None:
    with RESULT_PATH.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def plot_table(rows: list[dict[str, object]]) -> None:
    lookup = {
        (int(row["parameter_set"]), str(row["method"])): row
        for row in rows
    }

    def trace_cell(row: dict[str, object], prefix: str) -> str:
        averages = int(row[f"{prefix}averages"])
        total = int(row[f"{prefix}traces_per_key"])
        parameter_set = int(row["parameter_set"])
        polynomial_count = {512: 2, 768: 3, 1024: 4}[parameter_set]
        if prefix == "fixed_best_":
            codeword_length = int(row["fixed_ciphertexts"])
        else:
            codeword_length = int(row["best_ciphertexts"])
        return (
            f"8×{polynomial_count}×{codeword_length}×"
            f"{averages}={total}"
        )

    figure, axis = plt.subplots(figsize=(13.4, 4.25), dpi=160)
    axis.set_xlim(0.0, 1.0)
    axis.set_ylim(0.0, 1.0)
    axis.axis("off")

    left, right = 0.015, 0.985
    first_width = 0.19
    pair_width = (right - left - first_width) / 6.0
    edges = [left, left + first_width]
    for _ in range(6):
        edges.append(edges[-1] + pair_width)
    centers = [(edges[index] + edges[index + 1]) / 2 for index in range(7)]

    top = 0.965
    row_height = 0.087
    y = [top - (index + 0.5) * row_height for index in range(10)]
    axis.hlines(top, left, right, color="black", linewidth=1.2)
    axis.hlines(top - 2 * row_height, left, right, color="black", linewidth=0.9)
    axis.hlines(top - 6 * row_height, left, right, color="black", linewidth=0.75)
    axis.hlines(top - 10 * row_height, left, right, color="black", linewidth=1.2)
    for method_index in range(3):
        start = edges[1 + 2 * method_index] + 0.008
        stop = edges[3 + 2 * method_index] - 0.008
        axis.hlines(
            top - row_height, start, stop, color="black", linewidth=0.75
        )

    axis.text(
        edges[0], (y[0] + y[1]) / 2, "Parameter set",
        ha="left", va="center", fontsize=10.2, fontweight="bold"
    )
    for method_index, method in enumerate(engine.METHODS):
        start = 1 + 2 * method_index
        axis.text(
            (edges[start] + edges[start + 2]) / 2,
            y[0], method, ha="center", va="center",
            fontsize=10.2, fontweight="bold"
        )
        axis.text(
            centers[start], y[1], "Traces", ha="center", va="center",
            fontsize=9.6, fontweight="bold"
        )
        axis.text(
            centers[start + 1], y[1], "Recovery", ha="center", va="center",
            fontsize=9.6, fontweight="bold"
        )

    groups = (
        ("Basic codewords", "fixed_best_", 2),
        ("Longer codewords", "best_", 6),
    )
    for group_name, prefix, group_row in groups:
        axis.text(
            (left + right) / 2, y[group_row], group_name,
            ha="center", va="center", fontsize=10.0, fontweight="bold"
        )
        axis.hlines(
            y[group_row] - 0.43 * row_height,
            left + 0.01, right - 0.01,
            color="black", linewidth=0.55,
        )
        for parameter_offset, parameter_set in enumerate((512, 768, 1024)):
            row_y = y[group_row + 1 + parameter_offset]
            axis.text(
                edges[0], row_y, f"ML-KEM-{parameter_set}",
                ha="left", va="center", fontsize=9.6
            )
            for method_index, method in enumerate(engine.METHODS):
                row = lookup[(parameter_set, method)]
                column = 1 + 2 * method_index
                axis.text(
                    centers[column], row_y, trace_cell(row, prefix),
                    ha="center", va="center", fontsize=9.3
                )
                axis.text(
                    centers[column + 1], row_y,
                    f"{int(row[prefix + 'full_keys'])}/{int(row['tested_keys'])} "
                    f"({float(row[prefix + 'accuracy_percent']):.2f}%)",
                    ha="center", va="center", fontsize=9.3
                )

    figure.tight_layout(pad=0.05)
    figure.savefig(
        FIGURE_PATH, format="svg", facecolor="white", bbox_inches="tight"
    )
    plt.close(figure)


def main() -> int:
    rows: list[dict[str, object]] = []
    for config in engine.CONFIGS:
        rows.extend(evaluate_parameter_set(config))
    write_results(rows)
    plot_table(rows)
    print(f"Saved {RESULT_PATH}", flush=True)
    print(f"Saved {FIGURE_PATH}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

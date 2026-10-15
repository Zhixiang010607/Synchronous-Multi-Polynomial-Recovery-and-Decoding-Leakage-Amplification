"""Evaluate the Xu chosen-ciphertext method on Raw ground-truth data.

The script uses raw traces without filtering or trace alignment. It evaluates
LDA, Euclidean distance, and correlation with the same profiling points,
attack traces, codewords, and ground-truth secret keys.  The first three
ciphertexts form the minimum separating codebook and are reported as the
basic codewords.  Prefixes longer than three ciphertexts are searched as
longer codewords.  Within each group, the reported operating point first
maximizes secret-coefficient accuracy and then uses the smallest total trace
count as a tie-breaker.
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
from pathlib import Path

import matplotlib
import numpy as np
from scipy.stats import f as f_distribution

matplotlib.use("Agg")
import matplotlib.pyplot as plt


HERE = Path(__file__).resolve().parent
PQM4_ROOT = HERE.parents[1]
OUTPUT_RESULTS = HERE / "xu_method_recovery_results.csv"
OUTPUT_SVG = HERE / "xu_method_recovery_table.svg"
METHODS = ("LDA", "Euclidean", "Correlation")
BASIC_CIPHERTEXTS = 3
KEY_COUNT = 10
COEFFICIENT_COUNT = 256
BYTE_COUNT = 32
BITS_PER_BYTE = 8
CIPHERTEXT_COUNT = 15
REPETITION_COUNT = 100
SAMPLE_COUNT = 10_000
WINDOW_OFFSETS = np.arange(-8, 9, dtype=np.int32)
ANOVA_POINT_ALPHA = 0.05
PATTERNS = (
    "00000000", "10000000", "11000000", "11100000",
    "11110000", "11111000", "11111100", "11111110",
    "11111111",
)
BYTE_BITS = (
    (np.arange(256, dtype=np.uint16)[:, None]
     >> np.arange(BITS_PER_BYTE, dtype=np.uint16)[None, :]) & 1
).astype(np.uint8)
CUMULATIVE_HW = np.cumsum(BYTE_BITS, axis=1, dtype=np.uint8)
PROFILING_MODEL_ROOT = (
    PQM4_ROOT / "DataAnalysis" / "Profiling" / "results"
)


@dataclass(frozen=True)
class Config:
    parameter_set: int
    polynomial_count: int
    secret_min: int
    secret_max: int

    @property
    def secret_values(self) -> np.ndarray:
        return np.arange(self.secret_min, self.secret_max + 1, dtype=np.int8)

    @property
    def coefficients_per_key(self) -> int:
        return self.polynomial_count * COEFFICIENT_COUNT


CONFIGS = {
    512: Config(512, 2, -3, 3),
    768: Config(768, 3, -2, 2),
    1024: Config(1024, 4, -2, 2),
}


def profiling_pattern_statistics(root, window_points, filter_mode):
    if filter_mode != "raw":
        raise ValueError("Xu recovery is restricted to Raw traces")
    flattened = window_points.reshape(-1)
    sums = np.zeros((len(PATTERNS),) + window_points.shape, dtype=np.float64)
    squared_sums = np.zeros_like(sums)
    counts = np.zeros(len(PATTERNS), dtype=np.int64)
    source = root / "byte_patterns"
    for pattern_index, pattern in enumerate(PATTERNS):
        path = source / f"{pattern}.npy"
        traces = np.load(path, mmap_mode="r", allow_pickle=False)
        if traces.ndim != 2 or traces.shape[1] != SAMPLE_COUNT:
            raise ValueError(f"unexpected profiling shape in {path}: {traces.shape}")
        counts[pattern_index] = traces.shape[0]
        local_sum = np.zeros(flattened.size, dtype=np.float64)
        local_squared = np.zeros(flattened.size, dtype=np.float64)
        for first in range(0, traces.shape[0], 100):
            values = np.asarray(
                traces[first:first + 100, flattened], dtype=np.float64
            )
            local_sum += np.sum(values, axis=0, dtype=np.float64)
            local_squared += np.einsum(
                "ij,ij->j", values, values, dtype=np.float64
            )
        sums[pattern_index] = local_sum.reshape(window_points.shape)
        squared_sums[pattern_index] = local_squared.reshape(window_points.shape)
    return sums, squared_sums, counts


def load_original_codebook(path, config):
    with path.open(newline="", encoding="utf-8-sig") as source:
        rows = sorted(
            (
                row for row in csv.DictReader(source)
                if row["scheme"] == f"Kyber{config.parameter_set}"
                and row["construction"] == "original"
            ),
            key=lambda row: int(row["ciphertext_index"]),
        )
    if len(rows) != CIPHERTEXT_COUNT:
        raise ValueError(f"incomplete Xu codebook for ML-KEM-{config.parameter_set}")
    declared = tuple(int(value) for value in rows[0]["secret_values"].split(";"))
    if declared != tuple(int(value) for value in config.secret_values):
        raise ValueError("Xu codebook secret-value order does not match")
    patterns = [row["target_pattern"] for row in rows]
    codewords = np.asarray(
        [
            [int(pattern[index]) for pattern in patterns]
            for index in range(config.secret_values.size)
        ],
        dtype=np.uint8,
    )
    return codewords, rows


def ground_truth(root, config, key, polynomial):
    path = (
        root / f"kyber{config.parameter_set}"
        / f"secretkey{key + 1}_poly{polynomial}_unprotected_kyber{config.parameter_set}.npy"
    )
    values = np.load(path, allow_pickle=False).astype(np.int8)
    if values.shape != (COEFFICIENT_COUNT,):
        raise ValueError(f"unexpected ground-truth shape in {path}: {values.shape}")
    return values


def load_attack_features(
    path, config, key, polynomial, window_points, selected_mask, filter_mode
):
    if filter_mode != "raw":
        raise ValueError("Xu recovery is restricted to Raw traces")
    points = np.unique(window_points[selected_mask]).astype(np.int32)
    with np.load(path, allow_pickle=False) as dataset:
        if int(dataset["parameter_set"]) != config.parameter_set:
            raise ValueError(f"parameter-set mismatch in {path}")
        traces = np.asarray(dataset["traces"], dtype=np.float32)
        key_indices = np.asarray(dataset["key_indices"])
        polynomial_indices = np.asarray(dataset["polynomial_indices"])
        ciphertexts = np.asarray(dataset["ciphertext_indices"])
        repetitions = np.asarray(dataset["repetitions"])
    expected_rows = CIPHERTEXT_COUNT * REPETITION_COUNT
    if traces.shape != (expected_rows, SAMPLE_COUNT):
        raise ValueError(f"unexpected attack-trace shape in {path}: {traces.shape}")
    slots = np.arange(expected_rows)
    if not (
        np.all(key_indices == key)
        and np.all(polynomial_indices == polynomial)
        and np.array_equal(ciphertexts, slots // REPETITION_COUNT)
        and np.array_equal(repetitions, slots % REPETITION_COUNT)
    ):
        raise ValueError(f"unexpected trace order in {path}")
    features = np.asarray(traces[:, points], dtype=np.float64).reshape(
        CIPHERTEXT_COUNT, REPETITION_COUNT, points.size
    )
    return features, points


class LocalEngine:
    KEY_COUNT = KEY_COUNT
    COEFFICIENT_COUNT = COEFFICIENT_COUNT
    BYTE_COUNT = BYTE_COUNT
    BITS_PER_BYTE = BITS_PER_BYTE
    CIPHERTEXT_COUNT = CIPHERTEXT_COUNT
    REPETITION_COUNT = REPETITION_COUNT
    WINDOW_OFFSETS = WINDOW_OFFSETS
    ANOVA_POINT_ALPHA = ANOVA_POINT_ALPHA
    BYTE_BITS = BYTE_BITS
    CUMULATIVE_HW = CUMULATIVE_HW
    CONFIGS = CONFIGS
    profiling_pattern_statistics = staticmethod(profiling_pattern_statistics)
    load_original_codebook = staticmethod(load_original_codebook)
    ground_truth = staticmethod(ground_truth)
    load_attack_features = staticmethod(load_attack_features)


engine = LocalEngine()


def build_raw_models(config):
    model_path = (
        PROFILING_MODEL_ROOT
        / f"kyber{config.parameter_set}_raw_profiling_model.npz"
    )
    with np.load(model_path, allow_pickle=False) as model:
        if int(model["parameter_set"]) != config.parameter_set:
            raise ValueError(f"parameter-set mismatch in {model_path}")
        if str(model["filter_name"]) != "none_raw_trace":
            raise ValueError(f"non-Raw profiling model in {model_path}")
        centres = model["period_peaks"].astype(np.int32)
    if centres.shape != (engine.BYTE_COUNT, engine.BITS_PER_BYTE):
        raise ValueError(f"invalid bit-peak layout in {model_path}")
    window_points = (
        centres[:, :, None] + engine.WINDOW_OFFSETS[None, None, :]
    )
    sums, squared_sums, counts = engine.profiling_pattern_statistics(
        PQM4_ROOT / "Trace" / "Profiling" / f"kyber{config.parameter_set}",
        window_points,
        "raw",
    )

    selected_mask = np.zeros(
        (engine.BYTE_COUNT, engine.BITS_PER_BYTE, len(engine.WINDOW_OFFSETS)),
        dtype=bool,
    )
    means = np.full(
        (
            engine.BYTE_COUNT,
            engine.BITS_PER_BYTE,
            9,
            len(engine.WINDOW_OFFSETS),
        ),
        np.nan,
        dtype=np.float64,
    )
    pooled_variance = np.full(
        selected_mask.shape, np.nan, dtype=np.float64
    )

    for bit in range(engine.BITS_PER_BYTE):
        class_count = bit + 2
        class_counts = counts[:class_count]
        class_sums = sums[:class_count, :, bit, :]
        class_squared_sums = squared_sums[:class_count, :, bit, :]
        class_means = class_sums / class_counts[:, None, None]
        total_count = int(np.sum(class_counts))
        grand_mean = np.sum(class_sums, axis=0) / total_count
        between = np.sum(
            class_counts[:, None, None]
            * (class_means - grand_mean[None, :, :]) ** 2,
            axis=0,
        )
        within = np.sum(
            np.maximum(
                class_squared_sums
                - class_sums**2 / class_counts[:, None, None],
                0.0,
            ),
            axis=0,
        )
        numerator = between / (class_count - 1)
        denominator = within / (total_count - class_count)
        f_values = np.divide(
            numerator,
            denominator,
            out=np.zeros_like(numerator),
            where=denominator > 0,
        )
        p_values = f_distribution.sf(
            f_values, class_count - 1, total_count - class_count
        )
        significant = p_values < engine.ANOVA_POINT_ALPHA
        for byte in range(engine.BYTE_COUNT):
            if not np.any(significant[byte]):
                significant[byte, int(np.argmax(f_values[byte]))] = True
        selected_mask[:, bit, :] = significant
        means[:, bit, :class_count, :] = class_means.transpose(1, 0, 2)
        pooled_variance[:, bit, :] = np.maximum(
            within / (total_count - class_count), 1e-12
        )

    return window_points, selected_mask, means, pooled_variance


def correlation_cost(values: np.ndarray, templates: np.ndarray) -> np.ndarray:
    centered_values = values - np.mean(values, axis=2, keepdims=True)
    centered_templates = templates - np.mean(templates, axis=1, keepdims=True)
    numerator = np.einsum("ncp,kp->nck", centered_values, centered_templates)
    value_norm = np.sum(centered_values * centered_values, axis=2)
    template_norm = np.sum(
        centered_templates * centered_templates, axis=1
    )
    denominator = np.sqrt(value_norm[:, :, None] * template_norm[None, None, :])
    correlation = np.divide(
        numerator,
        denominator,
        out=np.zeros_like(numerator),
        where=denominator > 0,
    )
    return 1.0 - correlation


def class_costs(
    values: np.ndarray,
    templates: np.ndarray,
    variance: np.ndarray,
    method: str,
) -> np.ndarray:
    difference = values[:, :, None, :] - templates[None, None, :, :]
    if method == "LDA":
        return np.sum(
            difference * difference / variance[None, None, None, :], axis=3
        )
    if method == "Euclidean":
        return np.sum(difference * difference, axis=3)
    if method == "Correlation":
        return correlation_cost(values, templates)
    raise ValueError(f"unknown method: {method}")


def recover_prefixes(
    features_and_points,
    window_points: np.ndarray,
    selected_mask: np.ndarray,
    templates: np.ndarray,
    pooled_variance: np.ndarray,
    codewords: np.ndarray,
    secret_values: np.ndarray,
    method: str,
) -> np.ndarray:
    features, unique_points = features_and_points
    cumulative = np.cumsum(features, axis=1, dtype=np.float64)
    cumulative /= np.arange(1, engine.REPETITION_COUNT + 1)[None, :, None]
    bit_costs = np.empty(
        (
            engine.REPETITION_COUNT,
            engine.CIPHERTEXT_COUNT,
            engine.BYTE_COUNT,
            engine.BITS_PER_BYTE,
            2,
        ),
        dtype=np.float64,
    )

    for byte in range(engine.BYTE_COUNT):
        path_costs = np.zeros(
            (engine.REPETITION_COUNT, engine.CIPHERTEXT_COUNT, 256),
            dtype=np.float64,
        )
        for bit in range(engine.BITS_PER_BYTE):
            mask = selected_mask[byte, bit]
            points = window_points[byte, bit, mask]
            columns = np.searchsorted(unique_points, points)
            values = cumulative[:, :, columns].transpose(1, 0, 2)
            class_count = bit + 2
            candidate_templates = templates[
                byte, bit, :class_count, :
            ][:, mask]
            variance = pooled_variance[byte, bit, mask]
            hw_costs = class_costs(
                values, candidate_templates, variance, method
            )
            path_costs += np.take(
                hw_costs, engine.CUMULATIVE_HW[:, bit], axis=2
            )
        for bit in range(engine.BITS_PER_BYTE):
            for value in (0, 1):
                bit_costs[:, :, byte, bit, value] = np.min(
                    path_costs[:, :, engine.BYTE_BITS[:, bit] == value],
                    axis=2,
                )

    coefficient_costs = bit_costs.reshape(
        engine.REPETITION_COUNT,
        engine.CIPHERTEXT_COUNT,
        engine.COEFFICIENT_COUNT,
        2,
    ).transpose(0, 2, 1, 3)
    scores = np.zeros(
        (
            engine.REPETITION_COUNT,
            engine.COEFFICIENT_COUNT,
            len(secret_values),
        ),
        dtype=np.float64,
    )
    predictions = np.empty(
        (
            engine.CIPHERTEXT_COUNT,
            engine.REPETITION_COUNT,
            engine.COEFFICIENT_COUNT,
        ),
        dtype=np.int8,
    )
    for ciphertext in range(engine.CIPHERTEXT_COUNT):
        for candidate, candidate_codeword in enumerate(codewords):
            scores[:, :, candidate] += coefficient_costs[
                :, :, ciphertext, int(candidate_codeword[ciphertext])
            ]
        predictions[ciphertext] = secret_values[np.argmin(scores, axis=2)]
    return predictions


def analyze_parameter_set(
    config, dataset_suffix: str, max_averages: int = REPETITION_COUNT
):
    print(
        f"ML-KEM-{config.parameter_set}: building Raw Xu models",
        flush=True,
    )
    window_points, selected_mask, templates, pooled_variance = (
        build_raw_models(config)
    )
    codewords, _ = engine.load_original_codebook(
        PQM4_ROOT / "chosen_ciphertext_prefix_milestones"
        / "chosen_ciphertext_codebooks_001.csv",
        config,
    )
    correct = {
        method: np.zeros(
            (engine.CIPHERTEXT_COUNT, engine.REPETITION_COUNT),
            dtype=np.int64,
        )
        for method in METHODS
    }
    per_key_correct = {
        method: np.zeros(
            (
                engine.KEY_COUNT,
                engine.CIPHERTEXT_COUNT,
                engine.REPETITION_COUNT,
            ),
            dtype=np.int64,
        )
        for method in METHODS
    }
    capture_directory = (
        PQM4_ROOT / "Trace" / "Xu_method"
        / f"kyber{config.parameter_set}{dataset_suffix}"
    )

    for key in range(engine.KEY_COUNT):
        for polynomial in range(config.polynomial_count):
            path = capture_directory / f"key{key + 1}_polynomial{polynomial}.npz"
            features = engine.load_attack_features(
                path,
                config,
                key,
                polynomial,
                window_points,
                selected_mask,
                "raw",
            )
            secret = engine.ground_truth(
                PQM4_ROOT / "test_random_generated_secret_key",
                config,
                key,
                polynomial,
            )
            for method in METHODS:
                predictions = recover_prefixes(
                    features,
                    window_points,
                    selected_mask,
                    templates,
                    pooled_variance,
                    codewords,
                    config.secret_values,
                    method,
                )
                local_correct = np.count_nonzero(
                    predictions == secret[None, None, :], axis=2
                )
                correct[method] += local_correct
                per_key_correct[method][key] += local_correct
            print(
                f"ML-KEM-{config.parameter_set}: key {key + 1}/"
                f"{engine.KEY_COUNT}, polynomial {polynomial + 1}/"
                f"{config.polynomial_count}",
                flush=True,
            )

    total_coefficients = engine.KEY_COUNT * config.coefficients_per_key
    grid_rows = []
    summary_rows = []
    for method in METHODS:
        candidates = []
        for length in range(1, engine.CIPHERTEXT_COUNT + 1):
            for index in range(max_averages):
                averages = index + 1
                coefficient_correct = int(correct[method][length - 1, index])
                full_keys = int(
                    np.count_nonzero(
                        per_key_correct[method][:, length - 1, index]
                        == config.coefficients_per_key
                    )
                )
                row = {
                    "parameter_set": config.parameter_set,
                    "method": method,
                    "feature_level": "Incremental Byte",
                    "filter": "Raw",
                    "alignment": "None",
                    "label_source": "Ground Truth",
                    "ciphertexts": length,
                    "averages": averages,
                    "traces_per_key": (
                        config.polynomial_count * length * averages
                    ),
                    "correct_coefficients": coefficient_correct,
                    "total_coefficients": total_coefficients,
                    "coefficient_accuracy_percent": (
                        100.0 * coefficient_correct / total_coefficients
                    ),
                    "full_keys": full_keys,
                    "tested_keys": engine.KEY_COUNT,
                }
                grid_rows.append(row)
                candidates.append(row)
        groups = (
            (
                "Basic codewords",
                [
                    row for row in candidates
                    if int(row["ciphertexts"]) == BASIC_CIPHERTEXTS
                ],
            ),
            (
                "Longer codewords",
                [
                    row for row in candidates
                    if int(row["ciphertexts"]) > BASIC_CIPHERTEXTS
                ],
            ),
        )
        for construction, group_candidates in groups:
            best_correct = max(
                int(row["correct_coefficients"])
                for row in group_candidates
            )
            selected = min(
                (
                    row for row in group_candidates
                    if int(row["correct_coefficients"]) == best_correct
                ),
                key=lambda row: (
                    int(row["traces_per_key"]),
                    int(row["ciphertexts"]),
                    int(row["averages"]),
                ),
            ).copy()
            selected["construction"] = construction
            summary_rows.append(selected)
            print(
                f"ML-KEM-{config.parameter_set} {construction} {method}: "
                f"L={selected['ciphertexts']}, N={selected['averages']}, "
                f"accuracy={selected['coefficient_accuracy_percent']:.4f}%, "
                f"keys={selected['full_keys']}/{selected['tested_keys']}",
                flush=True,
            )
    return grid_rows, summary_rows


def write_csv(path: Path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def plot_table(rows):
    lookup = {
        (
            int(row["parameter_set"]),
            str(row["construction"]),
            str(row["method"]),
        ): row
        for row in rows
    }
    plt.rcParams.update({
        "font.family": "serif", "font.size": 10, "svg.fonttype": "none"
    })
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
    centers = [(edges[i] + edges[i + 1]) / 2 for i in range(7)]
    top, row_height = 0.965, 0.087
    y = [top - (index + 0.5) * row_height for index in range(10)]
    axis.hlines(top, left, right, color="black", linewidth=1.2)
    axis.hlines(top - 2 * row_height, left, right, color="black", linewidth=0.9)
    axis.hlines(top - 6 * row_height, left, right, color="black", linewidth=0.75)
    axis.hlines(top - 10 * row_height, left, right, color="black", linewidth=1.2)
    for method_index in range(3):
        start = edges[1 + 2 * method_index] + 0.008
        stop = edges[3 + 2 * method_index] - 0.008
        axis.hlines(top - row_height, start, stop, color="black", linewidth=0.75)
    axis.text(
        edges[0], (y[0] + y[1]) / 2, "Parameter set",
        ha="left", va="center", fontsize=10.2, fontweight="bold"
    )
    for method_index, method in enumerate(METHODS):
        start = 1 + 2 * method_index
        axis.text(
            (edges[start] + edges[start + 2]) / 2, y[0], method,
            ha="center", va="center", fontsize=10.2, fontweight="bold"
        )
        axis.text(
            centers[start], y[1], "Traces", ha="center", va="center",
            fontsize=9.6, fontweight="bold"
        )
        axis.text(
            centers[start + 1], y[1], "Recovery", ha="center", va="center",
            fontsize=9.6, fontweight="bold"
        )
    groups = (("Basic codewords", 2), ("Longer codewords", 6))
    for construction, group_row in groups:
        axis.text(
            (left + right) / 2, y[group_row], construction,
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
            for method_index, method in enumerate(METHODS):
                row = lookup[(parameter_set, construction, method)]
                column = 1 + 2 * method_index
                polynomial_count = {512: 2, 768: 3, 1024: 4}[parameter_set]
                axis.text(
                    centers[column], row_y,
                    f"{polynomial_count}×{row['ciphertexts']}×"
                    f"{row['averages']}="
                    f"{row['traces_per_key']}",
                    ha="center", va="center", fontsize=9.2
                )
                axis.text(
                    centers[column + 1], row_y,
                    f"{row['full_keys']}/{row['tested_keys']} "
                    f"({float(row['coefficient_accuracy_percent']):.2f}%)",
                    ha="center", va="center", fontsize=9.2
                )
    figure.tight_layout(pad=0.05)
    figure.savefig(OUTPUT_SVG, format="svg", facecolor="white", bbox_inches="tight")
    plt.close(figure)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset-suffix", default="")
    parser.add_argument(
        "--max-averages",
        type=int,
        default=REPETITION_COUNT,
        help=(
            "maximum number of cumulative traces considered per ciphertext "
            f"(1-{REPETITION_COUNT})"
        ),
    )
    args = parser.parse_args()
    if args.dataset_suffix and not args.dataset_suffix.startswith("_"):
        raise ValueError("a nonempty dataset suffix must look like _1")
    if not 1 <= args.max_averages <= REPETITION_COUNT:
        raise ValueError(
            f"max averages must be between 1 and {REPETITION_COUNT}"
        )
    grid_rows = []
    summary_rows = []
    for parameter_set in (512, 768, 1024):
        parameter_grid, parameter_summary = analyze_parameter_set(
            engine.CONFIGS[parameter_set],
            args.dataset_suffix,
            args.max_averages,
        )
        grid_rows.extend(parameter_grid)
        summary_rows.extend(parameter_summary)
    write_csv(OUTPUT_RESULTS, summary_rows)
    plot_table(summary_rows)
    print(f"Saved {OUTPUT_RESULTS}", flush=True)
    print(f"Saved {OUTPUT_SVG}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

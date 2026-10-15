"""Aggregate tailored message-recovery accuracy across all parameter sets.

The experiment uses unfiltered Raw traces without trace alignment. Known
ground-truth message bits provide the class labels. It evaluates every crafted ciphertext at every
available trace-averaging count. Complete-byte and first-bit feature windows
are compared with LDA, Euclidean template distance, and correlation.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path

import matplotlib
import numpy as np

matplotlib.use("Agg")
import matplotlib.pyplot as plt


KEY_COUNT = 10
COEFFICIENT_COUNT = 256
BYTE_COUNT = 32
ROTATION_COUNT = 8
REPETITION_COUNT = 100
SAMPLE_COUNT = 10_000
FIRST_BIT_RADIUS = 8
METHODS = ("LDA", "Euclidean", "Correlation")
FEATURE_LEVELS = ("Complete Byte", "First Bit")
FILTER_LABEL = "Raw"
ALIGNMENT_LABEL = "None"
LABEL_SOURCE = "Ground Truth"

HERE = Path(__file__).resolve().parent
PQM4_ROOT = HERE.parents[2]
TRACE_ROOT = PQM4_ROOT / "Trace" / "New_method"
PROFILING_TRACE_ROOT = PQM4_ROOT / "Trace" / "Profiling"
PROFILING_MODEL_ROOT = (
    PQM4_ROOT / "DataAnalysis" / "Profiling" / "results"
)
GROUND_TRUTH_ROOT = PQM4_ROOT / "test_random_generated_secret_key"
CODEBOOK_PATH = (
    PQM4_ROOT / "chosen_ciphertext_prefix_milestones"
    / "chosen_ciphertext_codebooks_001.csv"
)
RESULT_PATH = HERE / "message_recovery_results.csv"
PLOT_RESULT_PATH = HERE / "message_recovery_plot.csv"
FIGURE_PATH = HERE / "message_recovery_accuracy.svg"


@dataclass(frozen=True)
class Config:
    parameter_set: int
    polynomial_count: int
    secret_min: int
    secret_max: int
    ciphertext_count: int

    @property
    def secret_values(self) -> np.ndarray:
        return np.arange(self.secret_min, self.secret_max + 1, dtype=np.int8)

    @property
    def traces_per_polynomial(self) -> int:
        return self.ciphertext_count * ROTATION_COUNT * REPETITION_COUNT

    @property
    def total_message_bits(self) -> int:
        return KEY_COUNT * self.polynomial_count * self.ciphertext_count * COEFFICIENT_COUNT


@dataclass(frozen=True)
class FeatureModel:
    indices: np.ndarray
    offsets: np.ndarray
    mean_zero: np.ndarray
    mean_one: np.ndarray
    lda_weights: tuple[np.ndarray, ...]
    lda_intercepts: tuple[float, ...]


CONFIGS = (
    Config(512, 2, -3, 3, 30),
    Config(768, 3, -2, 2, 20),
    Config(1024, 4, -2, 2, 20),
)


def load_codebook(config: Config) -> np.ndarray:
    with CODEBOOK_PATH.open(newline="", encoding="utf-8-sig") as source:
        rows = sorted(
            (row for row in csv.DictReader(source)
             if row["scheme"] == f"Kyber{config.parameter_set}"
             and row["construction"] == "zero_tail"),
            key=lambda row: int(row["ciphertext_index"]),
        )
    if [int(row["ciphertext_index"]) for row in rows] != list(
        range(1, config.ciphertext_count + 1)
    ):
        raise ValueError(f"incomplete ML-KEM-{config.parameter_set} codebook")
    declared = tuple(int(value) for value in rows[0]["secret_values"].split(";"))
    if declared != tuple(int(value) for value in config.secret_values):
        raise ValueError("codebook secret-value order does not match")
    patterns = [row["target_pattern"] for row in rows]
    return np.asarray(
        [[int(pattern[index]) for pattern in patterns]
         for index in range(config.secret_values.size)],
        dtype=np.uint8,
    )


def load_ground_truth(config: Config, key: int, polynomial: int) -> np.ndarray:
    path = (
        GROUND_TRUTH_ROOT / f"kyber{config.parameter_set}"
        / f"secretkey{key + 1}_poly{polynomial}_unprotected_kyber{config.parameter_set}.npy"
    )
    values = np.load(path, allow_pickle=False).astype(np.int8)
    if values.shape != (COEFFICIENT_COUNT,):
        raise ValueError(f"{path}: expected 256 coefficients, found {values.shape}")
    return values


def expected_message_bits(
    secret: np.ndarray, codewords: np.ndarray, config: Config
) -> np.ndarray:
    indices = secret.astype(np.int16) - config.secret_min
    if np.any(indices < 0) or np.any(indices >= config.secret_values.size):
        raise ValueError("ground-truth secret contains a value outside the codebook")
    return codewords[indices].T.astype(np.uint8, copy=False)


def discover_complete_pairs(config: Config) -> list[tuple[int, Path]]:
    directory = TRACE_ROOT / f"kyber{config.parameter_set}"
    required = [
        directory / f"key{key + 1}_polynomial{polynomial}.npz"
        for key in range(KEY_COUNT)
        for polynomial in range(config.polynomial_count)
    ]
    missing = [path for path in required if not path.is_file()]
    if missing:
        raise FileNotFoundError(
            f"ML-KEM-{config.parameter_set}: {len(missing)} merged files missing"
        )
    return [(1, directory)]


def load_raw_model(config: Config) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    path = PROFILING_MODEL_ROOT / f"kyber{config.parameter_set}_raw_profiling_model.npz"
    with np.load(path, allow_pickle=False) as model:
        parameter_set = int(model["parameter_set"])
        filter_name = str(model["filter_name"])
        points = model["poi_points"].astype(np.int32)
        offsets = model["poi_offsets"].astype(np.int32)
        period_peaks = model["period_peaks"].astype(np.int32)
    if parameter_set != config.parameter_set or filter_name != "none_raw_trace":
        raise ValueError(f"wrong Raw profiling model metadata in {path}")
    if offsets.shape != (BYTE_COUNT + 1,) or int(offsets[-1]) != points.size:
        raise ValueError(f"invalid POI layout in {path}")
    if period_peaks.shape != (BYTE_COUNT, 8):
        raise ValueError(f"invalid bit-peak layout in {path}")
    return points, offsets, period_peaks


def first_bit_feature_indices(
    points: np.ndarray, offsets: np.ndarray, period_peaks: np.ndarray
) -> tuple[np.ndarray, np.ndarray]:
    selected: list[np.ndarray] = []
    selected_offsets = [0]
    for byte in range(BYTE_COUNT):
        first, last = int(offsets[byte]), int(offsets[byte + 1])
        local_indices = np.arange(first, last, dtype=np.int32)
        byte_points = points[first:last]
        center = int(period_peaks[byte, 0])
        mask = ((byte_points >= center - FIRST_BIT_RADIUS)
                & (byte_points <= center + FIRST_BIT_RADIUS))
        if not np.any(mask):
            raise ValueError(f"byte {byte}: no first-bit POI")
        selected.append(local_indices[mask])
        selected_offsets.append(selected_offsets[-1] + int(np.count_nonzero(mask)))
    return np.concatenate(selected), np.asarray(selected_offsets, dtype=np.int32)


def load_profiling_features(
    config: Config, points: np.ndarray
) -> tuple[np.ndarray, np.ndarray]:
    root = PROFILING_TRACE_ROOT / f"kyber{config.parameter_set}" / "byte_patterns"
    zero = np.load(root / "00000000.npy", mmap_mode="r", allow_pickle=False)
    one = np.load(root / "10000000.npy", mmap_mode="r", allow_pickle=False)
    expected = (2_000, SAMPLE_COUNT)
    if zero.shape != expected or one.shape != expected:
        raise ValueError("unexpected profiling-trace shape")
    return np.asarray(zero[:, points], dtype=np.float64), np.asarray(
        one[:, points], dtype=np.float64
    )


def train_feature_model(
    zero: np.ndarray,
    one: np.ndarray,
    indices: np.ndarray,
    offsets: np.ndarray,
    label: str,
) -> FeatureModel:
    selected_zero = zero[:, indices]
    selected_one = one[:, indices]
    mean_zero = np.mean(selected_zero, axis=0)
    mean_one = np.mean(selected_one, axis=0)
    variance_zero = np.var(selected_zero, axis=0, ddof=1)
    variance_one = np.var(selected_one, axis=0, ddof=1)
    weights: list[np.ndarray] = []
    intercepts: list[float] = []
    for byte in range(BYTE_COUNT):
        first, last = int(offsets[byte]), int(offsets[byte + 1])
        difference = mean_one[first:last] - mean_zero[first:last]
        pooled_diagonal = (
            variance_zero[first:last] + variance_one[first:last] + 1e-12
        )
        weight = difference / pooled_diagonal
        intercept = -0.5 * float(
            np.dot(weight, mean_one[first:last] + mean_zero[first:last])
        )
        weights.append(weight.astype(np.float64, copy=True))
        intercepts.append(intercept)
    print(f"Trained {label} models", flush=True)
    return FeatureModel(indices, offsets, mean_zero, mean_one,
                        tuple(weights), tuple(intercepts))


def load_attack_traces(
    path: Path, config: Config, key: int, polynomial: int
) -> np.ndarray:
    with np.load(path, allow_pickle=False) as dataset:
        if int(dataset["parameter_set"]) != config.parameter_set:
            raise ValueError(f"parameter-set mismatch in {path}")
        traces = np.asarray(dataset["traces"], dtype=np.float32)
        key_indices = np.asarray(dataset["key_indices"])
        polynomial_indices = np.asarray(dataset["polynomial_indices"])
        ciphertexts = np.asarray(dataset["ciphertext_indices"])
        rotations = np.asarray(dataset["rotations"])
        repetitions = np.asarray(dataset["repetitions"])
    expected_shape = (config.traces_per_polynomial, SAMPLE_COUNT)
    if traces.shape != expected_shape:
        raise ValueError(f"{path}: {traces.shape}, expected {expected_shape}")
    slots = np.arange(config.traces_per_polynomial)
    expected_repetitions = slots % REPETITION_COUNT
    remaining = slots // REPETITION_COUNT
    expected_rotations = remaining % ROTATION_COUNT
    expected_ciphertexts = remaining // ROTATION_COUNT
    if not (np.all(key_indices == key)
            and np.all(polynomial_indices == polynomial)
            and np.array_equal(repetitions, expected_repetitions)
            and np.array_equal(rotations, expected_rotations)
            and np.array_equal(ciphertexts, expected_ciphertexts)):
        raise ValueError(f"unexpected trace order in {path}")
    return traces


def correlation_scores(samples: np.ndarray, template: np.ndarray) -> np.ndarray:
    centered_samples = samples - np.mean(samples, axis=2, keepdims=True)
    centered_template = template - float(np.mean(template))
    numerator = np.sum(centered_samples * centered_template[None, None, :], axis=2)
    denominator = np.sqrt(
        np.sum(centered_samples * centered_samples, axis=2)
        * float(np.dot(centered_template, centered_template))
    )
    return np.divide(numerator, denominator,
                     out=np.full_like(numerator, -np.inf), where=denominator > 0)


def hard_message_bits(
    averaged: np.ndarray,
    model: FeatureModel,
    method: str,
    ciphertext_count: int,
) -> np.ndarray:
    selected = averaged[:, :, model.indices]
    recovered = np.empty((ciphertext_count, COEFFICIENT_COUNT), dtype=np.uint8)
    for byte in range(BYTE_COUNT):
        first, last = int(model.offsets[byte]), int(model.offsets[byte + 1])
        samples = selected[:, :, first:last]
        if method == "LDA":
            decisions = (
                samples @ model.lda_weights[byte] + model.lda_intercepts[byte]
            ) >= 0.0
        elif method == "Euclidean":
            distance_zero = np.sum(
                (samples - model.mean_zero[None, None, first:last]) ** 2, axis=2
            )
            distance_one = np.sum(
                (samples - model.mean_one[None, None, first:last]) ** 2, axis=2
            )
            decisions = distance_one < distance_zero
        elif method == "Correlation":
            correlation_zero = correlation_scores(samples, model.mean_zero[first:last])
            correlation_one = correlation_scores(samples, model.mean_one[first:last])
            decisions = correlation_one > correlation_zero
        else:
            raise ValueError(f"unknown classification method: {method}")
        recovered[:, byte * ROTATION_COUNT:(byte + 1) * ROTATION_COUNT] = (
            decisions.astype(np.uint8)
        )
    return recovered


def evaluate_parameter_set(
    config: Config,
    pairs: list[tuple[int, Path]],
) -> tuple[dict[tuple[str, str], np.ndarray], int, int]:
    points, byte_offsets, period_peaks = load_raw_model(config)
    byte_indices = np.arange(points.size, dtype=np.int32)
    bit_indices, bit_offsets = first_bit_feature_indices(
        points, byte_offsets, period_peaks
    )
    zero, one = load_profiling_features(config, points)
    models = {
        "Complete Byte": train_feature_model(
            zero, one, byte_indices, byte_offsets, "complete-byte"
        ),
        "First Bit": train_feature_model(
            zero, one, bit_indices, bit_offsets, "first-bit"
        ),
    }
    del zero, one
    total_averages = len(pairs) * REPETITION_COUNT
    correct = {
        (method, level): np.zeros(total_averages, dtype=np.int64)
        for method in METHODS for level in FEATURE_LEVELS
    }
    codewords = load_codebook(config)
    for key in range(KEY_COUNT):
        for polynomial in range(config.polynomial_count):
            secret = load_ground_truth(config, key, polynomial)
            expected = expected_message_bits(secret, codewords, config)
            cumulative = np.zeros(
                (config.ciphertext_count, ROTATION_COUNT, points.size),
                dtype=np.float64,
            )
            averaging_count = 0
            for pair, directory in pairs:
                path = directory / f"key{key + 1}_polynomial{polynomial}.npz"
                traces = load_attack_traces(path, config, key, polynomial)
                features = np.asarray(traces[:, points], dtype=np.float64).reshape(
                    config.ciphertext_count, ROTATION_COUNT,
                    REPETITION_COUNT, points.size
                )
                del traces
                for repetition in range(REPETITION_COUNT):
                    cumulative += features[:, :, repetition, :]
                    averaging_count += 1
                    averaged = cumulative / averaging_count
                    for level in FEATURE_LEVELS:
                        for method in METHODS:
                            recovered = hard_message_bits(
                                averaged, models[level], method,
                                config.ciphertext_count
                            )
                            correct[(method, level)][averaging_count - 1] += (
                                np.count_nonzero(recovered == expected)
                            )
                del features
                print(
                    f"ML-KEM-{config.parameter_set}: key {key + 1}/{KEY_COUNT}, "
                    f"polynomial {polynomial + 1}/{config.polynomial_count}, "
                    f"pair {pair} complete",
                    flush=True,
                )
    return correct, config.total_message_bits, len(pairs)


def write_results(
    combined: dict[tuple[str, str], np.ndarray],
    total_message_bits: int,
    averaging_count: int,
    pair_counts: dict[int, int],
) -> None:
    rows: list[dict[str, object]] = []
    for method in METHODS:
        for level in FEATURE_LEVELS:
            for index in range(averaging_count):
                count = int(combined[(method, level)][index])
                rows.append({
                    "parameter_sets": "512;768;1024",
                    "method": method,
                    "feature_level": level,
                    "decision": "Hard",
                    "filter": FILTER_LABEL,
                    "alignment": ALIGNMENT_LABEL,
                    "label_source": LABEL_SOURCE,
                    "averaging_count": index + 1,
                    "correct_message_bits": count,
                    "total_message_bits": total_message_bits,
                    "accuracy_percent": 100.0 * count / total_message_bits,
                    "pairs_512": pair_counts[512],
                    "pairs_768": pair_counts[768],
                    "pairs_1024": pair_counts[1024],
                })
    with RESULT_PATH.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    plot_rows: list[dict[str, object]] = []
    for index in range(averaging_count):
        plot_rows.append({
            "averaging_count": index + 1,
            "lda_complete_byte": (
                100.0 * int(combined[("LDA", "Complete Byte")][index])
                / total_message_bits
            ),
            "lda_first_bit": (
                100.0 * int(combined[("LDA", "First Bit")][index])
                / total_message_bits
            ),
            "euclidean_complete_byte": (
                100.0 * int(combined[("Euclidean", "Complete Byte")][index])
                / total_message_bits
            ),
            "euclidean_first_bit": (
                100.0 * int(combined[("Euclidean", "First Bit")][index])
                / total_message_bits
            ),
            "correlation_complete_byte": (
                100.0 * int(combined[("Correlation", "Complete Byte")][index])
                / total_message_bits
            ),
            "correlation_first_bit": (
                100.0 * int(combined[("Correlation", "First Bit")][index])
                / total_message_bits
            ),
        })
    with PLOT_RESULT_PATH.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(plot_rows[0]))
        writer.writeheader()
        writer.writerows(plot_rows)


def plot_results() -> None:
    with RESULT_PATH.open(newline="", encoding="utf-8-sig") as source:
        rows = list(csv.DictReader(source))
    figure, axes = plt.subplots(
        1, 3, figsize=(9.0, 2.65), dpi=160, sharex=True, sharey=True
    )
    styles = {
        "Complete Byte": ("#0072B2", "-"),
        "First Bit": ("#D55E00", "--"),
    }
    maximum = max(int(row["averaging_count"]) for row in rows)
    tick_step = 30 if maximum >= 90 else max(10, maximum // 4)
    x_ticks = sorted(set([1, *range(tick_step, maximum + 1, tick_step), maximum]))
    for axis, method in zip(axes, METHODS):
        for level in FEATURE_LEVELS:
            selected = [row for row in rows
                        if row["method"] == method and row["feature_level"] == level]
            x = np.asarray([int(row["averaging_count"]) for row in selected])
            y = np.asarray([float(row["accuracy_percent"]) for row in selected])
            color, linestyle = styles[level]
            axis.plot(x, y, color=color, linestyle=linestyle, linewidth=1.8)
        axis.set_xlim(1, maximum)
        axis.set_ylim(0, 101)
        axis.set_xticks(x_ticks)
        axis.set_yticks(np.arange(0, 101, 20))
        axis.grid(alpha=0.22, linewidth=0.55)
        axis.tick_params(labelsize=8, length=3)
    figure.subplots_adjust(
        left=0.065, right=0.995, bottom=0.12, top=0.985, wspace=0.08
    )
    figure.savefig(FIGURE_PATH, format="svg", facecolor="white", bbox_inches="tight")
    plt.close(figure)


def main() -> int:
    available_pairs = {
        config.parameter_set: discover_complete_pairs(config) for config in CONFIGS
    }
    common_pair_count = min(len(pairs) for pairs in available_pairs.values())
    selected_pairs = {
        parameter_set: pairs[:common_pair_count]
        for parameter_set, pairs in available_pairs.items()
    }
    print(
        f"Using {common_pair_count} complete acquisition pairs for every parameter set "
        f"({common_pair_count * REPETITION_COUNT} averaging counts)",
        flush=True,
    )
    parameter_results: dict[int, dict[tuple[str, str], np.ndarray]] = {}
    totals: dict[int, int] = {}
    pair_counts: dict[int, int] = {}
    for config in CONFIGS:
        result, total, pair_count = evaluate_parameter_set(
            config, selected_pairs[config.parameter_set]
        )
        parameter_results[config.parameter_set] = result
        totals[config.parameter_set] = total
        pair_counts[config.parameter_set] = pair_count
    common_count = min(
        len(next(iter(result.values()))) for result in parameter_results.values()
    )
    combined = {
        (method, level): sum(
            (parameter_results[config.parameter_set][(method, level)][:common_count]
             for config in CONFIGS),
            start=np.zeros(common_count, dtype=np.int64),
        )
        for method in METHODS for level in FEATURE_LEVELS
    }
    write_results(combined, sum(totals.values()), common_count, pair_counts)
    plot_results()
    print(f"Saved {RESULT_PATH}", flush=True)
    print(f"Saved {FIGURE_PATH}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

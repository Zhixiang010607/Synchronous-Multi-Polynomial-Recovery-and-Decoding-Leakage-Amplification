"""Build profiling models directly from the raw profiling trace banks.

The script detects the 32 byte intervals, selects points of interest, and
stores the two class templates used by the recovery analyses. No filtering is
applied to the traces.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib
import numpy as np
from scipy.signal import find_peaks

matplotlib.use("Agg")
import matplotlib.pyplot as plt


PARAMETER_SETS = (512, 768, 1024)
PATTERNS = (
    "00000000", "10000000", "11000000", "11100000", "11110000",
    "11111000", "11111100", "11111110", "11111111",
)
TRACE_COUNT_PER_CLASS = 2_000
SAMPLE_COUNT = 10_000
PRESAMPLES = 3_000
MESSAGE_START = 3_033
MESSAGE_WINDOW_END = 7_500
BYTE_COUNT = 32
PEAKS_PER_BYTE = 8
PEAK_MINIMUM_DISTANCE = 12
PEAK_PROMINENCE_FRACTION = 0.01
POI_T_THRESHOLD = 4.5

PQM4_ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
DEFAULT_TRACE_ROOT = PQM4_ROOT / "Trace" / "Profiling"
DEFAULT_OUTPUT_ROOT = HERE / "results"


def class_statistics(path: Path) -> tuple[np.ndarray, np.ndarray]:
    traces = np.load(path, mmap_mode="r", allow_pickle=False)
    expected = (TRACE_COUNT_PER_CLASS, SAMPLE_COUNT)
    if traces.shape != expected or traces.dtype != np.float32:
        raise ValueError(f"{path}: {traces.shape}/{traces.dtype}, expected {expected}/float32")
    sums = np.zeros(SAMPLE_COUNT, dtype=np.float64)
    squared = np.zeros(SAMPLE_COUNT, dtype=np.float64)
    for first in range(0, TRACE_COUNT_PER_CLASS, 100):
        block = np.asarray(traces[first:first + 100], dtype=np.float64)
        if not np.isfinite(block).all():
            raise ValueError(f"non-finite sample in {path}, rows {first}:{first + len(block)}")
        sums += np.sum(block, axis=0, dtype=np.float64)
        squared += np.einsum("ij,ij->j", block, block, dtype=np.float64)
    mean = sums / TRACE_COUNT_PER_CLASS
    variance = np.maximum(
        (squared - sums * sums / TRACE_COUNT_PER_CLASS) / (TRACE_COUNT_PER_CLASS - 1),
        0.0,
    )
    return mean, variance


def detect_byte_peaks(overall_mean: np.ndarray) -> np.ndarray:
    window = overall_mean[MESSAGE_START:MESSAGE_WINDOW_END]
    prominence = max(
        float(np.ptp(window)) * PEAK_PROMINENCE_FRACTION,
        np.finfo(np.float64).eps,
    )
    local, _ = find_peaks(
        window,
        distance=PEAK_MINIMUM_DISTANCE,
        prominence=prominence,
    )
    required = BYTE_COUNT * PEAKS_PER_BYTE
    if local.size < required:
        raise ValueError(f"only {local.size} peaks detected; {required} are required")
    return (local[:required] + MESSAGE_START).astype(np.int32).reshape(
        BYTE_COUNT, PEAKS_PER_BYTE
    )


def build_model(parameter_set: int, trace_root: Path, output_root: Path) -> None:
    source = trace_root / f"kyber{parameter_set}" / "byte_patterns"
    means = np.empty((len(PATTERNS), SAMPLE_COUNT), dtype=np.float64)
    variances = np.empty_like(means)
    for index, pattern in enumerate(PATTERNS):
        path = source / f"{pattern}.npy"
        print(
            f"Kyber{parameter_set}: profiling class {pattern}",
            flush=True,
        )
        means[index], variances[index] = class_statistics(path)

    overall = np.mean(means, axis=0)
    peaks = detect_byte_peaks(overall)
    intervals = peaks[:, (0, -1)]
    denominator = np.sqrt(
        variances[0] / TRACE_COUNT_PER_CLASS
        + variances[1] / TRACE_COUNT_PER_CLASS
    )
    t_values = np.divide(
        means[1] - means[0],
        denominator,
        out=np.zeros(SAMPLE_COUNT, dtype=np.float64),
        where=denominator > 0,
    )

    points: list[np.ndarray] = []
    offsets = [0]
    for byte_index, (start, end) in enumerate(intervals):
        selected = np.flatnonzero(np.abs(t_values[start:end + 1]) > POI_T_THRESHOLD) + start
        if selected.size == 0:
            raise ValueError(
                f"Kyber{parameter_set} byte {byte_index}: no POI"
            )
        points.append(selected.astype(np.int32))
        offsets.append(offsets[-1] + selected.size)
    flattened = np.concatenate(points)
    template_means = means[:2, flattened]

    output_root.mkdir(parents=True, exist_ok=True)
    stem = "raw"
    filter_name = "none_raw_trace"
    display_filter = "Raw"
    model_path = output_root / f"kyber{parameter_set}_{stem}_profiling_model.npz"
    np.savez_compressed(
        model_path,
        parameter_set=np.asarray(parameter_set, dtype=np.int16),
        filter_name=np.asarray(filter_name),
        intervals=intervals.astype(np.int32),
        period_peaks=peaks.astype(np.int32),
        poi_points=flattened.astype(np.int32),
        poi_offsets=np.asarray(offsets, dtype=np.int32),
        template_means=template_means.astype(np.float64),
        class_counts=np.asarray([TRACE_COUNT_PER_CLASS, TRACE_COUNT_PER_CLASS], dtype=np.int32),
        poi_t_threshold=np.asarray(POI_T_THRESHOLD, dtype=np.float64),
    )

    figure, axis = plt.subplots(figsize=(14.0, 4.2), dpi=150)
    samples = np.arange(MESSAGE_START, MESSAGE_WINDOW_END)
    axis.plot(samples, means[0, MESSAGE_START:MESSAGE_WINDOW_END], linewidth=0.8,
              label="00000000 template", color="#2f5597")
    axis.plot(samples, means[1, MESSAGE_START:MESSAGE_WINDOW_END], linewidth=0.8,
              label="10000000 template", color="#c00000", alpha=0.86)
    for index, (start, end) in enumerate(intervals):
        axis.axvline(start, color="#5b9bd5", linewidth=0.35, alpha=0.45,
                     label="byte interval" if index == 0 else None)
        axis.axvline(end, color="#5b9bd5", linewidth=0.35, alpha=0.45)
    axis.set(
        title=f"Kyber{parameter_set}: {display_filter} profiling message templates",
        xlabel="Sample index",
        ylabel="Mean amplitude",
        xlim=(MESSAGE_START, MESSAGE_WINDOW_END - 1),
    )
    axis.grid(alpha=0.22)
    axis.legend(loc="best")
    figure.tight_layout()
    figure.savefig(
        output_root / f"kyber{parameter_set}_{stem}_message_templates.svg",
        format="svg", facecolor="white", bbox_inches="tight",
    )
    plt.close(figure)

    # Keep the wide publication figure as SVG only.
    long_figure, axes = plt.subplots(
        2, 1, figsize=(72.0, 6.5), dpi=120, sharex=True,
        gridspec_kw={"height_ratios": (2.0, 1.0)},
    )
    axes[0].plot(samples, means[0, MESSAGE_START:MESSAGE_WINDOW_END], linewidth=0.72,
                 label="00000000 template", color="#2f5597")
    axes[0].plot(samples, means[1, MESSAGE_START:MESSAGE_WINDOW_END], linewidth=0.72,
                 label="10000000 template", color="#c00000", alpha=0.82)
    selected_peaks = peaks.reshape(-1)
    axes[0].scatter(
        selected_peaks,
        overall[selected_peaks],
        s=18,
        marker="v",
        color="#00a651",
        edgecolors="white",
        linewidths=0.35,
        zorder=5,
        label="selected peaks",
    )
    difference = (
        means[1, MESSAGE_START:MESSAGE_WINDOW_END]
        - means[0, MESSAGE_START:MESSAGE_WINDOW_END]
    )
    axes[1].plot(samples, difference, linewidth=0.85, color="#7030a0",
                 label="10000000 - 00000000")
    axes[1].scatter(
        selected_peaks,
        means[1, selected_peaks] - means[0, selected_peaks],
        s=18,
        marker="v",
        color="#00a651",
        edgecolors="white",
        linewidths=0.35,
        zorder=5,
        label="selected peaks",
    )
    axes[1].axhline(0.0, color="#555555", linewidth=0.6)
    for byte_index, (start, end) in enumerate(intervals):
        for axis in axes:
            axis.axvline(start, color="#5b9bd5", linewidth=0.32, alpha=0.36,
                         label="byte interval" if byte_index == 0 and axis is axes[0] else None)
            axis.axvline(end, color="#5b9bd5", linewidth=0.32, alpha=0.36)
    axes[0].set_ylabel("Mean amplitude")
    axes[1].set_ylabel("Difference")
    axes[1].set_xlabel("Sample index")
    for axis in axes:
        axis.set_xlim(MESSAGE_START, MESSAGE_WINDOW_END - 1)
        axis.grid(alpha=0.20)
        axis.legend(loc="upper right")
    long_figure.suptitle(
        f"Kyber{parameter_set}: {display_filter} profiling templates and class difference",
        fontweight="bold",
    )
    long_figure.tight_layout()
    long_figure.savefig(
        output_root / f"kyber{parameter_set}_{stem}_message_templates_long.svg",
        format="svg", facecolor="white", bbox_inches="tight",
    )
    plt.close(long_figure)
    counts = np.diff(offsets)
    print(
        f"Kyber{parameter_set}: saved {model_path.name}; POIs="
        f"{int(np.sum(counts))}, min/median/max="
        f"{int(np.min(counts))}/{float(np.median(counts)):.1f}/{int(np.max(counts))}",
        flush=True,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parameter-set", choices=("all", "512", "768", "1024"), default="all")
    parser.add_argument("--trace-root", type=Path, default=DEFAULT_TRACE_ROOT)
    parser.add_argument("--output-root", type=Path, default=DEFAULT_OUTPUT_ROOT)
    args = parser.parse_args(argv)
    selected = PARAMETER_SETS if args.parameter_set == "all" else (int(args.parameter_set),)
    for parameter_set in selected:
        build_model(parameter_set, args.trace_root.resolve(), args.output_root.resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Generate synchronous-decoding template figures from the Kyber512 data.

The two classes are profiling traces for messages whose bytes are
``00000000`` and ``11111111``.  Byte b=11 is shown with the same layout and
vertical scales as the tailored-for-decoding figures in
the tailored message-decoding artifact.
"""

from __future__ import annotations

from pathlib import Path

import matplotlib
import numpy as np
from matplotlib.ticker import MaxNLocator

matplotlib.use("Agg")
import matplotlib.pyplot as plt


HERE = Path(__file__).resolve().parent
DATASET_ROOT = (
    HERE.parent
    / "DataAnalysis"
    / "Datasets"
    / "Kyber512Dataset_basic_codewords"
)

BYTE_INDEX = 11
BYTES_TO_PLOT = 1
TRACE_COUNT = 1000
BLOCK_SIZE = 100

PLOT_LEN = 8400
LOCAL_MAX_START = 60
LOCAL_MAX_END = 8205
LOCAL_MAX_CYCLE_SIZE = 16
LOCAL_MAX_REGULAR_DISTANCE = 11
LOCAL_MAX_CYCLE_END_DISTANCE = 20

TEMPLATE_YLIM = (-0.03, 0.055)
DIFFERENCE_YLIM = (-0.02, 0.02)

COLORS = {
    "zero": "#0072B2",
    "one": "#E69F00",
    "difference": "#6A3D9A",
    "separator": "#C00000",
    "zero_line": "#606060",
}


def class_mean(path: Path) -> np.ndarray:
    """Return the mean of the first TRACE_COUNT traces without loading all at once."""
    traces = np.load(path, mmap_mode="r", allow_pickle=False)
    if traces.ndim != 2:
        raise ValueError(f"Expected a 2D trace array, got {traces.shape} from {path}")
    if traces.shape[0] < TRACE_COUNT:
        raise ValueError(
            f"Need {TRACE_COUNT} traces in {path}, but only found {traces.shape[0]}"
        )

    total = np.zeros(traces.shape[1], dtype=np.float64)
    for first in range(0, TRACE_COUNT, BLOCK_SIZE):
        block = np.asarray(
            traces[first : min(first + BLOCK_SIZE, TRACE_COUNT)],
            dtype=np.float64,
        )
        total += np.sum(block, axis=0, dtype=np.float64)
    return total / TRACE_COUNT


def select_cycle_peaks(difference: np.ndarray) -> np.ndarray:
    """Reproduce the 512 peak selection used by the Kyber512 evaluation."""
    plot_len = min(PLOT_LEN, len(difference))
    d_plot = difference[:plot_len]
    search_end = min(LOCAL_MAX_END, plot_len - 2)
    candidates = [
        index
        for index in range(max(LOCAL_MAX_START, 1), search_end + 1)
        if d_plot[index] > d_plot[index - 1]
        and d_plot[index] >= d_plot[index + 1]
    ]

    base_peaks: list[int] = []
    for index in sorted(candidates, key=lambda item: d_plot[item], reverse=True):
        if all(
            abs(index - selected) >= LOCAL_MAX_REGULAR_DISTANCE
            for selected in base_peaks
        ):
            base_peaks.append(index)
    base_peaks.sort()

    selected_peaks: list[int] = []
    for index in base_peaks:
        if not selected_peaks:
            selected_peaks.append(index)
            continue
        position_in_cycle = len(selected_peaks) % LOCAL_MAX_CYCLE_SIZE
        required_distance = (
            LOCAL_MAX_CYCLE_END_DISTANCE
            if position_in_cycle == LOCAL_MAX_CYCLE_SIZE - 1
            else LOCAL_MAX_REGULAR_DISTANCE
        )
        if index - selected_peaks[-1] >= required_distance:
            selected_peaks.append(index)

    required_count = 256 * 2
    if len(selected_peaks) < required_count:
        raise ValueError(
            f"Need {required_count} peaks, but only found {len(selected_peaks)}"
        )
    return np.asarray(selected_peaks[:required_count], dtype=np.int32)


def interval_geometry(
    mean_zero: np.ndarray,
    mean_one: np.ndarray,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Return bit centers, interval edges, and the boundary between two bytes."""
    peaks = select_cycle_peaks(mean_one - mean_zero)
    first_peak = BYTE_INDEX * 8 * 2
    peak_slice = peaks[
        first_peak : first_peak + BYTES_TO_PLOT * 8 * 2
    ]
    centers = peak_slice.reshape(-1, 2).mean(axis=1)
    separators = (centers[:-1] + centers[1:]) / 2.0
    left = centers[0] - (centers[1] - centers[0]) / 2.0
    right = centers[-1] + (centers[-1] - centers[-2]) / 2.0
    edges = np.concatenate(([left], separators, [right]))
    byte_boundary = np.asarray([], dtype=np.float64)
    return centers, edges, byte_boundary


def style_axis(
    axis: plt.Axes,
    centers: np.ndarray,
    edges: np.ndarray,
    byte_boundary: np.ndarray,
    ylabel: str,
    ylim: tuple[float, float],
) -> None:
    """Apply the publication style shared with the zero-tail figures."""
    for separator in edges[1:-1]:
        is_byte_edge = bool(np.any(np.isclose(separator, byte_boundary)))
        axis.axvline(
            separator,
            color=COLORS["separator"],
            linewidth=1.15 if is_byte_edge else 0.78,
            linestyle=(0, (4.0, 3.0)),
            alpha=0.90 if is_byte_edge else 0.72,
            zorder=4,
        )

    for bit, center in enumerate(centers):
        axis.text(
            center,
            1.025,
            f"bit {bit % 8}",
            transform=axis.get_xaxis_transform(),
            ha="center",
            va="bottom",
            fontsize=11.5,
            color="black",
            clip_on=False,
        )

    axis.set_xlim(edges[0], edges[-1])
    axis.set_ylim(*ylim)
    axis.set_xlabel("Sample index", fontsize=11.5)
    axis.set_ylabel(ylabel, fontsize=11.5)
    axis.xaxis.set_major_locator(MaxNLocator(nbins=4, integer=True))
    axis.yaxis.set_major_locator(MaxNLocator(nbins=5))
    axis.tick_params(axis="both", labelsize=9.8, width=0.65, length=3.0)
    axis.grid(axis="y", color="#B8B8B8", linewidth=0.45, alpha=0.45)
    for spine in axis.spines.values():
        spine.set_color("#303030")
        spine.set_linewidth(0.75)
    axis.margins(x=0.0)


def save_figure(figure: plt.Figure, svg_path: Path) -> None:
    figure.savefig(
        svg_path,
        format="svg",
        facecolor="white",
        bbox_inches="tight",
        pad_inches=0.025,
    )
    plt.close(figure)


def generate() -> None:
    raw_zero = class_mean(DATASET_ROOT / "profiling0_kyber512.npy")
    raw_one = class_mean(DATASET_ROOT / "profiling1_kyber512.npy")
    centers, edges, byte_boundary = interval_geometry(raw_zero, raw_one)

    first = int(np.floor(edges[0]))
    last = int(np.ceil(edges[-1]))
    samples = np.arange(first, last + 1)
    zero_segment = raw_zero[first : last + 1]
    one_segment = raw_one[first : last + 1]
    difference = one_segment - zero_segment

    plt.rcParams.update(
        {
            "font.family": "serif",
            "font.serif": ["Times New Roman", "STIXGeneral", "DejaVu Serif"],
            "svg.fonttype": "none",
            "axes.linewidth": 0.75,
        }
    )

    template_figure, template_axis = plt.subplots(figsize=(4.3, 2.65))
    template_axis.plot(
        samples,
        zero_segment,
        color=COLORS["zero"],
        linewidth=1.25,
        linestyle="-",
        zorder=2,
    )
    template_axis.plot(
        samples,
        one_segment,
        color=COLORS["one"],
        linewidth=1.35,
        linestyle=(0, (5.0, 2.6)),
        zorder=3,
    )
    style_axis(
        template_axis,
        centers,
        edges,
        byte_boundary,
        "Mean amplitude (a.u.)",
        TEMPLATE_YLIM,
    )
    template_figure.subplots_adjust(left=0.175, right=0.995, bottom=0.215, top=0.835)
    save_figure(
        template_figure,
        HERE / "synchronous_complete_byte_templates.svg",
    )

    difference_figure, difference_axis = plt.subplots(figsize=(4.3, 2.65))
    difference_axis.axhline(
        0.0,
        color=COLORS["zero_line"],
        linewidth=0.60,
        alpha=0.70,
        zorder=1,
    )
    difference_axis.plot(
        samples,
        difference,
        color=COLORS["difference"],
        linewidth=1.15,
        zorder=3,
    )
    style_axis(
        difference_axis,
        centers,
        edges,
        byte_boundary,
        "Difference (a.u.)",
        DIFFERENCE_YLIM,
    )
    difference_figure.subplots_adjust(
        left=0.175,
        right=0.995,
        bottom=0.215,
        top=0.835,
    )
    save_figure(
        difference_figure,
        HERE / "synchronous_complete_byte_template_difference.svg",
    )


def main() -> None:
    generate()


if __name__ == "__main__":
    main()

"""Generate the CHES subfigures for complete-byte leakage.

The figures use the unfiltered Kyber512 profiling means from byte index 11.
The tailored-for-decoding figures show two bytes, while the Xu comparison
figures show one byte.
The script produces SVG figures.
"""

from __future__ import annotations

from pathlib import Path

import matplotlib
import numpy as np
from matplotlib.ticker import MaxNLocator

matplotlib.use("Agg")
import matplotlib.pyplot as plt


HERE = Path(__file__).resolve().parent
PQM4_ROOT = HERE.parent
TRACE_ROOT = PQM4_ROOT / "Trace" / "Profiling"
MODEL_ROOT = (
    PQM4_ROOT / "DataAnalysis" / "Profiling" / "results"
)

PARAMETER_SET = 512
BYTE_INDEX = 11
PATTERN_PAIRS = {
    "tailored_decoding_byte": ("00000000", "10000000"),
    "xu_complete_byte": ("00000000", "11111111"),
}
BLOCK_SIZE = 100

# Shared limits used for the direct comparison with the synchronous
# construction generated in Novel-Chosen-Ciphertext-Attack.
COMPARISON_TEMPLATE_YLIM = (-0.03, 0.055)
COMPARISON_DIFFERENCE_YLIM = (-0.02, 0.02)

COLORS = {
    "zero": "#0072B2",
    "one": "#E69F00",
    "difference": "#6A3D9A",
    "separator": "#C00000",
    "zero_line": "#606060",
}


def raw_mean(path: Path) -> np.ndarray:
    """Return the class mean of the raw traces without filtering or alignment."""
    traces = np.load(path, mmap_mode="r", allow_pickle=False)
    total = np.zeros(traces.shape[1], dtype=np.float64)
    for first in range(0, traces.shape[0], BLOCK_SIZE):
        raw = np.asarray(traces[first : first + BLOCK_SIZE], dtype=np.float64)
        total += np.sum(raw, axis=0, dtype=np.float64)
    return total / traces.shape[0]


def interval_geometry(
    bytes_to_plot: int,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Return the centers, edges, and internal byte boundary."""
    model_path = MODEL_ROOT / f"kyber{PARAMETER_SET}_raw_profiling_model.npz"
    with np.load(model_path, allow_pickle=False) as model:
        all_centers = model["period_peaks"].astype(np.int32).reshape(-1)

    first = BYTE_INDEX * 8
    centers = all_centers[first : first + bytes_to_plot * 8]
    separators = (centers[:-1] + centers[1:]) / 2.0
    left = centers[0] - (centers[1] - centers[0]) / 2.0
    right = centers[-1] + (centers[-1] - centers[-2]) / 2.0
    edges = np.concatenate(([left], separators, [right]))
    byte_boundary = (
        np.asarray([edges[8]], dtype=np.float64)
        if bytes_to_plot > 1
        else np.asarray([], dtype=np.float64)
    )
    return centers, edges, byte_boundary


def style_axis(
    axis: plt.Axes,
    centers: np.ndarray,
    edges: np.ndarray,
    byte_boundary: np.ndarray,
    ylabel: str,
    ylim: tuple[float, float] | None = None,
    x_tick_count: int = 4,
) -> None:
    """Apply the shared publication style and mark all bit intervals."""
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
    if ylim is not None:
        axis.set_ylim(*ylim)
    axis.set_xlabel("Sample index", fontsize=11.5)
    axis.set_ylabel(ylabel, fontsize=11.5)
    axis.xaxis.set_major_locator(MaxNLocator(nbins=x_tick_count, integer=True))
    axis.yaxis.set_major_locator(MaxNLocator(nbins=5))
    axis.tick_params(axis="both", labelsize=9.8, width=0.65, length=3.0)
    axis.grid(axis="y", color="#B8B8B8", linewidth=0.45, alpha=0.45)
    for spine in axis.spines.values():
        spine.set_color("#303030")
        spine.set_linewidth(0.75)
    axis.margins(x=0.0, y=0.12)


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
    source = TRACE_ROOT / f"kyber{PARAMETER_SET}" / "byte_patterns"

    pattern_templates = {
        pattern: raw_mean(source / f"{pattern}.npy")
        for pattern in sorted(
            {pattern for pair in PATTERN_PAIRS.values() for pattern in pair}
        )
    }

    plt.rcParams.update(
        {
            "font.family": "serif",
            "font.serif": ["Times New Roman", "STIXGeneral", "DejaVu Serif"],
            "svg.fonttype": "none",
            "axes.linewidth": 0.75,
        }
    )

    for output_prefix, patterns in PATTERN_PAIRS.items():
        is_tailored = output_prefix == "tailored_decoding_byte"
        bytes_to_plot = 2 if is_tailored else 1
        centers, edges, byte_boundary = interval_geometry(bytes_to_plot)
        first = int(np.floor(edges[0]))
        last = int(np.ceil(edges[-1]))
        samples = np.arange(first, last + 1)
        zero_segment = pattern_templates[patterns[0]][first : last + 1]
        one_segment = pattern_templates[patterns[1]][first : last + 1]
        difference = one_segment - zero_segment
        template_ylim = (
            COMPARISON_TEMPLATE_YLIM
            if is_tailored
            else None
        )
        difference_ylim = (
            COMPARISON_DIFFERENCE_YLIM
            if is_tailored
            else None
        )

        figure_size = (8.0, 2.75) if is_tailored else (4.3, 2.65)
        margins = (
            (0.105, 0.995, 0.205, 0.855)
            if is_tailored
            else (0.175, 0.995, 0.215, 0.835)
        )
        x_tick_count = 6 if is_tailored else 4

        template_figure, template_axis = plt.subplots(figsize=figure_size)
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
            alpha=1.0,
            zorder=3,
        )
        style_axis(
            template_axis,
            centers,
            edges,
            byte_boundary,
            "Mean amplitude (a.u.)",
            template_ylim,
            x_tick_count,
        )
        template_figure.subplots_adjust(
            left=margins[0],
            right=margins[1],
            bottom=margins[2],
            top=margins[3],
        )
        save_figure(template_figure, HERE / f"{output_prefix}_templates.svg")

        difference_figure, difference_axis = plt.subplots(figsize=figure_size)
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
            difference_ylim,
            x_tick_count,
        )
        difference_figure.subplots_adjust(
            left=margins[0],
            right=margins[1],
            bottom=margins[2],
            top=margins[3],
        )
        save_figure(
            difference_figure,
            HERE / f"{output_prefix}_template_difference.svg",
        )


def main() -> None:
    generate()


if __name__ == "__main__":
    main()

"""Deterministic fixed-prefix soft recovery for the six Kyber settings.

The basic-codeword settings use their fixed ciphertext counts (6, 8, and 10).
For the longer-codeword settings, every ciphertext prefix is evaluated. A
prefix is eligible for the final table only when it gives a distinct binary
codeword to every secret candidate. Within each ciphertext block, recovery
always uses the first N Raw traces; no filtering, alignment, or random
sampling is performed. LDA, Euclidean distance, and correlation are evaluated
with the same intervals, traces, and ground-truth keys.
"""

from pathlib import Path
import argparse
import csv
import gc
import importlib
import importlib.util

import numpy as np
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


BASE_DIR = Path(__file__).resolve().parent
OUTPUT_CSV = BASE_DIR / "ExperimentResult" / "ciphertext_prefix_soft_recovery_grid.csv"
OUTPUT_SELECTED_CSV = BASE_DIR / "ExperimentResult" / "ciphertext_prefix_soft_recovery_summary.csv"
OUTPUT_TABLE = BASE_DIR / "ExperimentResult" / "ciphertext_prefix_soft_recovery_summary.tex"
OUTPUT_SVG = BASE_DIR / "ExperimentResult" / "ciphertext_prefix_soft_recovery_summary.svg"
METHODS = ("LDA", "Euclidean", "Correlation")

SETTINGS = (
    {"parameter_set": "Kyber512", "construction": "Basic codewords", "kind": "synchronous", "module": "EvaluateSynchronous_Kyber512", "file_suffix": "kyber512", "maximum_ciphertexts": 6},
    {"parameter_set": "Kyber768", "construction": "Basic codewords", "kind": "synchronous", "module": "EvaluateSynchronous_Kyber768", "file_suffix": "kyber768", "maximum_ciphertexts": 8},
    {"parameter_set": "Kyber1024", "construction": "Basic codewords", "kind": "synchronous", "module": "EvaluateSynchronous_Kyber1024", "file_suffix": "kyber1024", "maximum_ciphertexts": 10},
    {"parameter_set": "Kyber512", "construction": "Longer codewords", "kind": "longer_codewords", "module": "EvaluateLongerCodewords_Kyber512", "module_path": "LongerCodewords/EvaluateLongerCodewords_Kyber512.py", "file_suffix": "kyber512", "maximum_ciphertexts": 30},
    {"parameter_set": "Kyber768", "construction": "Longer codewords", "kind": "longer_codewords", "module": "EvaluateLongerCodewords_Kyber768", "module_path": "LongerCodewords/EvaluateLongerCodewords_Kyber768.py", "file_suffix": "kyber768", "maximum_ciphertexts": 40},
    {"parameter_set": "Kyber1024", "construction": "Longer codewords", "kind": "longer_codewords", "module": "EvaluateLongerCodewords_Kyber1024", "module_path": "LongerCodewords/EvaluateLongerCodewords_Kyber1024.py", "file_suffix": "kyber1024", "maximum_ciphertexts": 61},
)


def load_module(setting):
    if "module_path" not in setting:
        return importlib.import_module(setting["module"])
    module_path = BASE_DIR / setting["module_path"]
    spec = importlib.util.spec_from_file_location(setting["module"], module_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load module from {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_setting_data(setting):
    module = load_module(setting)
    dataset_dir = module.DATASET_DIR
    suffix = setting["file_suffix"]
    profiling_0 = module.load_traces(dataset_dir / f"profiling0_{suffix}.npy")
    profiling_1 = module.load_traces(dataset_dir / f"profiling1_{suffix}.npy")
    interval_models = module.prepare_lda_templates(profiling_0, profiling_1, None)
    del profiling_0, profiling_1

    if setting["kind"] == "synchronous":
        key_indices = range(module.FIRST_KEY_INDEX, module.LAST_KEY_INDEX + 1)
    else:
        key_indices = range(1, module.KEY_COUNT + 1)

    key_data = []
    expected = setting["maximum_ciphertexts"] * module.POOL_TRACES_PER_MESSAGE
    for key_index in key_indices:
        path = dataset_dir / f"secretkey{key_index}_{suffix}.npy"
        traces = np.load(path, mmap_mode="r")
        if traces.ndim != 2 or traces.shape[0] < expected:
            raise ValueError(f"Invalid attack trace array {path}: {traces.shape}")
        key_data.append((key_index, traces, module.load_reference_key(key_index)))
    return module, interval_models, key_data


def synchronous_phase_codebooks(module):
    """Return (trace offset, polynomial indices, patterns, values) per phase."""
    if hasattr(module, "phase0_candidate_patterns"):
        specifications = (
            (
                0,
                (0,),
                module.phase0_candidate_patterns,
                module.phase0_candidate_values,
            ),
            (
                module.PHASE0_CHOSEN_CIPHERTEXT_COUNT,
                (1, 2),
                module.phase1_candidate_patterns,
                module.phase1_candidate_values,
            ),
        )
    elif getattr(module, "ATTACK_PHASE_COUNT", 1) > 1:
        specifications = tuple(
            (
                phase * module.CHOSEN_CIPHERTEXT_COUNT,
                (2 * phase, 2 * phase + 1),
                module.secret_candidate_patterns,
                module.secret_candidate_values,
            )
            for phase in range(module.ATTACK_PHASE_COUNT)
        )
    else:
        specifications = (
            (
                0,
                tuple(range(module.KYBER_K)),
                module.secret_candidate_patterns,
                module.secret_candidate_values,
            ),
        )

    phases = []
    for offset, polynomial_indices, patterns, values in specifications:
        pattern_array = np.asarray(patterns, dtype=np.int8)
        value_array = np.asarray(values, dtype=np.int16)
        if value_array.ndim == 1:
            value_array = value_array[:, None]
        if value_array.shape[1] != len(polynomial_indices):
            raise ValueError("phase candidate width does not match polynomial group")
        phases.append((offset, polynomial_indices, pattern_array, value_array))
    return phases


def common_row(setting, method, prefix, n, successful_keys, total_keys, correct_tuples,
               total_tuples, correct_individual, total_individual, injective,
               distinct_codewords):
    return {
        "parameter_set": setting["parameter_set"],
        "construction": setting["construction"],
        "method": method,
        "filter": "Raw",
        "alignment": "None",
        "label_source": "Ground Truth",
        "maximum_ciphertexts": setting["maximum_ciphertexts"],
        "ciphertext_prefix_length": int(prefix),
        "traces_averaged_per_ciphertext": int(n),
        "total_traces_per_key": int(prefix * n),
        "distinct_codewords": int(distinct_codewords),
        "injective_prefix": int(injective),
        "successful_keys": int(successful_keys),
        "total_keys": int(total_keys),
        "correct_secret_tuples": int(correct_tuples),
        "total_secret_tuples": int(total_tuples),
        "secret_tuple_accuracy": correct_tuples / total_tuples,
        "correct_individual_coefficients": int(correct_individual),
        "total_individual_coefficients": int(total_individual),
        "individual_coefficient_accuracy": correct_individual / total_individual,
        "all_keys_recovered": int(successful_keys == total_keys),
    }


def evaluate_synchronous(setting, max_n):
    label = f"{setting['parameter_set']} {setting['construction']}"
    print(f"\n[{label}] Building raw-trace templates...", flush=True)
    module, interval_models, key_data = load_setting_data(setting)
    phases = synchronous_phase_codebooks(module)
    max_l = setting["maximum_ciphertexts"]
    total_phase_ciphertexts = sum(phase[2].shape[1] for phase in phases)
    if total_phase_ciphertexts != max_l:
        raise ValueError(
            f"Phase codeword length {total_phase_ciphertexts} does not match {max_l}"
        )

    total_keys = len(key_data)
    total_tuples = total_keys * module.KYBER_N
    total_individual = total_tuples * module.KYBER_K
    distinct_codewords = int(np.prod([
        np.unique(phase[2], axis=0).shape[0] for phase in phases
    ]))
    rows = []
    selected_rows = []

    for method in METHODS:
        exact_keys = np.zeros(max_n, dtype=np.int32)
        correct_tuples = np.zeros(max_n, dtype=np.int64)
        correct_individual = np.zeros(max_n, dtype=np.int64)
        for key_number, (key_index, traces, reference_key) in enumerate(
            key_data, start=1
        ):
            reference_values = np.asarray(reference_key, dtype=np.int16).T
            recovered_values = np.empty(
                (max_n, module.KYBER_N, module.KYBER_K), dtype=np.int16
            )
            for offset, polynomial_indices, patterns, candidates in phases:
                scores = np.zeros(
                    (max_n, module.KYBER_N, patterns.shape[0]),
                    dtype=np.float64,
                )
                for local_ciphertext in range(patterns.shape[1]):
                    ciphertext = offset + local_ciphertext
                    start = ciphertext * module.POOL_TRACES_PER_MESSAGE
                    end = start + module.POOL_TRACES_PER_MESSAGE
                    costs = cumulative_bit_costs(
                        traces[start:end], interval_models,
                        module.ATTACK_SAMPLE_COUNT, max_n, method
                    )
                    scores += np.take(
                        costs, patterns[:, local_ciphertext], axis=2
                    )
                recovered_values[:, :, polynomial_indices] = candidates[
                    np.argmin(scores, axis=2)
                ]
                del scores
            tuple_counts = np.count_nonzero(
                np.all(
                    recovered_values == reference_values[None, :, :], axis=2
                ),
                axis=1,
            )
            correct_tuples += tuple_counts
            exact_keys += tuple_counts == module.KYBER_N
            correct_individual += np.count_nonzero(
                recovered_values == reference_values[None, :, :], axis=(1, 2)
            )
            print(
                f"[{label} {method}] processed key {key_number}/{total_keys} "
                f"(secretkey{key_index})",
                flush=True,
            )
            del recovered_values
            gc.collect()

        method_rows = []
        for n_index in range(max_n):
            method_rows.append(common_row(
                setting, method, max_l, n_index + 1,
                exact_keys[n_index], total_keys,
                correct_tuples[n_index], total_tuples,
                correct_individual[n_index], total_individual,
                True, distinct_codewords,
            ))
        rows.extend(method_rows)
        best_correct = max(
            int(row["correct_individual_coefficients"])
            for row in method_rows
        )
        selected = min(
            (
                row for row in method_rows
                if int(row["correct_individual_coefficients"]) == best_correct
            ),
            key=lambda row: (
                int(row["total_traces_per_key"]),
                int(row["traces_averaged_per_ciphertext"]),
            ),
        )
        selected_rows.append(selected)
        print(
            f"[{label} {method}] selected N="
            f"{selected['traces_averaged_per_ciphertext']}, "
            f"keys={selected['successful_keys']}/{selected['total_keys']}",
            flush=True,
        )
    del key_data, interval_models, module
    gc.collect()
    return rows, selected_rows


def correlation_costs(vectors, template):
    """Return one-minus-correlation costs for a batch of interval vectors."""
    centered_vectors = vectors - np.mean(vectors, axis=1, keepdims=True)
    centered_template = template - float(np.mean(template))
    numerator = centered_vectors @ centered_template
    denominator = np.sqrt(
        np.sum(centered_vectors * centered_vectors, axis=1)
        * float(np.dot(centered_template, centered_template))
    )
    correlation = np.divide(
        numerator,
        denominator,
        out=np.zeros_like(numerator),
        where=denominator > 0,
    )
    return 1.0 - correlation


def cumulative_bit_costs(
    trace_block, interval_models, sample_count, max_n, method
):
    """Return binary class costs for every fixed prefix N=1..max_n."""
    centered = np.array(trace_block[:max_n, :sample_count], dtype=np.float64, copy=True)
    centered -= np.mean(centered, axis=1, keepdims=True)
    divisors = np.arange(1, max_n + 1, dtype=np.float64)[:, None]
    costs = np.empty((max_n, len(interval_models), 2), dtype=np.float64)
    for bit, (start, end, mean0, mean1, weights) in enumerate(interval_models):
        prefix_vectors = np.cumsum(
            centered[:, start:end + 1], axis=0
        ) / divisors
        if method == "LDA":
            prefix_scores = prefix_vectors @ weights
            score0 = float(np.dot(mean0, weights))
            score1 = float(np.dot(mean1, weights))
            costs[:, bit, 0] = (prefix_scores - score0) ** 2
            costs[:, bit, 1] = (prefix_scores - score1) ** 2
        elif method == "Euclidean":
            costs[:, bit, 0] = np.sum(
                (prefix_vectors - mean0[None, :]) ** 2, axis=1
            )
            costs[:, bit, 1] = np.sum(
                (prefix_vectors - mean1[None, :]) ** 2, axis=1
            )
        elif method == "Correlation":
            costs[:, bit, 0] = correlation_costs(prefix_vectors, mean0)
            costs[:, bit, 1] = correlation_costs(prefix_vectors, mean1)
        else:
            raise ValueError(f"Unknown classification method: {method}")
    return costs


def reference_candidate_indices(module, reference_key):
    lookup = {tuple(int(value) for value in candidate): index
              for index, candidate in enumerate(module.secret_candidate_values)}
    reference_values = np.asarray(reference_key, dtype=np.int16).T
    indices = np.empty(module.KYBER_N, dtype=np.int32)
    for coefficient in range(module.KYBER_N):
        candidate = tuple(int(value) for value in reference_values[coefficient])
        if candidate not in lookup:
            raise ValueError(f"Reference candidate is absent from codebook: {candidate}")
        indices[coefficient] = lookup[candidate]
    return reference_values, indices


def evaluate_longer_codewords(setting, max_n):
    label = f"{setting['parameter_set']} {setting['construction']}"
    print(f"\n[{label}] Building raw-trace templates...", flush=True)
    module, interval_models, key_data = load_setting_data(setting)
    patterns = np.asarray(module.secret_candidate_patterns, dtype=np.int8)
    candidates = np.asarray(module.secret_candidate_values, dtype=np.int16)
    max_l = setting["maximum_ciphertexts"]
    if patterns.shape[1] != max_l:
        raise ValueError(f"Codeword length {patterns.shape[1]} does not match {max_l}")

    distinct = np.zeros(max_l + 1, dtype=np.int32)
    injective = np.zeros(max_l + 1, dtype=bool)
    for prefix in range(1, max_l + 1):
        distinct[prefix] = np.unique(patterns[:, :prefix], axis=0).shape[0]
        injective[prefix] = distinct[prefix] == patterns.shape[0]
    first_injective = int(np.flatnonzero(injective)[0])
    print(f"[{label}] Sweeping L=1..{max_l}, N=1..{max_n}; first injective prefix is L={first_injective}.", flush=True)
    total_keys = len(key_data)
    total_tuples = total_keys * module.KYBER_N
    total_individual = total_tuples * module.KYBER_K
    rows = []
    selected_rows = []

    for method in METHODS:
        exact_keys = np.zeros((max_l + 1, max_n), dtype=np.int32)
        correct_tuples = np.zeros((max_l + 1, max_n), dtype=np.int64)
        correct_individual = np.zeros((max_l + 1, max_n), dtype=np.int64)

        for key_number, (key_index, traces, reference_key) in enumerate(
            key_data, start=1
        ):
            reference_values, reference_indices = reference_candidate_indices(
                module, reference_key
            )
            scores = np.zeros(
                (max_n, module.KYBER_N, patterns.shape[0]), dtype=np.float64
            )
            for ciphertext in range(max_l):
                start = ciphertext * module.POOL_TRACES_PER_MESSAGE
                end = start + module.POOL_TRACES_PER_MESSAGE
                costs = cumulative_bit_costs(
                    traces[start:end], interval_models,
                    module.ATTACK_SAMPLE_COUNT, max_n, method
                )
                scores += np.take(costs, patterns[:, ciphertext], axis=2)
                prefix = ciphertext + 1
                best_indices = np.argmin(scores, axis=2)
                tuple_counts = np.count_nonzero(
                    best_indices == reference_indices[None, :], axis=1
                )
                correct_tuples[prefix] += tuple_counts
                exact_keys[prefix] += tuple_counts == module.KYBER_N
                recovered_values = candidates[best_indices]
                correct_individual[prefix] += np.count_nonzero(
                    recovered_values == reference_values[None, :, :],
                    axis=(1, 2),
                )
            print(
                f"[{label} {method}] processed key {key_number}/{total_keys} "
                f"(secretkey{key_index})",
                flush=True,
            )
            del scores
            gc.collect()

        method_rows = []
        for prefix in range(1, max_l + 1):
            for n_index in range(max_n):
                method_rows.append(common_row(
                    setting, method, prefix, n_index + 1,
                    exact_keys[prefix, n_index], total_keys,
                    correct_tuples[prefix, n_index], total_tuples,
                    correct_individual[prefix, n_index], total_individual,
                    injective[prefix], distinct[prefix],
                ))
        rows.extend(method_rows)

        eligible = [row for row in method_rows if row["injective_prefix"]]
        best_correct = max(
            int(row["correct_individual_coefficients"])
            for row in eligible
        )
        selected = min(
            (
                row for row in eligible
                if int(row["correct_individual_coefficients"]) == best_correct
            ),
            key=lambda row: (
                int(row["total_traces_per_key"]),
                int(row["ciphertext_prefix_length"]),
                int(row["traces_averaged_per_ciphertext"]),
            ),
        )
        selected_rows.append(selected)
        print(
            f"[{label} {method}] selected L="
            f"{selected['ciphertext_prefix_length']}, N="
            f"{selected['traces_averaged_per_ciphertext']}, total="
            f"{selected['total_traces_per_key']}, keys="
            f"{selected['successful_keys']}/{selected['total_keys']}.",
            flush=True,
        )
    del key_data, interval_models, module
    gc.collect()
    return rows, selected_rows


def write_csv(rows, output_path):
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as destination:
        writer = csv.DictWriter(destination, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def select_summary_rows(rows):
    """Select the reported operating point from an existing grid CSV."""
    construction_aliases = {
        "Synchronous": "Basic codewords",
    }
    normalized = []
    for source in rows:
        row = dict(source)
        row["construction"] = construction_aliases.get(
            row["construction"], row["construction"]
        )
        normalized.append(row)

    selected = []
    for setting in SETTINGS:
        for method in METHODS:
            candidates = [
                row for row in normalized
                if row["parameter_set"] == setting["parameter_set"]
                and row["construction"] == setting["construction"]
                and row["method"] == method
            ]
            if setting["kind"] == "longer_codewords":
                candidates = [
                    row for row in candidates
                    if int(row["injective_prefix"])
                ]
            if not candidates:
                raise ValueError(
                    f"missing grid rows for {setting['parameter_set']} "
                    f"{setting['construction']} {method}"
                )
            best_correct = max(
                int(row["correct_individual_coefficients"])
                for row in candidates
            )
            best = min(
                (
                    row for row in candidates
                    if int(row["correct_individual_coefficients"])
                    == best_correct
                ),
                key=lambda row: (
                    int(row["total_traces_per_key"]),
                    int(row["ciphertext_prefix_length"]),
                    int(row["traces_averaged_per_ciphertext"]),
                ),
            )
            selected.append(best)
    return selected


def write_latex_table(selected_rows, output_path):
    indexed = {
        (row["parameter_set"], row["construction"], row["method"]): row
        for row in selected_rows
    }
    display_order = [
        (parameter_set, construction)
        for construction in ("Basic codewords", "Longer codewords")
        for parameter_set in ("Kyber512", "Kyber768", "Kyber1024")
    ]
    lines = [
        r"\begin{table*}[t]", r"\centering",
        r"\caption{Trace requirements and full-key recovery results for the synchronous chosen-ciphertext method using basic and longer codewords.}",
        r"\label{tab:ciphertext_prefix_soft_recovery}", r"\renewcommand{\arraystretch}{1.08}",
        r"\small", r"\setlength{\tabcolsep}{3pt}",
        r"\begin{tabular*}{\textwidth}{@{\extracolsep{\fill}}lcccccc@{}}", r"\toprule",
        r"\multirow{2}{*}{\textbf{Parameter set}} & \multicolumn{2}{c}{\textbf{LDA}} & \multicolumn{2}{c}{\textbf{Euclidean}} & \multicolumn{2}{c}{\textbf{Correlation}} \\",
        r"\cmidrule(lr){2-3}\cmidrule(lr){4-5}\cmidrule(lr){6-7}",
        r"& \textbf{Traces} & \textbf{Recovery} & \textbf{Traces} & \textbf{Recovery} & \textbf{Traces} & \textbf{Recovery} \\",
        r"\midrule",
    ]
    for construction in ("Basic codewords", "Longer codewords"):
        if construction == "Longer codewords":
            lines.append(r"\midrule")
        lines.extend([
            rf"\multicolumn{{7}}{{c}}{{\textbf{{{construction}}}}} \\",
            r"\cmidrule(lr){1-7}",
        ])
        for parameter_set in ("Kyber512", "Kyber768", "Kyber1024"):
            cells = [f"ML-KEM-{parameter_set.removeprefix('Kyber')}"]
            for method in METHODS:
                row = indexed[(parameter_set, construction, method)]
                coefficient_accuracy = (
                    100.0 * float(row["individual_coefficient_accuracy"])
                )
                cells.extend([
                    f"${row['ciphertext_prefix_length']}\\times"
                    f"{row['traces_averaged_per_ciphertext']}="
                    f"{row['total_traces_per_key']}$",
                    f"{row['successful_keys']}/{row['total_keys']} "
                    f"({coefficient_accuracy:.2f}\\%)",
                ])
            lines.append(" & ".join(cells) + " " + r"\\")
    lines.extend([r"\bottomrule", r"\end{tabular*}", r"\end{table*}", ""])
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")


def write_svg_table(selected_rows, output_path):
    indexed = {
        (row["parameter_set"], row["construction"], row["method"]): row
        for row in selected_rows
    }
    plt.rcParams.update({
        "font.family": "serif", "font.size": 10, "svg.fonttype": "none"
    })
    fig, ax = plt.subplots(figsize=(13.4, 4.25), dpi=160)
    ax.set_xlim(0.0, 1.0)
    ax.set_ylim(0.0, 1.0)
    ax.axis("off")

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

    ax.hlines(top, left, right, color="black", linewidth=1.2)
    ax.hlines(top - 2 * row_height, left, right, color="black", linewidth=0.9)
    ax.hlines(top - 6 * row_height, left, right, color="black", linewidth=0.75)
    ax.hlines(top - 10 * row_height, left, right, color="black", linewidth=1.2)
    for method_index in range(3):
        start = edges[1 + 2 * method_index] + 0.008
        stop = edges[3 + 2 * method_index] - 0.008
        ax.hlines(top - row_height, start, stop, color="black", linewidth=0.75)

    ax.text(
        edges[0], (y[0] + y[1]) / 2, "Parameter set",
        ha="left", va="center", fontsize=10.2, fontweight="bold"
    )
    for method_index, method in enumerate(METHODS):
        start = 1 + 2 * method_index
        ax.text(
            (edges[start] + edges[start + 2]) / 2, y[0], method,
            ha="center", va="center", fontsize=10.2, fontweight="bold"
        )
        ax.text(
            centers[start], y[1], "Traces", ha="center", va="center",
            fontsize=9.6, fontweight="bold"
        )
        ax.text(
            centers[start + 1], y[1], "Recovery", ha="center", va="center",
            fontsize=9.6, fontweight="bold"
        )

    for construction, group_row in (
        ("Basic codewords", 2), ("Longer codewords", 6)
    ):
        ax.text(
            (left + right) / 2, y[group_row], construction,
            ha="center", va="center", fontsize=10.0, fontweight="bold"
        )
        ax.hlines(
            y[group_row] - 0.43 * row_height,
            left + 0.01, right - 0.01, color="black", linewidth=0.55
        )
        for parameter_offset, parameter_set in enumerate(
            ("Kyber512", "Kyber768", "Kyber1024")
        ):
            row_y = y[group_row + 1 + parameter_offset]
            ax.text(
                edges[0], row_y,
                f"ML-KEM-{parameter_set.removeprefix('Kyber')}",
                ha="left", va="center", fontsize=9.6
            )
            for method_index, method in enumerate(METHODS):
                row = indexed[(parameter_set, construction, method)]
                column = 1 + 2 * method_index
                coefficient_accuracy = (
                    100.0 * float(row["individual_coefficient_accuracy"])
                )
                ax.text(
                    centers[column], row_y,
                    f"{row['ciphertext_prefix_length']}×"
                    f"{row['traces_averaged_per_ciphertext']}="
                    f"{row['total_traces_per_key']}",
                    ha="center", va="center", fontsize=9.2
                )
                ax.text(
                    centers[column + 1], row_y,
                    f"{row['successful_keys']}/{row['total_keys']} "
                    f"({coefficient_accuracy:.2f}%)",
                    ha="center", va="center", fontsize=9.2
                )
    fig.tight_layout(pad=0.05)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, format="svg", bbox_inches="tight")
    plt.close(fig)


def parse_args():
    parser = argparse.ArgumentParser(description="Evaluate six deterministic fixed-prefix soft-recovery settings.")
    parser.add_argument("--max-traces-per-ciphertext", type=int, default=100)
    parser.add_argument("--output-csv", type=Path, default=OUTPUT_CSV)
    parser.add_argument("--output-selected-csv", type=Path, default=OUTPUT_SELECTED_CSV)
    parser.add_argument("--output-table", type=Path, default=OUTPUT_TABLE)
    parser.add_argument("--output-svg", type=Path, default=OUTPUT_SVG)
    parser.add_argument(
        "--render-only",
        action="store_true",
        help="regenerate the summary CSV, LaTeX table, and SVG from the grid CSV",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    if args.render_only:
        with args.output_csv.open(newline="", encoding="utf-8-sig") as source:
            all_rows = list(csv.DictReader(source))
        selected_rows = select_summary_rows(all_rows)
        write_csv(selected_rows, args.output_selected_csv)
        write_latex_table(selected_rows, args.output_table)
        write_svg_table(selected_rows, args.output_svg)
        print(f"Selected CSV: {args.output_selected_csv}", flush=True)
        print(f"Table: {args.output_table}", flush=True)
        print(f"SVG table: {args.output_svg}", flush=True)
        return

    all_rows = []
    selected_rows = []
    for setting in SETTINGS:
        if setting["kind"] == "synchronous":
            rows, selected = evaluate_synchronous(setting, args.max_traces_per_ciphertext)
        else:
            rows, selected = evaluate_longer_codewords(setting, args.max_traces_per_ciphertext)
        all_rows.extend(rows)
        selected_rows.extend(selected)
        write_csv(all_rows, args.output_csv)
    write_latex_table(selected_rows, args.output_table)
    write_svg_table(selected_rows, args.output_svg)
    write_csv(selected_rows, args.output_selected_csv)

    print("\nSelected results:", flush=True)
    for row in selected_rows:
        print(f"  {row['parameter_set']} {row['construction']} {row['method']}: L={row['ciphertext_prefix_length']}, N={row['traces_averaged_per_ciphertext']}, total={row['total_traces_per_key']}, keys={row['successful_keys']}/{row['total_keys']}", flush=True)
    print(f"CSV: {args.output_csv}", flush=True)
    print(f"Selected CSV: {args.output_selected_csv}", flush=True)
    print(f"Table: {args.output_table}", flush=True)
    print(f"SVG table: {args.output_svg}", flush=True)


if __name__ == "__main__":
    main()

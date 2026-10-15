from pathlib import Path
import argparse
import csv

import numpy as np
import matplotlib.pyplot as plt


phase0_secret_map = {
    (1, 0, 0): -2,
    (0, 1, 0): -1,
    (0, 1, 1): 0,
    (1, 1, 0): 1,
    (1, 0, 1): 2,
}

phase1_secret_map = {
    (1, 0, 0, 1, 1): (-2, -2),
    (0, 1, 0, 0, 0): (-2, -1),
    (0, 0, 1, 0, 1): (-2, 0),
    (1, 0, 1, 0, 1): (-2, 1),
    (1, 1, 1, 1, 0): (-2, 2),
    (1, 0, 1, 0, 0): (-1, -2),
    (0, 0, 1, 1, 1): (-1, -1),
    (0, 1, 1, 1, 0): (-1, 0),
    (1, 0, 1, 1, 1): (-1, 1),
    (1, 0, 0, 0, 1): (-1, 2),
    (0, 1, 0, 1, 0): (0, -2),
    (0, 0, 0, 0, 0): (0, -1),
    (0, 0, 0, 0, 1): (0, 0),
    (1, 1, 0, 0, 0): (0, 1),
    (1, 0, 0, 1, 0): (0, 2),
    (0, 1, 1, 0, 1): (1, -2),
    (0, 1, 1, 1, 1): (1, -1),
    (1, 0, 1, 1, 0): (1, 0),
    (1, 1, 1, 1, 1): (1, 1),
    (0, 1, 1, 0, 0): (1, 2),
    (0, 0, 0, 1, 0): (2, -2),
    (0, 1, 0, 0, 1): (2, -1),
    (1, 1, 0, 0, 1): (2, 0),
    (1, 0, 0, 0, 0): (2, 1),
    (0, 1, 0, 1, 1): (2, 2),
}

phase0_pattern_by_secret = {secret: pattern for pattern, secret in phase0_secret_map.items()}
phase1_pattern_by_secret = {secret: pattern for pattern, secret in phase1_secret_map.items()}
phase0_candidate_patterns = np.asarray(list(phase0_secret_map.keys()), dtype=np.int8)
phase0_candidate_values = np.asarray(list(phase0_secret_map.values()), dtype=np.int8)
phase1_candidate_patterns = np.asarray(list(phase1_secret_map.keys()), dtype=np.int8)
phase1_candidate_values = np.asarray(list(phase1_secret_map.values()), dtype=np.int8)


BASE_DIR = Path(__file__).resolve().parent.parent
DATASET_DIR = Path(__file__).resolve().parent / "Datasets" / "Kyber768Dataset_basic_codewords"
REFERENCE_DIR = Path(__file__).resolve().parent / "random_secret_key_Kyber768_20"
PHASE0_CHOSEN_CIPHERTEXT_COUNT = 3
PHASE1_CHOSEN_CIPHERTEXT_COUNT = 5
CHOSEN_CIPHERTEXT_COUNT = PHASE0_CHOSEN_CIPHERTEXT_COUNT + PHASE1_CHOSEN_CIPHERTEXT_COUNT
FIRST_KEY_INDEX = 11
LAST_KEY_INDEX = 20
KYBER_N = 256
KYBER_K = 3

TRACE_COUNT = 1000
ATTACK_SAMPLE_COUNT = 8500
PLOT_LEN = 8400
INTERVAL_COUNT = 256
LEFT_EXTRA = 6
RIGHT_EXTRA = 6

LOCAL_MAX_START = 60
LOCAL_MAX_END = 8205
LOCAL_MAX_CYCLE_SIZE = 16
LOCAL_MAX_REGULAR_DISTANCE = 11
LOCAL_MAX_CYCLE_END_DISTANCE = 20

LDA_EPSILON = 1e-12


SELECTED_TRACE_COUNTS = list(range(1, 101))
POOL_TRACES_PER_MESSAGE = 100
OUTPUT_CSV = (
    Path(__file__).resolve().parent
    / "ExperimentResult"
    / "kyber768_basic_codewords_fixed_prefix_soft_result.csv"
)
FIGURES_DIR = Path(__file__).resolve().parent / "Figures"
PEAK_PLOT = FIGURES_DIR / "kyber768_basic_codewords_trace_count_sweep_m1_minus_m0_local_maxima.png"


def load_traces(path):
    data = np.load(path)
    if data.ndim != 2:
        raise ValueError(f"{path} is not a 2D trace array, shape={data.shape}")
    return data


def center_traces(traces):
    return traces - np.mean(traces, axis=1, keepdims=True)


def select_cycle_peaks(d):
    plot_len = min(PLOT_LEN, len(d))
    d_plot = d[:plot_len]

    candidate_peaks = []
    peak_search_end = min(LOCAL_MAX_END, plot_len - 2)
    for idx in range(max(LOCAL_MAX_START, 1), peak_search_end + 1):
        if d_plot[idx] > d_plot[idx - 1] and d_plot[idx] >= d_plot[idx + 1]:
            candidate_peaks.append(idx)

    base_selected_peaks = []
    for idx in sorted(candidate_peaks, key=lambda peak_idx: d_plot[peak_idx], reverse=True):
        is_far_enough = all(
            abs(idx - selected_idx) >= LOCAL_MAX_REGULAR_DISTANCE
            for selected_idx in base_selected_peaks
        )
        if is_far_enough:
            base_selected_peaks.append(idx)

    base_selected_peaks = sorted(base_selected_peaks)

    selected_peaks = []
    for idx in base_selected_peaks:
        if len(selected_peaks) == 0:
            selected_peaks.append(idx)
            continue

        position_in_cycle = len(selected_peaks) % LOCAL_MAX_CYCLE_SIZE
        required_distance = (
            LOCAL_MAX_CYCLE_END_DISTANCE
            if position_in_cycle == LOCAL_MAX_CYCLE_SIZE - 1
            else LOCAL_MAX_REGULAR_DISTANCE
        )

        if idx - selected_peaks[-1] >= required_distance:
            selected_peaks.append(idx)

    selected_peaks = np.array(selected_peaks, dtype=int)
    required_peak_count = INTERVAL_COUNT * 2

    print("Base local maxima count :", len(base_selected_peaks))
    print("Local maxima count      :", len(selected_peaks))
    return selected_peaks[:required_peak_count]


def interval_bounds(interval_peaks, interval_idx, trace_len):
    left_peak = int(interval_peaks[2 * interval_idx])
    right_peak = int(interval_peaks[2 * interval_idx + 1])
    interval_start = max(0, left_peak - LEFT_EXTRA)
    interval_end = min(trace_len - 1, right_peak + RIGHT_EXTRA)
    return interval_start, interval_end


def load_reference_key(key_index):
    path = REFERENCE_DIR / f"secret_key_coefficients_{key_index - 1:02d}.csv"
    coeffs = [[0 for _ in range(KYBER_N)] for _ in range(KYBER_K)]

    with path.open(newline="") as csv_file:
        reader = csv.DictReader(csv_file)
        for row in reader:
            poly_index = int(row["poly_index"])
            coeff_index = int(row["coeff_index"])
            coeffs[poly_index][coeff_index] = int(row["coefficient"])

    return coeffs


def plot_m1_minus_m0_with_peaks(d, interval_peaks, output_path):
    output_path.parent.mkdir(parents=True, exist_ok=True)
    plot_len = min(PLOT_LEN, len(d))
    d_plot = d[:plot_len]
    visible_peaks = interval_peaks[interval_peaks < plot_len]

    plt.figure(figsize=(700, 7), dpi=50)
    plt.plot(np.arange(plot_len), d_plot, linewidth=0.8, label="m1 - m0")
    plt.scatter(
        visible_peaks,
        d_plot[visible_peaks],
        s=12,
        c="red",
        label=f"selected local maxima ({len(visible_peaks)})",
        zorder=3,
    )
    plt.xlabel("sample index")
    plt.ylabel("mean difference")
    plt.title("Kyber768 profiling mean difference and selected local maxima")
    plt.legend(loc="best")
    plt.tight_layout()
    plt.savefig(output_path, dpi=50)
    plt.close()
    print("Peak plot saved to:", output_path, flush=True)


def prepare_lda_templates(profiling_0, profiling_1, peak_plot_path=None):
    profiling_0 = profiling_0[:TRACE_COUNT, :]
    profiling_1 = profiling_1[:TRACE_COUNT, :]
    profiling_0 = center_traces(np.asarray(profiling_0, dtype=np.float64))
    profiling_1 = center_traces(np.asarray(profiling_1, dtype=np.float64))

    m0 = np.mean(profiling_0, axis=0)
    m1 = np.mean(profiling_1, axis=0)
    d = m1 - m0
    interval_peaks = select_cycle_peaks(d)
    if peak_plot_path is not None:
        plot_m1_minus_m0_with_peaks(d, interval_peaks, peak_plot_path)

    required_peak_count = INTERVAL_COUNT * 2
    if len(interval_peaks) < required_peak_count:
        raise ValueError(
            f"Need at least {required_peak_count} local maxima, "
            f"but only found {len(interval_peaks)}. Peak plot was saved for debugging."
        )

    interval_models = []
    for interval_idx in range(INTERVAL_COUNT):
        interval_start, interval_end = interval_bounds(
            interval_peaks,
            interval_idx,
            profiling_0.shape[1],
        )

        profiling_0_interval = profiling_0[:, interval_start:interval_end + 1]
        profiling_1_interval = profiling_1[:, interval_start:interval_end + 1]

        mean0 = np.mean(profiling_0_interval, axis=0)
        mean1 = np.mean(profiling_1_interval, axis=0)
        var0 = np.var(profiling_0_interval, axis=0, ddof=1)
        var1 = np.var(profiling_1_interval, axis=0, ddof=1)
        lda_weights = (mean1 - mean0) / (var0 + var1 + LDA_EPSILON)

        interval_models.append((interval_start, interval_end, mean0, mean1, lda_weights))

    return interval_models


def recover_message_from_traces(attacking_traces, interval_models, return_costs=False):
    attacking_traces = attacking_traces[:, :ATTACK_SAMPLE_COUNT]
    attacking_traces = center_traces(np.asarray(attacking_traces, dtype=np.float64))
    attack_mean = np.mean(attacking_traces, axis=0)

    recovered_bits = []
    bit_costs = []
    for interval_start, interval_end, mean0, mean1, lda_weights in interval_models:
        attack_vec = attack_mean[interval_start:interval_end + 1]
        attack_score = float(np.dot(attack_vec, lda_weights))
        m0_score = float(np.dot(mean0, lda_weights))
        m1_score = float(np.dot(mean1, lda_weights))
        cost0 = (attack_score - m0_score) ** 2
        cost1 = (attack_score - m1_score) ** 2
        bit_costs.append((cost0, cost1))
        recovered_bits.append(0 if cost0 <= cost1 else 1)

    if return_costs:
        return recovered_bits, np.asarray(bit_costs, dtype=np.float64)
    return recovered_bits


def soft_decode_codebook(message_costs, candidate_patterns, candidate_values):
    costs = np.asarray(message_costs, dtype=np.float64)
    scores = np.zeros((KYBER_N, candidate_patterns.shape[0]), dtype=np.float64)
    for ct_index in range(costs.shape[0]):
        scores += costs[ct_index][:, candidate_patterns[:, ct_index]]
    return candidate_values[np.argmin(scores, axis=1)]


def compare_recovered_messages_to_reference(phase0_messages, phase1_messages, reference_key):
    phase0_correct_bits = [0 for _ in range(PHASE0_CHOSEN_CIPHERTEXT_COUNT)]
    phase0_total_bits = [0 for _ in range(PHASE0_CHOSEN_CIPHERTEXT_COUNT)]
    phase1_correct_bits = [0 for _ in range(PHASE1_CHOSEN_CIPHERTEXT_COUNT)]
    phase1_total_bits = [0 for _ in range(PHASE1_CHOSEN_CIPHERTEXT_COUNT)]
    missing_reference_patterns = 0

    for coeff_index in range(KYBER_N):
        phase0_expected = phase0_pattern_by_secret.get(reference_key[0][coeff_index])
        phase1_expected = phase1_pattern_by_secret.get((
            reference_key[1][coeff_index],
            reference_key[2][coeff_index],
        ))
        if phase0_expected is None or phase1_expected is None:
            missing_reference_patterns += 1
            continue

        for ct_index in range(PHASE0_CHOSEN_CIPHERTEXT_COUNT):
            phase0_total_bits[ct_index] += 1
            if phase0_messages[ct_index][coeff_index] == phase0_expected[ct_index]:
                phase0_correct_bits[ct_index] += 1
        for ct_index in range(PHASE1_CHOSEN_CIPHERTEXT_COUNT):
            phase1_total_bits[ct_index] += 1
            if phase1_messages[ct_index][coeff_index] == phase1_expected[ct_index]:
                phase1_correct_bits[ct_index] += 1

    message_accuracies = []
    for correct_bits, total_bits in zip(phase0_correct_bits + phase1_correct_bits, phase0_total_bits + phase1_total_bits):
        if total_bits == 0:
            message_accuracies.append(0.0)
        else:
            message_accuracies.append(correct_bits / total_bits)

    return {
        "message_correct_bits": phase0_correct_bits + phase1_correct_bits,
        "message_total_bits": phase0_total_bits + phase1_total_bits,
        "message_accuracies": message_accuracies,
        "message_average_accuracy": sum(message_accuracies) / len(message_accuracies),
        "missing_reference_patterns": missing_reference_patterns,
    }


def compare_recovered_to_reference(recovered_pairs, reference_key):
    correct_coefficients = 0
    correct_by_poly = [0 for _ in range(KYBER_K)]

    for coeff_index, recovered_secret in enumerate(recovered_pairs):
        all_polys_correct = True
        for poly_index in range(KYBER_K):
            if recovered_secret[poly_index] == reference_key[poly_index][coeff_index]:
                correct_by_poly[poly_index] += 1
            else:
                all_polys_correct = False
        if all_polys_correct:
            correct_coefficients += 1

    total_pairs = KYBER_N
    total_individual = KYBER_K * KYBER_N
    correct_individual = sum(correct_by_poly)

    return {
        "correct_coefficients": correct_coefficients,
        "total_coefficients": total_pairs,
        "coefficient_accuracy": correct_coefficients / total_pairs,
        "correct_individual_coefficients": correct_individual,
        "total_individual_coefficients": total_individual,
        "individual_accuracy": correct_individual / total_individual,
        "correct_by_poly": correct_by_poly,
    }


def recover_fixed_prefix(traces, selected_trace_count, interval_models):
    phase0_messages = []
    phase1_messages = []
    phase0_costs = []
    phase1_costs = []
    for message_index in range(CHOSEN_CIPHERTEXT_COUNT):
        start = message_index * POOL_TRACES_PER_MESSAGE
        end = start + POOL_TRACES_PER_MESSAGE
        traces_block = traces[start:end, :]
        selected_traces = traces_block[:selected_trace_count, :]
        recovered_message, message_costs = recover_message_from_traces(
            selected_traces, interval_models, return_costs=True
        )
        if message_index < PHASE0_CHOSEN_CIPHERTEXT_COUNT:
            phase0_messages.append(recovered_message)
            phase0_costs.append(message_costs)
        else:
            phase1_messages.append(recovered_message)
            phase1_costs.append(message_costs)

    recovered0 = soft_decode_codebook(
        phase0_costs, phase0_candidate_patterns, phase0_candidate_values
    )
    recovered12 = soft_decode_codebook(
        phase1_costs, phase1_candidate_patterns, phase1_candidate_values
    )
    recovered_secrets = [
        (int(recovered0[index]), int(recovered12[index, 0]), int(recovered12[index, 1]))
        for index in range(KYBER_N)
    ]
    hard0 = np.asarray(phase0_messages, dtype=np.int8).T
    hard1 = np.asarray(phase1_messages, dtype=np.int8).T
    unknown_patterns = sum(tuple(pattern) not in phase0_secret_map for pattern in hard0)
    unknown_patterns += sum(tuple(pattern) not in phase1_secret_map for pattern in hard1)

    return recovered_secrets, phase0_messages, phase1_messages, unknown_patterns


def trial_metrics(traces, reference_key, selected_trace_count, interval_models):
    recovered_secrets, phase0_messages, phase1_messages, unknown_patterns = recover_fixed_prefix(
        traces,
        selected_trace_count,
        interval_models,
    )
    key_metrics = compare_recovered_to_reference(recovered_secrets, reference_key)
    message_metrics = compare_recovered_messages_to_reference(phase0_messages, phase1_messages, reference_key)

    key_success = key_metrics["correct_coefficients"] == KYBER_N
    message_success = all(accuracy == 1.0 for accuracy in message_metrics["message_accuracies"])

    return {
        "key_success": key_success,
        "coefficient_accuracy": key_metrics["coefficient_accuracy"],
        "individual_accuracy": key_metrics["individual_accuracy"],
        "message_success": message_success,
        "message_bit_accuracy": message_metrics["message_average_accuracy"],
        "unknown_patterns": unknown_patterns,
        "missing_reference_patterns": message_metrics["missing_reference_patterns"],
    }


def summarize_metrics(metrics_list):
    trials = len(metrics_list)
    key_successes = sum(int(metrics["key_success"]) for metrics in metrics_list)
    message_successes = sum(int(metrics["message_success"]) for metrics in metrics_list)
    return {
        "trials": trials,
        "key_successes": key_successes,
        "key_success_ratio": key_successes / trials,
        "coefficient_accuracy_mean": sum(metrics["coefficient_accuracy"] for metrics in metrics_list) / trials,
        "individual_accuracy_mean": sum(metrics["individual_accuracy"] for metrics in metrics_list) / trials,
        "message_successes": message_successes,
        "message_success_ratio": message_successes / trials,
        "message_bit_accuracy_mean": sum(metrics["message_bit_accuracy"] for metrics in metrics_list) / trials,
        "unknown_patterns_mean": sum(metrics["unknown_patterns"] for metrics in metrics_list) / trials,
        "missing_reference_patterns_mean": sum(metrics["missing_reference_patterns"] for metrics in metrics_list) / trials,
    }


def make_row(selected_trace_count, secret_key_index, summary):
    return {
        "selected_traces_per_message": selected_trace_count,
        "secret_key_index": secret_key_index,
        "trials": summary["trials"],
        "key_successes": summary["key_successes"],
        "key_success_ratio": summary["key_success_ratio"],
        "coefficient_accuracy_mean": summary["coefficient_accuracy_mean"],
        "individual_accuracy_mean": summary["individual_accuracy_mean"],
        "message_successes": summary["message_successes"],
        "message_success_ratio": summary["message_success_ratio"],
        "message_bit_accuracy_mean": summary["message_bit_accuracy_mean"],
        "unknown_patterns_mean": summary["unknown_patterns_mean"],
        "missing_reference_patterns_mean": summary["missing_reference_patterns_mean"],
    }


def print_table(rows):
    headers = [
        "traces",
        "key",
        "key_success",
        "coeff",
        "msg_success",
        "msg_bits",
    ]
    print("\n" + " | ".join(headers))
    print(" | ".join("-" * len(header) for header in headers))
    for row in rows:
        print(
            f"{row['selected_traces_per_message']} | "
            f"{row['secret_key_index']} | "
            f"{row['key_success_ratio']:.4%} | "
            f"{row['coefficient_accuracy_mean']:.4%} | "
            f"{row['message_success_ratio']:.4%} | "
            f"{row['message_bit_accuracy_mean']:.4%}"
        )


def run_sweep(dataset_dir, output_csv, peak_plot, selected_trace_counts):
    print("Building Kyber768 basic-codeword templates...", flush=True)
    profiling_0 = load_traces(dataset_dir / "profiling0_kyber768.npy")
    profiling_1 = load_traces(dataset_dir / "profiling1_kyber768.npy")
    interval_models = prepare_lda_templates(profiling_0, profiling_1, peak_plot)
    print("Templates ready. Starting raw fixed-prefix evaluation.", flush=True)

    key_data = []
    for key_index in range(FIRST_KEY_INDEX, LAST_KEY_INDEX + 1):
        trace_path = dataset_dir / f"secretkey{key_index}_kyber768.npy"
        if not trace_path.exists():
            print(f"secretkey{key_index}: missing; skipped.", flush=True)
            continue
        traces = load_traces(trace_path)
        expected_traces = CHOSEN_CIPHERTEXT_COUNT * POOL_TRACES_PER_MESSAGE
        if traces.shape[0] < expected_traces:
            print(f"secretkey{key_index}: only {traces.shape[0]} traces, need {expected_traces}; skipped.", flush=True)
            continue
        key_data.append((key_index, traces, load_reference_key(key_index)))

    rows = []
    display_rows = []
    metrics_by_trace_count = {trace_count: [] for trace_count in selected_trace_counts}

    for key_index, traces, reference_key in key_data:
        print(f"\nsecretkey{key_index}", flush=True)
        for selected_trace_count in selected_trace_counts:
            if selected_trace_count > POOL_TRACES_PER_MESSAGE:
                raise ValueError(f"selected_trace_count={selected_trace_count} exceeds {POOL_TRACES_PER_MESSAGE}.")

            metrics = trial_metrics(
                traces,
                reference_key,
                selected_trace_count,
                interval_models,
            )
            key_metrics_for_trace_count = [metrics]
            metrics_by_trace_count[selected_trace_count].append(metrics)

            summary = summarize_metrics(key_metrics_for_trace_count)
            row = make_row(selected_trace_count, key_index, summary)
            rows.append(row)
            display_rows.append(row)
            print(
                f"  traces={selected_trace_count}: "
                f"key={row['key_success_ratio']:.4%}, "
                f"coeff={row['coefficient_accuracy_mean']:.4%}, "
                f"msg={row['message_success_ratio']:.4%}, "
                f"msg_bits={row['message_bit_accuracy_mean']:.4%}",
                flush=True,
            )

    for selected_trace_count in selected_trace_counts:
        all_metrics_for_count = metrics_by_trace_count[selected_trace_count]
        if all_metrics_for_count:
            overall_summary = summarize_metrics(all_metrics_for_count)

            all_keys_row = {
                "selected_traces_per_message": selected_trace_count,
                "secret_key_index": "overall_average_all_keys",
                "trials": overall_summary["trials"],
                "key_successes": overall_summary["key_successes"],
                "key_success_ratio": overall_summary["key_success_ratio"],
                "coefficient_accuracy_mean": overall_summary["coefficient_accuracy_mean"],
                "individual_accuracy_mean": overall_summary["individual_accuracy_mean"],
                "message_successes": overall_summary["message_successes"],
                "message_success_ratio": overall_summary["message_success_ratio"],
                "message_bit_accuracy_mean": overall_summary["message_bit_accuracy_mean"],
                "unknown_patterns_mean": overall_summary["unknown_patterns_mean"],
                "missing_reference_patterns_mean": overall_summary["missing_reference_patterns_mean"],
            }
            rows.append(all_keys_row)
            display_rows.append(all_keys_row)

    output_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(rows[0].keys()) if rows else []
    with output_csv.open("w", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print_table(display_rows)
    print("\nCSV saved to:", output_csv, flush=True)


def parse_trace_counts(value):
    return [int(item.strip()) for item in value.split(",") if item.strip()]


def parse_args():
    parser = argparse.ArgumentParser(description="Kyber768 deterministic fixed-prefix soft recovery evaluation.")
    parser.add_argument("--dataset", type=Path, default=DATASET_DIR)
    parser.add_argument("--output-csv", type=Path, default=OUTPUT_CSV)
    parser.add_argument("--peak-plot", type=Path, default=PEAK_PLOT)
    parser.add_argument("--trace-counts", type=parse_trace_counts, default=SELECTED_TRACE_COUNTS)
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    run_sweep(
        args.dataset,
        args.output_csv,
        args.peak_plot,
        args.trace_counts,
    )

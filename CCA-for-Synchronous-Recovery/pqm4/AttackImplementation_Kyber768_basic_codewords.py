import os

import chipwhisperer as cw
import numpy as np


scope = cw.scope()
scope.default_setup()
scope.clock.clkgen_freq = 8000000
scope.gain.db = 15
scope.adc.samples = 8500
scope.trigger.triggers = "tio4"
target = cw.target(scope, baud=38400)

dataset_dir = "Kyber768Dataset_basic_codewords"
os.makedirs(dataset_dir, exist_ok=True)


def capture_command(command, total_traces_number, timeout_label):
    total_traces = []
    for trace_index in range(total_traces_number):
        scope.arm()
        target.write(command)
        ret = scope.capture()
        if ret:
            print(f"Timeout - no trigger{timeout_label}, trace {trace_index}")
            continue
        total_traces.append(np.array(scope.get_last_trace()))
        target.read(1)
    return np.vstack(total_traces)


profiling_traces = capture_command("a", 1000, "")
filename = os.path.join(dataset_dir, "profiling0_kyber768.npy")
np.save(filename, profiling_traces)
print(f"Saved {filename}: {profiling_traces.shape}")

profiling_traces = capture_command("b", 1000, "")
filename = os.path.join(dataset_dir, "profiling1_kyber768.npy")
np.save(filename, profiling_traces)
print(f"Saved {filename}: {profiling_traces.shape}")

phase0_chosen_ciphertext_count = 3
phase1_chosen_ciphertext_count = 5
traces_per_chosen_ciphertext = 100
total_traces_number = (
    phase0_chosen_ciphertext_count + phase1_chosen_ciphertext_count
) * traces_per_chosen_ciphertext

for key_index, command_code in zip(range(11, 21), range(ord("c"), ord("c") + 10)):
    command = chr(command_code)
    traces_block = capture_command(command, total_traces_number, f" for key {key_index}")
    filename = os.path.join(dataset_dir, f"secretkey{key_index}_kyber768.npy")
    np.save(filename, traces_block)
    print(f"Saved {filename}: {traces_block.shape}")


target.close()
scope.dis()

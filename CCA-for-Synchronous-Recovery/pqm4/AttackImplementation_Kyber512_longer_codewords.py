import chipwhisperer as cw
import numpy as np
import os
import time


scope = cw.scope()
scope.default_setup()
scope.clock.clkgen_freq = 8000000
scope.gain.db = 15
scope.adc.samples = 8500
scope.trigger.triggers = 'tio4'
target = cw.target(scope, baud=38400)

scope.io.nrst = "low"
time.sleep(0.05)
scope.io.nrst = "high"
time.sleep(0.2)

dataset_dir = "Kyber512Dataset_longer_codewords"
os.makedirs(dataset_dir, exist_ok=True)

chosen_ciphertext_count = 30
traces_per_chosen_ciphertext = 100
total_traces_number = chosen_ciphertext_count * traces_per_chosen_ciphertext
target_key_indices = range(1, 11)

for key_index in target_key_indices:
    command = chr(ord('c') + key_index - 1)
    total_traces = []

    for i in range(total_traces_number):
        scope.arm()
        target.write(command)
        ret = scope.capture()
        if ret:
            print(f"Timeout - no trigger for key {key_index}, trace {i}")
            continue
        trace = np.array(scope.get_last_trace())
        total_traces.append(trace)
        r = target.read(1)

    traces_block = np.vstack(total_traces)
    filename = os.path.join(dataset_dir, f"secretkey{key_index}_kyber512.npy")
    np.save(filename, traces_block)
    print(f"Saved {filename}: {traces_block.shape}")






target.close()
scope.dis()

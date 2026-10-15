import chipwhisperer as cw
import numpy as np
import os


scope = cw.scope()
scope.default_setup()
scope.clock.clkgen_freq = 8000000
scope.gain.db = 15
scope.adc.samples = 8500
scope.trigger.triggers = 'tio4'
target = cw.target(scope, baud=38400)

dataset_dir = "Kyber1024Dataset_basic_codewords"
os.makedirs(dataset_dir, exist_ok=True)

total_traces_number = 1000
total_traces = []
for i in range(total_traces_number):
    scope.arm()
    target.write('a')
    ret = scope.capture()
    if ret:
        print("Timeout - no trigger")
        continue
    trace = np.array(scope.get_last_trace())
    total_traces.append(trace)
    r = target.read(1)
traces_block = np.vstack(total_traces)
filename = os.path.join(dataset_dir, "profiling0_kyber1024.npy")
np.save(filename, traces_block)
print(f"Saved {filename}: {traces_block.shape}")


total_traces_number = 1000
total_traces = []
for i in range(total_traces_number):
    scope.arm()
    target.write('b')
    ret = scope.capture()
    if ret:
        print("Timeout - no trigger")
        continue
    trace = np.array(scope.get_last_trace())
    total_traces.append(trace)
    r = target.read(1)
traces_block = np.vstack(total_traces)
filename = os.path.join(dataset_dir, "profiling1_kyber1024.npy")
np.save(filename, traces_block)
print(f"Saved {filename}: {traces_block.shape}")


chosen_ciphertext_count = 5
attack_phase_count = 2
traces_per_chosen_ciphertext = 100
total_traces_number = chosen_ciphertext_count * attack_phase_count * traces_per_chosen_ciphertext

for key_index, command_code in zip(range(11, 21), range(ord('c'), ord('c') + 10)):
    command = chr(command_code)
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
    filename = os.path.join(dataset_dir, f"secretkey{key_index}_kyber1024.npy")
    np.save(filename, traces_block)
    print(f"Saved {filename}: {traces_block.shape}")


target.close()
scope.dis()

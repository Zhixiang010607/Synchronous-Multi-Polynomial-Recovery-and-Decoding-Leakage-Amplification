"""Capture the original/Xu Kyber1024 whole-message experiment."""

import argparse
import os
import time
from pathlib import Path

import numpy as np


ROOT = Path(__file__).resolve().parent
FIRMWARE = ROOT / "bin" / "firmware_kyber1024_Xu_method.hex"
OUTPUT_ROOT = ROOT.parents[1] / "Trace" / "Xu_method"
DEFAULT_DATASET_SUFFIX = "_2"
OUTPUT = OUTPUT_ROOT / f"kyber1024{DEFAULT_DATASET_SUFFIX}"
STAGING = OUTPUT / ".staging"
PROGRESS = STAGING / "next_capture_index.txt"

PARAMETER_SET = 1024
KEY_SEED = 20260913
CIPHERTEXT_DESIGN = "chosen_ciphertext_codebooks_001:Kyber1024:original"
KEY_COUNT = 10
POLYNOMIAL_COUNT = 4
CIPHERTEXT_COUNT = 15
REPETITION_COUNT = 150

SAMPLES = 10000
PRESAMPLES = 3000
GAIN_DB = 15.0
FLUSH_INTERVAL = 100
TRACES_PER_KEY_POLYNOMIAL = CIPHERTEXT_COUNT * REPETITION_COUNT
TOTAL_TRACES = KEY_COUNT * POLYNOMIAL_COUNT * TRACES_PER_KEY_POLYNOMIAL

READY = b"R"
PROTOCOL_VERSION = 4
INFO_SIZE = 12
ACK_SIZE = 9


def dataset_suffix(value: str) -> str:
    if value.startswith("_") and value[1:].isdigit() and int(value[1:]) >= 2:
        return value
    raise argparse.ArgumentTypeError(
        'dataset suffix must be a numeric suffix such as "_2" or "_3"'
    )


def configure_output(value: str) -> None:
    global OUTPUT, STAGING, PROGRESS
    OUTPUT = OUTPUT_ROOT / f"kyber1024{value}"
    STAGING = OUTPUT / ".staging"
    PROGRESS = STAGING / "next_capture_index.txt"


def read_exact(target, size, timeout_ms=5000):
    data = bytearray()
    deadline = time.monotonic() + timeout_ms / 1000
    while len(data) < size and time.monotonic() < deadline:
        block = target.read(size - len(data), timeout=100)
        if isinstance(block, str):
            block = block.encode("latin1")
        data.extend(block or b"")
    if len(data) != size:
        raise TimeoutError(f"UART returned {len(data)}/{size} bytes")
    return bytes(data)


def synchronize(target):
    target.read(4096, timeout=20)
    for _ in range(5):
        target.write(b"p")
        try:
            if read_exact(target, 1, 1000) == READY:
                return
        except TimeoutError:
            target.read(4096, timeout=20)
    raise RuntimeError("firmware did not answer ping")


def reset_target(scope, target):
    scope.io.nrst = "low"
    time.sleep(0.05)
    scope.io.nrst = "high"
    time.sleep(0.25)
    synchronize(target)


def capture_trace(scope, target, capture_index, retries):
    command = b"c" + capture_index.to_bytes(4, "little")
    for attempt in range(1, retries + 1):
        try:
            target.read(4096, timeout=20)
            scope.arm()
            target.write(command)
            if scope.capture():
                raise TimeoutError("scope trigger timeout")

            reply = read_exact(target, ACK_SIZE)
            if reply[0] != 0:
                raise RuntimeError(f"firmware status {reply[0]}")
            if int.from_bytes(reply[1:5], "little") != capture_index:
                raise RuntimeError("firmware returned the wrong capture index")

            trace = np.asarray(scope.get_last_trace(), dtype=np.float32)
            if trace.shape != (SAMPLES,):
                raise RuntimeError(f"wrong trace shape {trace.shape}")
            # Labels are reported by C: key, polynomial, ciphertext, repetition.
            return trace, tuple(reply[5:9])
        except Exception as error:
            print(f"capture {capture_index}, attempt {attempt}: {error}", flush=True)
            if attempt == retries:
                raise
            reset_target(scope, target)


def decode_capture_index(capture_index):
    remaining = capture_index
    repetition = remaining % REPETITION_COUNT
    remaining //= REPETITION_COUNT
    ciphertext = remaining % CIPHERTEXT_COUNT
    remaining //= CIPHERTEXT_COUNT
    polynomial = remaining % POLYNOMIAL_COUNT
    key = remaining // POLYNOMIAL_COUNT
    return key, polynomial, ciphertext, repetition


def key_polynomial_slot(label):
    _, _, ciphertext, repetition = label
    return ciphertext * REPETITION_COUNT + repetition


def final_path(key, polynomial):
    return OUTPUT / f"key{key + 1}_polynomial{polynomial}.npz"


def staging_path(key, polynomial):
    return STAGING / f"key{key + 1}_polynomial{polynomial}.npy"


class KeyPolynomialTraceStore:
    """Create one resumable NPZ for every secret-key polynomial."""

    def __init__(self):
        OUTPUT.mkdir(parents=True, exist_ok=True)
        final_files = [
            final_path(key, polynomial)
            for key in range(KEY_COUNT)
            for polynomial in range(POLYNOMIAL_COUNT)
        ]
        if all(path.exists() for path in final_files) and not PROGRESS.exists():
            self.next_index = TOTAL_TRACES
            self.traces = {}
            self.pending = 0
            return

        STAGING.mkdir(parents=True, exist_ok=True)
        # A failed Windows rename may leave this old temporary file behind.
        PROGRESS.with_suffix(".tmp").unlink(missing_ok=True)
        self.next_index = (
            int(PROGRESS.read_text(encoding="ascii"))
            if PROGRESS.exists()
            else 0
        )
        if not 0 <= self.next_index <= TOTAL_TRACES:
            raise RuntimeError(f"invalid saved progress {self.next_index}")
        if self.next_index == 0:
            expected_shape = (TRACES_PER_KEY_POLYNOMIAL, SAMPLES)
            for key in range(KEY_COUNT):
                for polynomial in range(POLYNOMIAL_COUNT):
                    path = staging_path(key, polynomial)
                    if not path.exists():
                        continue
                    existing = np.load(path, mmap_mode="r", allow_pickle=False)
                    compatible = (
                        existing.shape == expected_shape
                        and existing.dtype == np.float32
                    )
                    del existing
                    if not compatible:
                        print(f"resetting empty incompatible staging file {path}")
                        path.unlink()
        if self.next_index < TOTAL_TRACES and any(
            path.exists() for path in final_files
        ):
            raise RuntimeError("final polynomial NPZ exists before capture finished")
        if self.next_index == TOTAL_TRACES:
            self.traces = {}
            self.pending = 0
            return

        self.traces = {}
        for key in range(KEY_COUNT):
            for polynomial in range(POLYNOMIAL_COUNT):
                path = staging_path(key, polynomial)
                mode = "r+" if path.exists() else "w+"
                array = np.lib.format.open_memmap(
                    path,
                    mode=mode,
                    dtype=np.float32,
                    shape=(TRACES_PER_KEY_POLYNOMIAL, SAMPLES),
                )
                if array.shape != (TRACES_PER_KEY_POLYNOMIAL, SAMPLES):
                    raise RuntimeError(f"wrong staging shape in {path}")
                self.traces[(key, polynomial)] = array
        self.pending = 0
        self.flush()

    def add(self, capture_index, trace, label):
        if capture_index != self.next_index:
            raise RuntimeError(
                f"expected capture {self.next_index}, got {capture_index}"
            )
        if tuple(label) != decode_capture_index(capture_index):
            raise RuntimeError("firmware label does not match capture index")

        key, polynomial = label[:2]
        self.traces[(key, polynomial)][key_polynomial_slot(label)] = trace
        self.next_index += 1
        self.pending += 1
        if self.pending >= FLUSH_INTERVAL:
            self.flush()

    def flush(self):
        for array in self.traces.values():
            array.flush()
        # Replacing an existing file can fail with WinError 5 on Windows.
        # Flush the trace data first, then durably update the small checkpoint.
        with PROGRESS.open("w", encoding="ascii") as progress_file:
            progress_file.write(str(self.next_index))
            progress_file.flush()
            os.fsync(progress_file.fileno())
        self.pending = 0

    def close(self):
        if self.traces:
            self.flush()
            self.traces.clear()

    def finalize(self):
        if self.next_index != TOTAL_TRACES:
            return
        self.close()

        slots = np.arange(TRACES_PER_KEY_POLYNOMIAL, dtype=np.uint32)
        repetitions = slots % REPETITION_COUNT
        remaining = slots // REPETITION_COUNT
        ciphertexts = remaining

        for key in range(KEY_COUNT):
            for polynomial in range(POLYNOMIAL_COUNT):
                final = final_path(key, polynomial)
                staging = staging_path(key, polynomial)
                if final.exists():
                    staging.unlink(missing_ok=True)
                    continue
                final.parent.mkdir(parents=True, exist_ok=True)
                traces = np.load(staging, mmap_mode="r")
                key_indices = np.full(
                    TRACES_PER_KEY_POLYNOMIAL, key, dtype=np.uint8
                )
                polynomial_indices = np.full(
                    TRACES_PER_KEY_POLYNOMIAL, polynomial, dtype=np.uint8
                )
                capture_indices = (
                    (((key * POLYNOMIAL_COUNT + polynomial)
                      * CIPHERTEXT_COUNT + ciphertexts)
                     * REPETITION_COUNT + repetitions)
                ).astype(np.uint32)
                temporary = final.with_suffix(".npz.tmp")
                print(
                    f"finalizing {final.parent.name}/{final.name}",
                    flush=True,
                )
                with temporary.open("wb") as output:
                    np.savez_compressed(
                        output,
                        parameter_set=np.uint16(PARAMETER_SET),
                        protection=np.asarray("unprotected"),
                        key_seed=np.uint64(KEY_SEED),
                        ciphertext_design=np.asarray(CIPHERTEXT_DESIGN),
                        traces=traces,
                        capture_indices=capture_indices,
                        key_indices=key_indices,
                        polynomial_indices=polynomial_indices,
                        ciphertext_indices=ciphertexts.astype(np.uint8),
                        repetitions=repetitions.astype(np.uint8),
                    )
                temporary.replace(final)
                del traces
                staging.unlink()

        PROGRESS.unlink(missing_ok=True)
        if STAGING.exists():
            STAGING.rmdir()
        print(
            f"saved {KEY_COUNT * POLYNOMIAL_COUNT} key-polynomial NPZ files",
            flush=True,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset-suffix", type=dataset_suffix,
        default=DEFAULT_DATASET_SUFFIX,
        help='numbered output suffix; existing first dataset is left untouched',
    )
    parser.add_argument("--retries", type=int, default=3)
    parser.add_argument("--max-traces", type=int)
    parser.add_argument("--no-program", action="store_true")
    args = parser.parse_args()
    configure_output(args.dataset_suffix)

    if not args.no_program and not FIRMWARE.exists():
        parser.error(f"firmware not found: {FIRMWARE}")

    import chipwhisperer as cw

    store = KeyPolynomialTraceStore()
    if store.next_index == TOTAL_TRACES:
        store.finalize()
        return

    scope = cw.scope()
    target = None

    try:
        scope.default_setup()
        scope.clock.clkgen_freq = 8_000_000
        scope.gain.db = GAIN_DB
        scope.adc.samples = SAMPLES
        scope.adc.presamples = PRESAMPLES
        scope.trigger.triggers = "tio4"
        target = cw.target(scope, baud=38400)
        if not args.no_program:
            cw.program_target(
                scope, cw.programmers.STM32FProgrammer, str(FIRMWARE)
            )
        reset_target(scope, target)

        target.write(b"i")
        info = read_exact(target, INFO_SIZE)
        if info[0] != 0:
            raise RuntimeError(f"firmware info status {info[0]}")
        if info[1] != PROTOCOL_VERSION:
            raise RuntimeError(
                f"firmware protocol {info[1]} != {PROTOCOL_VERSION}"
            )
        expected_info = (
            KEY_COUNT,
            POLYNOMIAL_COUNT,
            CIPHERTEXT_COUNT,
            REPETITION_COUNT,
        )
        if tuple(info[2:6]) != expected_info:
            raise RuntimeError("firmware experiment dimensions do not match Python")
        total = int.from_bytes(info[6:10], "little")
        if total != TOTAL_TRACES:
            raise RuntimeError(f"firmware reported unexpected total {total}")
        modulus = int.from_bytes(info[10:12], "little")
        if modulus != 3329:
            raise RuntimeError(f"firmware reported unexpected modulus {modulus}")
        stop = total
        if args.max_traces:
            stop = min(stop, store.next_index + args.max_traces)

        print(f"capture {store.next_index}/{total}", flush=True)
        capture_started = time.monotonic()
        capture_start_index = store.next_index
        for capture_index in range(store.next_index, stop):
            trace, label = capture_trace(
                scope, target, capture_index, args.retries
            )
            store.add(capture_index, trace, label)
            completed = capture_index + 1
            if completed % FLUSH_INTERVAL == 0 or completed == stop:
                elapsed = max(time.monotonic() - capture_started, 1e-9)
                run_completed = completed - capture_start_index
                rate = run_completed / elapsed
                remaining_seconds = (stop - completed) / max(rate, 1e-9)
                print(
                    f"capture {completed}/{total} "
                    f"({100.0 * completed / total:.2f}%), "
                    f"{rate:.2f} traces/s, "
                    f"ETA {remaining_seconds / 3600:.2f} h",
                    flush=True,
                )
    finally:
        store.close()
        if target is not None:
            target.close()
        scope.dis()

    store.finalize()


if __name__ == "__main__":
    main()

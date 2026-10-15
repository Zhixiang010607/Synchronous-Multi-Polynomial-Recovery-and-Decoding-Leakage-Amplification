"""Shared driver for nine resumable ML-KEM message-Profiling classes."""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import shutil
import time
from dataclasses import dataclass
from pathlib import Path

import numpy as np


ROOT = Path(__file__).resolve().parent
PQM4 = ROOT.parents[1]
PARAMETER_SETS = {512: 2, 768: 3, 1024: 4}
DEFAULT_TRACES_PER_CLASS = 2000
DEFAULT_SAMPLES = 10_000
DEFAULT_PRESAMPLES = 3_000
RESPONSE_BYTES = 34
INFO_BYTES = 15
READY = b"R"

BYTE_PATTERNS = (
    "00000000", "10000000", "11000000", "11100000", "11110000",
    "11111000", "11111100", "11111110", "11111111",
)


@dataclass(frozen=True)
class ProfileClass:
    index: int
    group: str
    filename: str
    label: str
    expected_message: bytes


def processing_pattern_byte(pattern: str) -> int:
    return sum(int(bit) << index for index, bit in enumerate(pattern))


CLASSES = tuple(
    ProfileClass(
        index,
        "byte_patterns",
        f"{pattern}.npy",
        pattern,
        bytes([processing_pattern_byte(pattern)]) * 32,
    )
    for index, pattern in enumerate(BYTE_PATTERNS)
)


def set_sleep_prevention(enabled: bool) -> None:
    if os.name != "nt":
        return
    continuous = 0x80000000
    flags = continuous | 0x00000001 | 0x00000002 if enabled else continuous
    if ctypes.windll.kernel32.SetThreadExecutionState(flags) == 0:
        raise OSError("failed to update Windows sleep-prevention state")


def read_exact(target, size: int, timeout_ms: int = 5000) -> bytes:
    output = bytearray()
    deadline = time.monotonic() + timeout_ms / 1000
    while len(output) < size and time.monotonic() < deadline:
        block = target.read(size - len(output), timeout=100)
        if isinstance(block, str):
            block = block.encode("latin1")
        output.extend(block or b"")
    if len(output) != size:
        raise TimeoutError(f"UART returned {len(output)}/{size} bytes")
    return bytes(output)


def reset_and_sync(scope, target) -> None:
    scope.io.nrst = "low"
    time.sleep(0.05)
    scope.io.nrst = "high"
    time.sleep(0.30)
    target.read(4096, timeout=20)
    for _ in range(5):
        target.write(b"p")
        try:
            if read_exact(target, 1, 1000) == READY:
                return
        except TimeoutError:
            target.read(4096, timeout=20)
    raise RuntimeError("Profiling firmware did not answer ping")


def verify_info(
    target, parameter_set: int, expected_v_zero_min: int,
    expected_v_zero_max: int,
) -> dict:
    target.write(b"i")
    response = read_exact(target, INFO_BYTES)
    info = {
        "status": response[0],
        "protocol": response[1],
        "class_count": response[2],
        "message_bytes": response[3],
        "q": int.from_bytes(response[4:6], "little"),
        "v_zero_min": int.from_bytes(response[6:8], "little"),
        "v_zero_max": int.from_bytes(response[8:10], "little"),
        "v_one_min": int.from_bytes(response[10:12], "little"),
        "parameter_set": int.from_bytes(response[12:14], "little"),
        "k": response[14],
    }
    expected = {
        "status": 0, "protocol": 2, "class_count": 9,
        "message_bytes": 32, "q": 3329,
        "v_zero_min": expected_v_zero_min,
        "v_zero_max": expected_v_zero_max,
        "v_one_min": 1600,
        "parameter_set": parameter_set, "k": PARAMETER_SETS[parameter_set],
    }
    if info != expected:
        raise RuntimeError(f"firmware info mismatch: {info}")
    return info


def atomic_write_json(path: Path, value: dict) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    try:
        temporary.replace(path)
    except PermissionError:
        # Some managed Windows folders allow creation/copying but deny rename.
        # Copying a fully closed temporary file still prevents partial JSON
        # from being observed during ordinary interruption.
        shutil.copyfile(temporary, path)


class ResumableTraceStore:
    def __init__(
        self, output: Path, traces_per_class: int, samples: int,
        metadata: dict,
    ) -> None:
        self.output = output
        self.staging = output / ".staging"
        self.state_path = self.staging / "progress.json"
        self.traces_per_class = traces_per_class
        self.samples = samples
        self.metadata = metadata
        self.arrays: dict[int, np.memmap] = {}
        self.counts = {item.index: 0 for item in CLASSES}
        self.pending = 0
        output.mkdir(parents=True, exist_ok=True)
        self.staging.mkdir(parents=True, exist_ok=True)

        saved = self._load_state()
        pending_finalize = []
        for item in CLASSES:
            final = self.final_path(item)
            partial = self.partial_path(item)
            if final.exists():
                array = np.load(final, mmap_mode="r")
                self._validate_array(array, final)
                self.counts[item.index] = traces_per_class
            elif partial.exists():
                if saved is None:
                    raise ValueError(f"partial file has no progress state: {partial}")
                array = np.lib.format.open_memmap(partial, mode="r+")
                self._validate_array(array, partial)
                self.arrays[item.index] = array
                self.counts[item.index] = int(saved["counts"][str(item.index)])
                if self.counts[item.index] == traces_per_class:
                    pending_finalize.append(item)
        self.checkpoint()
        for item in pending_finalize:
            self._finalize(item)

    def _validate_array(self, array, path: Path) -> None:
        if array.shape != (self.traces_per_class, self.samples):
            raise ValueError(f"wrong shape in {path}: {array.shape}")
        if array.dtype != np.float32:
            raise ValueError(f"wrong dtype in {path}: {array.dtype}")

    def _load_state(self) -> dict | None:
        if not self.state_path.exists():
            return None
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        if state["traces_per_class"] != self.traces_per_class:
            raise ValueError("saved traces-per-class differs from this run")
        if state["samples_per_trace"] != self.samples:
            raise ValueError("saved samples-per-trace differs from this run")
        expected_protocol = int(self.metadata["firmware_info"]["protocol"])
        if state.get("protocol") != expected_protocol:
            raise ValueError("saved Profiling protocol differs from this firmware")
        return state

    def final_path(self, item: ProfileClass) -> Path:
        return self.output / item.group / item.filename

    def partial_path(self, item: ProfileClass) -> Path:
        return self.staging / f"{item.group}_{Path(item.filename).stem}.partial.npy"

    def _array(self, item: ProfileClass) -> np.memmap:
        if item.index not in self.arrays:
            self.arrays[item.index] = np.lib.format.open_memmap(
                self.partial_path(item), mode="w+", dtype=np.float32,
                shape=(self.traces_per_class, self.samples),
            )
        return self.arrays[item.index]

    def add(self, item: ProfileClass, trace: np.ndarray) -> None:
        count = self.counts[item.index]
        if count >= self.traces_per_class:
            raise RuntimeError(f"class already complete: {item.label}")
        self._array(item)[count] = trace
        self.counts[item.index] = count + 1
        self.pending += 1
        if self.counts[item.index] == self.traces_per_class:
            self.checkpoint()
            self._finalize(item)
        elif self.pending >= 10:
            self.checkpoint()

    def _finalize(self, item: ProfileClass) -> None:
        array = self.arrays.pop(item.index)
        array.flush()
        del array
        final = self.final_path(item)
        final.parent.mkdir(parents=True, exist_ok=True)
        partial = self.partial_path(item)
        try:
            partial.replace(final)
        except PermissionError:
            shutil.copyfile(partial, final)
            try:
                partial.unlink()
            except PermissionError:
                print(f"retained completed staging file: {partial}", flush=True)
        self.checkpoint()
        print(f"completed {item.group}/{item.filename}", flush=True)

    def checkpoint(self) -> None:
        for array in self.arrays.values():
            array.flush()
        atomic_write_json(
            self.state_path,
            {
                "traces_per_class": self.traces_per_class,
                "samples_per_trace": self.samples,
                "protocol": int(self.metadata["firmware_info"]["protocol"]),
                "counts": {str(key): value for key, value in self.counts.items()},
            },
        )
        self.pending = 0

    def remove_completed_staging(self) -> None:
        if not self.complete or self.arrays:
            raise RuntimeError("cannot remove staging before capture is complete")
        if not self.staging.is_dir():
            return
        for path in self.staging.iterdir():
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()
        self.staging.rmdir()

    @property
    def complete(self) -> bool:
        return all(value == self.traces_per_class for value in self.counts.values())

    @property
    def total_completed(self) -> int:
        return sum(self.counts.values())


def self_test() -> None:
    expected_bytes = (0x00, 0x01, 0x03, 0x07, 0x0F, 0x1F, 0x3F, 0x7F, 0xFF)
    for item, expected_byte in zip(CLASSES, expected_bytes):
        if item.expected_message != bytes([expected_byte]) * 32:
            raise AssertionError(f"bad repeated-byte class {item.label}")
    print("Profiling class self-test: PASS")
    for item in CLASSES:
        print(f"{item.index:2d} {item.group:13s} {item.filename:22s} {item.expected_message.hex()}")


def nearest_existing_parent(path: Path) -> Path:
    candidate = path.resolve()
    while not candidate.exists():
        parent = candidate.parent
        if parent == candidate:
            raise FileNotFoundError(f"no existing parent for {path}")
        candidate = parent
    return candidate


def main(
    default_parameter_set: int = 768,
    default_output_directory: Path | None = None,
    default_firmware: Path | None = None,
    default_v_zero_min: int = 400,
    default_v_zero_max: int = 600,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--parameter-set", type=int, choices=PARAMETER_SETS,
        default=default_parameter_set,
    )
    parser.add_argument("--output-directory", type=Path)
    parser.add_argument("--firmware", type=Path)
    parser.add_argument("--traces-per-class", type=int, default=DEFAULT_TRACES_PER_CLASS)
    parser.add_argument("--samples", type=int, default=DEFAULT_SAMPLES)
    parser.add_argument("--presamples", type=int, default=DEFAULT_PRESAMPLES)
    parser.add_argument("--gain-db", type=float, default=15.0)
    parser.add_argument("--adc-mul", type=int)
    parser.add_argument("--expected-v-zero-min", type=int, default=default_v_zero_min)
    parser.add_argument("--expected-v-zero-max", type=int, default=default_v_zero_max)
    parser.add_argument("--no-program", action="store_true")
    parser.add_argument(
        "--message-only", action="store_true",
        help="verify every returned message without capturing or saving traces",
    )
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.output_directory is None:
        args.output_directory = default_output_directory or (
            PQM4 / "Trace" / "Profiling" / f"kyber{args.parameter_set}"
        )
    if args.firmware is None:
        args.firmware = default_firmware or (
            ROOT / "bin" / f"firmware_kyber{args.parameter_set}_profiling.hex"
        )

    if args.self_test:
        self_test()
        return 0
    if args.traces_per_class < 1 or args.samples < 1:
        parser.error("trace and sample counts must be positive")
    if not 0 <= args.presamples < args.samples:
        parser.error("presamples must be in [0, samples)")
    if not args.no_program and not args.firmware.exists():
        parser.error(f"firmware not found: {args.firmware}")

    if not args.message_only:
        required = len(CLASSES) * args.traces_per_class * args.samples * 4
        free = shutil.disk_usage(nearest_existing_parent(args.output_directory)).free
        if free < int(required * 1.10):
            parser.error(
                f"need about {required / 2**30:.2f} GiB; "
                f"only {free / 2**30:.2f} GiB is free"
            )

    import chipwhisperer as cw

    scope = cw.scope()
    target = None
    store = None
    set_sleep_prevention(True)
    try:
        scope.default_setup()
        scope.clock.clkgen_freq = 8_000_000
        if args.adc_mul is not None:
            scope.clock.adc_mul = args.adc_mul
        scope.gain.db = args.gain_db
        scope.adc.decimate = 1
        scope.adc.samples = args.samples
        scope.adc.presamples = args.presamples
        scope.trigger.triggers = "tio4"
        target = cw.target(scope, baud=38400)
        if not args.no_program:
            cw.program_target(
                scope, cw.programmers.STM32FProgrammer,
                str(args.firmware.resolve()),
            )
        reset_and_sync(scope, target)
        info = verify_info(
            target, args.parameter_set,
            args.expected_v_zero_min, args.expected_v_zero_max,
        )
        if args.message_only:
            for item in CLASSES:
                target.write(b"c" + bytes([item.index]))
                response = read_exact(target, RESPONSE_BYTES)
                if response[:2] != bytes([0, item.index]):
                    raise RuntimeError(
                        f"class {item.index} status/label {response[:2].hex()}"
                    )
                if response[2:] != item.expected_message:
                    raise RuntimeError(
                        f"class {item.index} message {response[2:].hex()} != "
                        f"{item.expected_message.hex()}"
                    )
                print(
                    f"Kyber{args.parameter_set} class {item.index}: "
                    f"{response[2:].hex()} PASS",
                    flush=True,
                )
            print(
                f"Kyber{args.parameter_set} message-only Profiling test: PASS",
                flush=True,
            )
            return 0
        store = ResumableTraceStore(
            args.output_directory.resolve(), args.traces_per_class, args.samples,
            {
                "scheme": f"Kyber{args.parameter_set}",
                "adc_presamples": args.presamples,
                "adc_gain_db": args.gain_db,
                "adc_frequency_hz": float(scope.clock.adc_freq),
                "target_frequency_hz": float(scope.clock.freq_ctr),
                "firmware": str(args.firmware.resolve()),
                "firmware_info": info,
                "execution_scope": "complete crypto_kem_dec",
                "trigger_scope": "PA12 high only around internal poly_tomsg",
                "retry_policy": "retry until every class has exactly the requested valid traces",
                "acceptance_policy": "finite waveform and exact target-returned 32-byte message",
            },
        )
        total = len(CLASSES) * args.traces_per_class
        failures = 0
        print(f"start/resume {store.total_completed}/{total}", flush=True)
        while not store.complete:
            for item in CLASSES:
                if store.counts[item.index] >= args.traces_per_class:
                    continue
                try:
                    scope.arm()
                    target.write(b"c" + bytes([item.index]))
                    if scope.capture():
                        raise TimeoutError("scope trigger timeout")
                    response = read_exact(target, RESPONSE_BYTES)
                    if response[:2] != bytes([0, item.index]):
                        raise RuntimeError(f"target status/label {response[:2].hex()}")
                    if response[2:] != item.expected_message:
                        raise RuntimeError(
                            f"wrong message {response[2:].hex()} != "
                            f"{item.expected_message.hex()}"
                        )
                    trace = np.asarray(scope.get_last_trace(), dtype=np.float32)
                    if trace.shape != (args.samples,) or not np.isfinite(trace).all():
                        raise RuntimeError(f"invalid waveform {trace.shape}")
                    store.add(item, trace)
                    failures = 0
                    if store.total_completed % 100 == 0:
                        counts = ", ".join(
                            f"{entry.index}:{store.counts[entry.index]}"
                            for entry in CLASSES
                        )
                        print(f"captured {store.total_completed}/{total}; {counts}", flush=True)
                except (TimeoutError, RuntimeError, ValueError) as error:
                    failures += 1
                    print(
                        f"class {item.index} failed ({error}); retrying "
                        f"[consecutive={failures}]",
                        flush=True,
                    )
                    try:
                        reset_and_sync(scope, target)
                        if failures % 10 == 0 and not args.no_program:
                            cw.program_target(
                                scope, cw.programmers.STM32FProgrammer,
                                str(args.firmware.resolve()),
                            )
                            reset_and_sync(scope, target)
                    except Exception as reset_error:
                        print(f"reset failed ({reset_error}); retrying", flush=True)
                        time.sleep(1.0)

        store.checkpoint()
        store.remove_completed_staging()
        print(f"Profiling complete: {store.output}", flush=True)
        return 0
    finally:
        if store is not None and not store.complete:
            store.checkpoint()
        if target is not None:
            target.close()
        scope.dis()
        set_sleep_prevention(False)


if __name__ == "__main__":
    raise SystemExit(main())

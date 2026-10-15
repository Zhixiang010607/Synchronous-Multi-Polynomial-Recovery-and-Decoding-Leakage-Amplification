"""Regenerate deterministic Kyber secret-coefficient test fixtures."""

import hashlib
from pathlib import Path

import numpy as np


# Existing recovery/evaluation bank.  Do not change: capture metadata and
# published reproducibility records refer to this exact seed.
FIXED_SEED = 20260913
# Independent key bank reserved for Localization template/tuning/validation.
LOCALIZATION_SEED = 20260917
KEY_COUNT = 10
COEFFICIENTS_PER_POLYNOMIAL = 256

PARAMETERS = {
    512: {"polynomial_count": 2, "eta1": 3},
    768: {"polynomial_count": 3, "eta1": 2},
    1024: {"polynomial_count": 4, "eta1": 2},
}

EXPECTED_DEFAULT_BANK_HASHES = {
    512: "7e15ff8029769a4a496789dc766e1e762e2274c23df6418c57f2141013d01318",
    768: "6cf5c1b62a323ddc53fc3a82a056bd310b12cc0b1ffa621c95d1bb94249561aa",
    1024: "e7bc61bd243f5fd332555cbd9d248d2c999ac811e678655242d9be3155f1a1f9",
}

EXPECTED_LOCALIZATION_BANK_HASHES = {
    512: "9ae80e8afb7c1b5d5d63ed33703540c5d703673cf1601e28669297fa8c9bbc64",
    768: "0162b08dba146bbcc374305e55d2e26a3a889c6300e5541f839a945ce058412d",
    1024: "ffb7b87ae58efa88e3024495b8bf6e8dc2fa14508515cb64f62a7ceb361ea26a",
}

MASK64 = (1 << 64) - 1
SPLITMIX_INCREMENT = 0x9E3779B97F4A7C15
SPLITMIX_MIX1 = 0xBF58476D1CE4E5B9
SPLITMIX_MIX2 = 0x94D049BB133111EB
KEY_INDEX_MULTIPLIER = 0xD1B54A32D192ED03
PARAMETER_SET_MULTIPLIER = 0x94D049BB133111EB
TEST_SECRET_DOMAIN = 0x6B65796265722D73

OUTPUT_ROOT = Path(__file__).resolve().parent


def splitmix64_next(state: int) -> tuple[int, int]:
    state = (state + SPLITMIX_INCREMENT) & MASK64
    value = state
    value = ((value ^ (value >> 30)) * SPLITMIX_MIX1) & MASK64
    value = ((value ^ (value >> 27)) * SPLITMIX_MIX2) & MASK64
    value ^= value >> 31
    return state, value


def generate_parameter_set(
    parameter_set: int,
    polynomial_count: int,
    eta1: int,
    seed: int,
) -> np.ndarray:
    keys = np.empty(
        (KEY_COUNT, polynomial_count, COEFFICIENTS_PER_POLYNOMIAL),
        dtype=np.int8,
    )
    width = 2 * eta1 + 1
    accept_limit = 256 - (256 % width)

    for key_index in range(KEY_COUNT):
        state = (
            seed
            ^ (KEY_INDEX_MULTIPLIER * (key_index + 1))
            ^ (PARAMETER_SET_MULTIPLIER * parameter_set)
            ^ TEST_SECRET_DOMAIN
        ) & MASK64
        block = 0
        bytes_remaining = 0
        flat_key = keys[key_index].reshape(-1)

        for coefficient_index in range(flat_key.size):
            while True:
                if bytes_remaining == 0:
                    state, block = splitmix64_next(state)
                    bytes_remaining = 8
                sample = block & 0xFF
                block >>= 8
                bytes_remaining -= 1
                if sample < accept_limit:
                    flat_key[coefficient_index] = sample % width - eta1
                    break

    return keys


def output_path(
    parameter_set: int,
    key_number: int,
    polynomial_index: int,
    directory_name: str,
) -> Path:
    return (
        OUTPUT_ROOT
        / directory_name
        / (
            f"secretkey{key_number}_poly{polynomial_index}_"
            f"unprotected_kyber{parameter_set}.npy"
        )
    )


def write_and_verify(
    parameter_set: int,
    settings: dict[str, int],
    seed: int,
    directory_name: str,
    expected_hash: str,
) -> np.ndarray:
    polynomial_count = settings["polynomial_count"]
    eta1 = settings["eta1"]
    generated = generate_parameter_set(parameter_set, polynomial_count, eta1, seed)

    output_directory = OUTPUT_ROOT / directory_name
    output_directory.mkdir(parents=True, exist_ok=True)

    for key_index in range(KEY_COUNT):
        for polynomial_index in range(polynomial_count):
            path = output_path(
                parameter_set,
                key_index + 1,
                polynomial_index,
                directory_name,
            )
            with path.open("wb") as destination:
                np.save(destination, generated[key_index, polynomial_index])

    loaded = np.stack(
        [
            [
                np.load(
                    output_path(
                        parameter_set,
                        key_number,
                        polynomial_index,
                        directory_name,
                    ),
                    allow_pickle=False,
                )
                for polynomial_index in range(polynomial_count)
            ]
            for key_number in range(1, KEY_COUNT + 1)
        ]
    )

    if not np.array_equal(loaded, generated):
        raise RuntimeError(f"Kyber{parameter_set} write-back verification failed")

    bank_hash = hashlib.sha256(loaded.tobytes()).hexdigest()
    if bank_hash != expected_hash:
        raise RuntimeError(
            f"{directory_name} hash mismatch: "
            f"expected {expected_hash}, got {bank_hash}"
        )

    print(
        f"{directory_name}: seed={seed}, shape={loaded.shape}, "
        f"range=[{loaded.min()},{loaded.max()}], sha256={bank_hash}"
    )
    return loaded


def main() -> None:
    for parameter_set, settings in PARAMETERS.items():
        recovery = write_and_verify(
            parameter_set,
            settings,
            FIXED_SEED,
            f"kyber{parameter_set}",
            EXPECTED_DEFAULT_BANK_HASHES[parameter_set],
        )
        localization = write_and_verify(
            parameter_set,
            settings,
            LOCALIZATION_SEED,
            f"kyber{parameter_set}_localization",
            EXPECTED_LOCALIZATION_BANK_HASHES[parameter_set],
        )
        if np.array_equal(recovery, localization):
            raise RuntimeError(
                f"Kyber{parameter_set} recovery and localization banks are identical"
            )


if __name__ == "__main__":
    main()

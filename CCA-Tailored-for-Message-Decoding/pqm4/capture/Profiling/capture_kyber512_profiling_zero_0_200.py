"""Capture the separate Kyber512 Profiling candidate with random v0 in 0..200."""

from pathlib import Path

from capture_kyber_profiling import main


ROOT = Path(__file__).resolve().parent
PQM4 = ROOT.parents[1]


if __name__ == "__main__":
    raise SystemExit(
        main(
            default_parameter_set=512,
            default_output_directory=(
                PQM4 / "Trace" / "profiling_zero_0_200" / "kyber512"
            ),
            default_firmware=(
                ROOT / "bin" / "firmware_kyber512_profiling_zero_0_200.hex"
            ),
            default_v_zero_min=0,
            default_v_zero_max=200,
        )
    )

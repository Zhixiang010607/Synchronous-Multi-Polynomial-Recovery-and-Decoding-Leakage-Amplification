# CCA Tailored for Message Decoding

This directory contains the artifact for the chosen-ciphertext construction
tailored to incremental leakage during ML-KEM message decoding.

For each decoded message byte, the construction makes only the first bit
depend on the target secret coefficient and fixes the remaining seven bits to
zero. The first bit therefore remains in the intermediate byte state while
the later bits are processed, extending its observable leakage across all
eight bit-decoding intervals.

The artifact includes:

- the zero-tail chosen-ciphertext construction for all three ML-KEM parameter
  sets;
- STM32F4/pqm4 firmware and ChipWhisperer acquisition scripts;
- profiling and point-of-interest selection code;
- bit-level and complete-byte recovery experiments;
- an implementation of the method of Xu et al. for comparison; and
- generated result tables and plotting data.

## Main results

The shortest collision-free constructions require 96, 96, and 128 crafted
ciphertexts to cover all rotations and secret polynomials for ML-KEM-512,
ML-KEM-768, and ML-KEM-1024, respectively. Using longer codewords and
complete-byte leakage, Euclidean-distance recovery reconstructed all ten
tested keys with 2,496, 2,160, and 3,328 traces per key.

## Important entry points

- `pqm4/capture/New_method/`: tailored firmware and acquisition scripts.
- `pqm4/capture/Profiling/`: profiling firmware and acquisition scripts.
- `pqm4/capture/Xu_method/`: implementation of the comparison method.
- `pqm4/DataAnalysis/Tailored_Message_Decoding/message/recover_message.py`:
  message-bit recovery evaluation.
- `pqm4/DataAnalysis/Tailored_Message_Decoding/secret_key_bit_level/`:
  bit-level key recovery.
- `pqm4/DataAnalysis/Tailored_Message_Decoding/secret_key_byte_level/`:
  complete-byte key recovery.
- `pqm4/DataAnalysis/Xu_Method/recover_xu_method.py`: Xu-method evaluation.

Additional setup and data-flow details are provided in `pqm4/README.md` and
the README files in the individual capture and analysis directories.

## Datasets

Raw power traces are stored locally under the dataset locations expected by
the analysis scripts. They are excluded from Git because of their size.
Compact CSV, SVG, and LaTeX outputs used to inspect the reported results are
included.

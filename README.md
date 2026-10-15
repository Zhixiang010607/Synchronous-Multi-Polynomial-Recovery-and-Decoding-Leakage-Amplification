# Synchronous Multi-Polynomial Recovery and Decoding-Leakage Amplification

This repository contains the implementation and evaluation artifacts for two
side-channel-assisted chosen-ciphertext attacks on ML-KEM.

## Repository layout

- [`CCA-for-Synchronous-Recovery`](CCA-for-Synchronous-Recovery/) contains the
  chosen-ciphertext construction that synchronously targets multiple, or all,
  secret polynomials through message-encoding leakage. Its shortest realizable
  constructions use 6, 8, and 10 crafted ciphertexts for ML-KEM-512,
  ML-KEM-768, and ML-KEM-1024, respectively. With longer codewords, the
  implementation recovered all ten tested keys using 348, 416, and 660 traces
  per key.
- [`CCA-Tailored-for-Message-Decoding`](CCA-Tailored-for-Message-Decoding/)
  contains the construction tailored to incremental message-decoding leakage.
  Its zero-tail structure makes the first bit of each decoded byte depend on
  the target coefficient while fixing the remaining seven bits to zero. The
  implementation recovered all ten tested keys using 2,496, 2,160, and 3,328
  traces per key for the three ML-KEM parameter sets.

Both projects include the relevant STM32F4 firmware, ChipWhisperer acquisition
scripts, chosen-ciphertext generation code, analysis scripts, deterministic
secret-coefficient fixtures or generators, and compact result summaries. They
are based on the pqm4 and PQClean implementations.

## Datasets

Raw power traces, profiling models, and other large NumPy acquisition files are
intentionally excluded from Git because of their size. The analysis scripts
retain their exact expected local paths, which are documented in each project.
The repository includes the synchronous project's deterministic
secret-coefficient CSV files, the message-decoding project's deterministic key
generator, its chosen-ciphertext CSV, and the CSV, SVG, and LaTeX result
summaries used to inspect the reported results.

## Hardware and software

The experiments use a ChipWhisperer-Husky, a CW308 UFO board, and an STM32F405
ARM Cortex-M4 target. Analysis requires Python 3 and the packages imported by
the individual scripts. Firmware compilation requires GNU Make and an ARM GNU
toolchain.

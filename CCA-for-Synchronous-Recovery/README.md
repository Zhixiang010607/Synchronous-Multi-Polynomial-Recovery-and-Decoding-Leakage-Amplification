# CCA for Synchronous Recovery

This directory contains the artifact for the synchronous chosen-ciphertext
method. A single recovery procedure targets coefficients at the same position
across multiple secret polynomials, rather than recovering the polynomials
separately.

The artifact includes:

- chosen-ciphertext search programs for ML-KEM-512, ML-KEM-768, and
  ML-KEM-1024;
- STM32F4/pqm4 firmware for the basic and longer codeword configurations;
- ChipWhisperer acquisition scripts;
- LDA, Euclidean-distance, and Pearson-correlation evaluation code;
- soft codeword recovery and trace-averaging experiments; and
- generated CSV, SVG, and LaTeX result summaries.

## Main results

The shortest collision-free constructions use 6, 8, and 10 ciphertexts for
ML-KEM-512, ML-KEM-768, and ML-KEM-1024. Longer codewords increase the
distinguishability between secret candidates and produced the following
minimum trace counts for complete recovery of all ten tested keys.

| Parameter set | Classifier | Codeword length | Traces per ciphertext | Total traces per key |
|---|---|---:|---:|---:|
| ML-KEM-512 | Euclidean distance | 29 | 12 | 348 |
| ML-KEM-768 | LDA | 32 | 13 | 416 |
| ML-KEM-1024 | Euclidean distance | 60 | 11 | 660 |

The longer-codeword firmware contains 30, 40, and 61 ciphertexts,
respectively. The values in the table are the shortest prefixes that attain
the reported minimum total trace counts.

The complete results are stored under
`pqm4/DataAnalysis/ExperimentResult/`.

## Important entry points

- `pqm4/ChosenCiphertext_Kyber*.c`: chosen-ciphertext search programs.
- `pqm4/AttackImplementation_Kyber*_basic_codewords.*`: firmware and
  acquisition scripts for the shortest constructions.
- `pqm4/AttackImplementation_Kyber*_longer_codewords.*`: firmware and
  acquisition scripts for longer codewords.
- `pqm4/DataAnalysis/EvaluateSynchronous_Kyber*.py`: basic-codeword recovery.
- `pqm4/DataAnalysis/LongerCodewords/EvaluateLongerCodewords_Kyber*.py`:
  longer-codeword recovery.
- `pqm4/DataAnalysis/RunCiphertextPrefixSoftRecovery.py`: complete evaluation.

Run the complete analysis from `pqm4/DataAnalysis/`:

```powershell
python RunCiphertextPrefixSoftRecovery.py
```

Example firmware targets are:

```powershell
make attack-kyber512-basic-codewords
make attack-kyber512-longer-codewords
```

Equivalent targets are provided for ML-KEM-768 and ML-KEM-1024.

## Datasets

Raw profiling and attack traces are expected under the following local
directories and are excluded from Git because of their size:

```text
pqm4/DataAnalysis/Datasets/Kyber512Dataset_basic_codewords/
pqm4/DataAnalysis/Datasets/Kyber768Dataset_basic_codewords/
pqm4/DataAnalysis/Datasets/Kyber1024Dataset_basic_codewords/
pqm4/DataAnalysis/Datasets/Kyber512Dataset_longer_codewords/
pqm4/DataAnalysis/Datasets/Kyber768Dataset_longer_codewords/
pqm4/DataAnalysis/Datasets/Kyber1024Dataset_longer_codewords/
```

The deterministic secret-coefficient CSV files used as ground truth are
included under `pqm4/DataAnalysis/random_secret_key_Kyber*_20/`. The checked-in
files under `pqm4/DataAnalysis/ExperimentResult/` contain the complete result
grid and the selected summary reported above.

# Reproducible chosen-ciphertext generators

This directory contains exactly six deterministic generators: the original and
zero-tail constructions for Kyber512, Kyber768, and Kyber1024.

## Run all six generators

From the `pqm4` directory, run the explicit target:

```text
make run-chosen-ciphertext-generators
```

The root `Makefile` compiles and runs all six generators sequentially. Every
invocation creates a machine-readable CSV and a human-readable HTML report
with the same run number:

```text
chosen_ciphertext_codebooks_001.csv
chosen_ciphertext_codebooks_001.html
```

Each run uses the next available three-digit number (`002`, `003`, and so on).
Existing CSV and HTML files are never overwritten. Temporary executables are stored in
`chosen_ciphertext_prefix_milestones/.build_generators`.

## Included constructions

| parameter set | original generator | zero-tail generator |
|---|---|---|
| Kyber512 | `generate_kyber512_original_prefix_codebook.c` | `generate_kyber512_zero_tail_prefix_codebook.c` |
| Kyber768 | `generate_kyber768_original_prefix_codebook.c` | `generate_kyber768_zero_tail_prefix_codebook.c` |
| Kyber1024 | `generate_kyber1024_original_prefix_codebook.c` | `generate_kyber1024_zero_tail_prefix_codebook.c` |

The zero-tail construction forces message bits 1--7 of every byte to zero.
Only bit 0 depends on the target secret coefficient. Each safe ciphertext has
one monotone transition across the ordered secret values, so it separates one
adjacent secret boundary.

For `B` adjacent boundaries, minimum distance `2t+1` therefore requires at
least `B(2t+1)` different ciphertexts. The generators attain this bound:

| parameter set | secret values | boundaries | `d_min=1` | `d_min=3` | `d_min=5` |
|---|---:|---:|---:|---:|---:|
| Kyber512 | 7 | 6 | 6 | 18 | 30 |
| Kyber768 | 5 | 4 | 4 | 12 | 20 |
| Kyber1024 | 5 | 4 | 4 | 12 | 20 |

Every zero-tail generator exhaustively checks the real parameter-set
compression/decompression rules, all allowed secret values, all eight
coefficient positions within a byte, and all 256 polynomial positions.

## Combined CSV

The generated CSV contains one row per chosen ciphertext and only the fields
needed to reproduce or consume the codebook:

```text
scheme,construction,source_value_type,ciphertext_index,
u_source,v_source,u_decompressed,v_decompressed,v_tail_decompressed,
secret_values,target_pattern,selection_seed
```

The sequential run number is present in the CSV filename. Boundary indices,
minimum distances, and correction capability are deliberately omitted because
they can be recomputed exactly from `secret_values` and `target_pattern`.

## Extending the Makefile

Running `make` alone performs no experiment; it only prints the available
commands. `make run-chosen-ciphertext-generators` compiles and runs every name
in the Makefile's short `GENERATORS` list. The target
`make clean-chosen-ciphertext-generators` removes only their temporary
binaries. To add a generator, place a source file named
`generate_<parameter-set>_<construction>_<output>.c` in this directory and add
its filename stem to `GENERATORS`. No other rule needs to change.

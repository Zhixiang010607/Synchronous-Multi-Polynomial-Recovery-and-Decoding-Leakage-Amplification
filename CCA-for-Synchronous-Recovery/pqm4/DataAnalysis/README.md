# Ciphertext-Prefix Soft-Recovery Evaluation

This directory evaluates soft key recovery for the synchronous
chosen-ciphertext construction using basic and longer codewords on Kyber512,
Kyber768, and Kyber1024.

## Evaluation procedure

For each chosen ciphertext, the first `N` raw traces are averaged without
filtering or trace alignment. Message-bit costs are computed independently
with LDA, Euclidean template distance, and correlation, and are then combined
through soft codeword recovery. All three methods use the same bit intervals,
traces, ciphertext prefixes, and ground-truth keys.

The synchronous construction is evaluated with its selected ciphertext
counts of 6, 8, and 10 for Kyber512, Kyber768, and Kyber1024, respectively.

For the longer-codeword construction, every ciphertext prefix up to 30, 40,
and 61 is evaluated together with `N = 1..100`. Only prefixes that distinguish
all possible secret tuples are eligible for the final result. The evaluation
uses ten attack keys, corresponding to ground-truth CSV indices 10 through 19
in each 20-key directory.

For each classification method, the selected configuration first maximizes
recovery accuracy across the ten evaluated keys and then minimizes the total
trace count `L * N`.

## Running the complete evaluation

Place the six raw-trace datasets in the paths documented in the project-level
README before running:

```powershell
python RunCiphertextPrefixSoftRecovery.py
```

## Selected results

Run the complete evaluation to generate one selected row for every
parameter-set, construction, and classification-method combination.

## Output files

- `ciphertext_prefix_soft_recovery_grid.csv`: complete results;
- `ciphertext_prefix_soft_recovery_summary.csv`: selected result rows;
- `ciphertext_prefix_soft_recovery_summary.tex`: LaTeX table;
- `ciphertext_prefix_soft_recovery_summary.svg`: SVG table.

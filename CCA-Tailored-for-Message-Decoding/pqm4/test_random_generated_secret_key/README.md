# Randomly generated test secret keys

This directory contains two disjoint deterministic coefficient-fixture banks.
The original recovery/evaluation fixtures were copied from `mkm4/test_cases`
and remain byte-for-byte unchanged. A second bank is reserved for localization
experiments.

| Parameter set | Logical keys | Polynomials per key | Coefficient range |
|---|---:|---:|---:|
| Kyber512 | 10 | 2 | -3 to 3 |
| Kyber768 | 10 | 3 | -2 to 2 |
| Kyber1024 | 10 | 4 | -2 to 2 |

The original directories use fixed seed `20260913`:

```text
kyber512/
kyber768/
kyber1024/
```

The independent localization directories use seed `20260917`:

```text
kyber512_localization/
kyber768_localization/
kyber1024_localization/
```

Each directory contains 10 logical keys. Both banks use the same SplitMix64
plus rejection-sampling construction from `mkm4`; only the seed and parent
directory differ. File names and polynomial layout are identical between the
banks so capture code can select a bank by directory without changing the
coefficient format.

Each polynomial is stored as a NumPy `int8` array of 256 coefficients. The
files were copied byte-for-byte and verified against the originals with
SHA-256 before use.

These files are coefficient fixtures for controlled experiments. They are not
serialized production KEM secret keys, and the coefficients are sampled
uniformly over the allowed range rather than from Kyber's production CBD.

The source files under `mkm4` are preserved; this directory is an independent
copy for `pqm4` experiments.

## Deterministic regeneration

`FIXED_SEED` and `LOCALIZATION_SEED` are separate constants near the top of
`generate_test_secret_keys.py`. Every run verifies complete-bank SHA-256 values
for all six directories and checks that the recovery and localization banks
are not identical.

To regenerate all 60 logical keys (30 original plus 30 localization keys):

```text
python test_random_generated_secret_key/generate_test_secret_keys.py
```

Do not change `FIXED_SEED`: existing capture metadata refers to seed
`20260913`. Change `LOCALIZATION_SEED` only when intentionally replacing the
independent localization bank, and update its expected hashes at the same time.

# Deterministic secret-coefficient fixtures

`generate_test_secret_keys.py` generates deterministic coefficient fixtures
for controlled ML-KEM-512, ML-KEM-768, and ML-KEM-1024 experiments.

| Parameter set | Keys per bank | Polynomials per key | Coefficient range |
|---|---:|---:|---:|
| ML-KEM-512 | 10 | 2 | -3 to 3 |
| ML-KEM-768 | 10 | 3 | -2 to 2 |
| ML-KEM-1024 | 10 | 4 | -2 to 2 |

The generator creates two disjoint deterministic banks. The recovery bank uses
seed `20260913` and is written to `kyber512/`, `kyber768/`, and `kyber1024/`.
The independent validation bank uses seed `20260917` and is written to the
corresponding `_validation` directories. The recovery analyses use only the
first bank.

Each polynomial is stored in a separate NumPy `int8` file containing 256
coefficients. The files are named as follows:

```text
secretkey<key-number>_poly<polynomial-index>_unprotected_kyber<parameter-set>.npy
```

These NPY files are generated locally and excluded from Git. The generator
verifies the complete-bank SHA-256 values embedded in the script and confirms
that the two banks differ.

Run the generator from the `pqm4` directory:

```powershell
python test_random_generated_secret_key/generate_test_secret_keys.py
```

The fixtures contain coefficient arrays for controlled experiments; they are
not serialized production KEM secret keys. Their coefficients are sampled
uniformly over the allowed ranges rather than from ML-KEM's production CBD.

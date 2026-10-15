# Xu method trace capture

The existing first dataset uses the same explicit numbering rule as
`Trace/New_method`: `kyber512_1`, `kyber768_1`, and `kyber1024_1`.  The
capture scripts only accept suffixes `_2` and above, so dataset 1 cannot be
overwritten accidentally.

Run the following command from this directory to capture datasets 2 and 3 in
order.  For each dataset, Kyber512, Kyber768, and Kyber1024 are captured
sequentially.

```powershell
python run_xu_method_datasets.py
```

The new outputs are written to:

- `Trace/Xu_method/kyber512_2`, `kyber768_2`, and `kyber1024_2`;
- `Trace/Xu_method/kyber512_3`, `kyber768_3`, and `kyber1024_3`.

Interrupted captures resume from their own `.staging` checkpoint. Completed
datasets are detected and skipped without overwriting their NPZ files.

To capture or resume only one numbered dataset, use:

```powershell
python run_xu_method_datasets.py --dataset-suffix _2
```

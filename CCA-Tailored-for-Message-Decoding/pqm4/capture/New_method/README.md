# New-method recovery capture

`run_new_method_validation.py` captures Kyber512, Kyber768, and Kyber1024 in
sequence. Edit only `DATASET_SUFFIX` near the top of that file to choose the
destination bank, for example `_1`, `_2`, `_3`, or `_4`.

The runner forwards the same suffix to all three parameter-set scripts. Their
final output directories, staging directories, and progress files therefore
change together:

```text
Trace/New_method/kyber512_3
Trace/New_method/kyber768_3
Trace/New_method/kyber1024_3
```

Run it from this directory with:

```powershell
python run_new_method_validation.py
```

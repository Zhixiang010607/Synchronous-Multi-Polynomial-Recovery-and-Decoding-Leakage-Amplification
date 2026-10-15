# Profiling

This folder contains the script that generates the profiling models used by
the recovery analyses. The models are generated directly from the raw
profiling traces without filtering.

```powershell
python run_profiling.py
```

Output directory: `results/`.

The script reads only the original files under `pqm4/Trace/Profiling/`. It
creates one profiling-model NPZ per ML-KEM parameter set and message-template
waveform plots. The NPZ models are excluded from Git, while the generated SVG
plots are included. No source trace is modified.

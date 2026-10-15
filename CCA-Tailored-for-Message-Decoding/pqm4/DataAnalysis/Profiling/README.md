# Profiling

This folder contains the profiling model used by the current recovery analyses.
The model is generated directly from the raw profiling traces without filtering.

```powershell
python run_profiling.py
```

Output: `results`.

The script reads only the original files under `Trace/Profiling`. It creates one
profiling-model NPZ per Kyber parameter set and message-template waveform plots.
Waveform plots are saved as SVG only; no source trace is modified.

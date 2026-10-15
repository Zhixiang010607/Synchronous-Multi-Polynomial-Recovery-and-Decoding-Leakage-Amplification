# Kyber512/768/1024 profiling capture

This independent capture produces nine resumable profiling classes under
`pqm4/Trace/profiling/kyber{512,768,1024}/` for each selected parameter set.
Every trace executes a complete `crypto_kem_dec`, matching the mkm4
recorded-profiling firmware. PA12 still marks only the internal `poly_tomsg`
region.

`byte_patterns/` contains nine classes. The processing-order pattern is
repeated in every one of the 32 message bytes:

```text
00000000 10000000 11000000 11100000 11110000
11111000 11111100 11111110 11111111
```

For example, `10000000` means byte value `0x01`, because `poly_tomsg`
processes bit 0 first. There are no separate Ravi classes.

Every final `.npy` has shape `(2000, 10000)` and dtype `float32`. Invalid
captures are not counted. Progress is checkpointed under `.staging/` only
while a capture is incomplete; rerun the same command after interruption to
continue. On successful completion `.staging/` is removed automatically. No
`manifest.json` is generated.

```powershell
make profiling-512 profiling-768 profiling-1024
python capture_kyber512_profiling.py
python capture_kyber768_profiling.py
python capture_kyber1024_profiling.py
```

The nine waveform files use about 0.67 GiB per parameter set before
filesystem overhead (about 2.01 GiB for all three).

## Separate Kyber512 `v0=0..200` candidate

The original profiling data and firmware remain available unchanged. A
separate Kyber512 candidate samples every bit-0 coefficient independently and
uniformly from the inclusive pre-compression range `0..200`; bit-1 remains
`1600..1800`. Kyber512's 4-bit `v` codec maps `0..200` to decompressed values
`0` or `208`, and both deterministically decode as bit 0.

Build and capture it separately:

```powershell
make profiling-512-zero-0-200
python capture_kyber512_profiling_zero_0_200.py
```

Its default output is isolated under
`Trace/profiling_zero_0_200/kyber512/`, so it cannot overwrite or resume from
the original `Trace/profiling/kyber512/` acquisition.

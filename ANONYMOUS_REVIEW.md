# Anonymous artifact review

This snapshot is intended for anonymous peer review.

## Fast correctness check

```bash
python -m unittest discover -s tests -v
```

## Reproduce the PSI-core benchmark

```bash
python benchmarks/benchmark_psi.py
```

The checked-in `benchmarks/results/` files are the measurements reported in the submitted paper. See `ARTIFACT.md` and `benchmarks/README.md` for scope and limitations.

The complete wallet demo requires two local agent instances and a walt.id wallet deployment. The cryptographic correctness tests and PSI-core benchmark do not require the wallet environment.

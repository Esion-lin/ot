# Batched oblivious transfer benchmarks

This repository contains a P-256 research prototype, correctness checks and benchmarks for actively secure batched oblivious transfer. It uses synthetic inputs, deterministic test randomness and variable-time operations. Do not use it to protect real data.

Run all commands from the repository root with assertions enabled. Python 3.12 is recommended. The EMP v1.0.0-alpha.1 source archives in `third_party/emp/` include their licenses and notices. The build script checks both SHA-256 digests and revision IDs.

## Local checks

Run the following with the Python standard library.

```sh
python3 -B src/paper_proof_checks.py
python3 -B src/verify_ote.py --algebra-only
```

For the short serial benchmark, install OpenSSL 3 and choose a fresh output directory. If needed, set `LIBCRYPTO` to the absolute path of the OpenSSL 3 shared library.

```sh
python3 -B reproduce.py measure results/quick --quick
```

## Native replay tests

The C++17 kernel requires OpenSSL 3 development headers and a compiler with unsigned 128-bit integers. If needed, pass `--prefix /path/to/openssl` to the build script and set `LIBCRYPTO` to the matching library. Generate the two reference datasets once in a clean checkout. Both replay tests read block zero across the full size range.

```sh
python3 -B src/build_kernels.py
python3 -B src/paper_compare.py results/unified/comparison --reps 2
python3 -B src/paper_frontier.py results/unified/frontier --reps 2
python3 -B src/paper_native_checks.py
python3 -B src/paper_accel_checks.py
```

## Full benchmark

Use a dedicated x86-64 Linux environment with Python 3.12+, a C++20 compiler, OpenSSL 3 development headers, iproute2 (ip and tc), ethtool, veth and sch_netem. The network stages need permission to create network namespaces and configure virtual interfaces. The full run builds the kernels and EMP baselines, measures the protocols and audits its results.

```sh
python3 -B reproduce.py full results/full
```

Use `python3 -B reproduce.py audit results/full` to repeat the audit of that completed run. Use a new directory for each measurement. Historical measurements, compiled binaries and manuscript files are excluded.

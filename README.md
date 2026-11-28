# Supplementary scripts — crypto-agile post-quantum migration for Hyperledger Fabric

Scripts supporting the manuscript *"A Crypto-Agile Architecture for Post-Quantum Migration in Permissioned Blockchain Systems"* (N. B. Cương, H. S. Tương, Academy of Cryptography Techniques, Vietnam).

## Contents

| Folder | Purpose |
|---|---|
| `kappa/` | Re-estimates the per-transaction block-size coefficients (α₀, κ_c, κ_s) from the block-level data of the public reproducibility package of Ouadrassi et al. (Zenodo, doi:10.5281/zenodo.21987458). |
| `hsvm_bench/` | Microbenchmark of the HSVM verification core (formula (9)): one hybrid client signature (0x0101) + two hybrid endorsement signatures (ECDSA P-256 + ML-DSA-65, FIPS 204). |

The block-size data are **not** redistributed here; download them from the Zenodo record above.

## kappa

Requirements: Python ≥ 3.9, NumPy.

```
# unzip the Zenodo package, then
BLOCK_DIR=reproducibility/raw-data/supplementary/block-sizes/ python3 kappa/kappa.py
```

Each block size is decomposed as `Size_b = α0 + n_c·κ_c + n_s·κ_s` (n_c CreateDocument and n_s SignDocument transactions); the decomposition and the least-squares fit are iterated to convergence.

## hsvm_bench

Requirements: Go ≥ 1.22, network access to fetch `github.com/cloudflare/circl v1.6.1`.

```
cd hsvm_bench
go run .                 # 30 repetitions by default
REPS=50 go run .         # custom number of repetitions
```

The benchmark runs single-threaded (`GOMAXPROCS=1`). Report the exact CPU model, power plan and Turbo Boost state together with the results.

## License

MIT (see `LICENSE`).

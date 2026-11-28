# Supplementary scripts — crypto-agile post-quantum migration for Hyperledger Fabric

Scripts supporting the manuscript *"A Crypto-Agile Architecture for Post-Quantum Migration in Permissioned Blockchain Systems"* (N. B. Cương, H. S. Tương, Academy of Cryptography Techniques, Vietnam).

## Contents

| Folder | Purpose |
|---|---|
| `kappa/` | Re-estimates the per-transaction block-size coefficients (α₀, κ_c, κ_s) from the block-level data of the public reproducibility package of Ouadrassi et al. (Zenodo, doi:10.5281/zenodo.21987458). |
| `txdecode/` | Reconstructs one CreateDocument and one SignDocument transaction of each configuration by running the published chaincode of the Zenodo package on `shimtest.MockStub` and assembling Fabric 2.5 envelopes with `fabric-protos-go`; prints a byte breakdown. |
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

## txdecode

Requirements: Go ≥ 1.22.

```
cd txdecode
./prepare.sh <zenodo>/reproducibility/fabric/chaincode/document_pqc/document_pqc.go
go run . -mode ecdsa
go run . -mode hybrid
```

`prepare.sh` copies the published chaincode, renames its `main` and drops `SignDocumentVerified` (which does not compile in the published source and is not called by the SignDocument workloads).

## Results

`results/` holds the raw outputs of the runs reported in the manuscript:

- `hsvm_hp_core_ultra5_125u_30reps.txt`: HSVM benchmark, Intel Core Ultra 5 125U laptop, Windows 11, 30 repetitions (primary host).
- `hsvm_cloud_vm_30reps.txt`: HSVM benchmark, KVM cloud VM (Intel Xeon @ 2.10 GHz, family 6 model 207), 30 repetitions.
- `txdecode_output.txt`: byte breakdown of the reconstructed transactions.

## License

MIT (see `LICENSE`).

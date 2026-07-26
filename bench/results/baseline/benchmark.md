# AwanaSecure benchmark

- generated: `2026-07-26T10:09:41.817981+00:00`
- host: `Windows 11 (AMD64)`, 12 logical CPUs, Python 3.14.3
- CKKS: N=8192, chain=[60, 40, 40, 60], scale=2^40, packing `ckks-8192-block16-v1`
- engine: `microsoft-seal/node-seal`

Every figure comes from a complete Maker -> Checker -> Finance ->
Decryption -> Paid run against the live services. Nothing is simulated.

## Timing (milliseconds)

| employees | client encryption | HE evaluation | decryption + reconciliation | total workflow |
| ---: | ---: | ---: | ---: | ---: |
| 10 | 445 | 482 | 957 | 3.7 s |
| 50 | 2,061 | 2,240 | 1,904 | 10.2 s |
| 100 | 4,132 | 4,609 | 3,089 | 18.5 s |

## Ciphertext and storage

| employees | per employee | batch components | net-pay ciphertext | aggregate | payroll_line table |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 321.9 KiB | 3.14 MiB | 2.20 MiB | 225 KiB | 170.3 MiB |
| 50 | 321.9 KiB | 15.72 MiB | 10.99 MiB | 225 KiB | 198.1 MiB |
| 100 | 321.9 KiB | 31.44 MiB | 21.97 MiB | 225 KiB | 253.9 MiB |

## Accuracy against the plaintext baseline (NFR5)

| employees | compared | max absolute error | mean error | within RM0.005 | exact after rounding |
| ---: | ---: | ---: | ---: | :---: | :---: |
| 10 | 10 | RM0.00000000 | RM0.00000000 | yes | yes |
| 50 | 50 | RM0.00000000 | RM0.00000000 | yes | yes |
| 100 | 100 | RM0.00000000 | RM0.00000000 | yes | yes |

## Reconciliation and release

| employees | batch | signed control total | decrypted total | delta | reconciled | bank reference |
| ---: | --- | ---: | ---: | ---: | :---: | --- |
| 10 | `PR-2040-04-0001` | 46486.43 | - | 0.000019 | yes | `MYBK-20260726-F6323590` |
| 50 | `PR-2040-05-0001` | 299160.54 | - | 0.000093 | yes | `MYBK-20260726-A891353D` |
| 100 | `PR-2040-06-0001` | 614882.09 | - | 0.000187 | yes | `MYBK-20260726-107E42CD` |

# Performance

Pinned Apache Traffic Control Java and optimized Rust were tested one at a time on the same four CPU cores. The synthetic workload generator used two separate cores. Values are the median of three paired runs. The HTTPS lane measures the TLS connector and fixture servlet.

| Protocol | Warm p50, ms Java / Rust | Warm p99, ms Java / Rust | High-load p99, ms Java / Rust | Warm CPU ms/request Java / Rust | Warm peak RSS, MiB Java / Rust |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTP | 1.77 / 1.04 | 3.85 / 2.00 | 3.48 / 2.47 | 3.63 / 0.68 | 552 / 86 |
| DNS over UDP | 0.60 / 0.28 | 1.53 / 0.69 | 1.04 / 0.69 | 1.32 / 0.10 | 546 / 86 |
| DNS over TCP | 0.84 / 0.41 | 2.12 / 1.77 | 1.57 / 0.92 | 1.45 / 0.20 | 545 / 86 |
| HTTPS connector | 3.14 / 2.06 | 6.09 / 3.90 | 4.44 / 2.91 | 3.20 / 0.98 | 213 / 8 |

High-load rates were 400 requests/s for HTTP and HTTPS and 800 requests/s for each DNS transport. Both engines validated every offered request at those rates. HTTP uses a separate repeat with the same binaries and settings. The Rust warm HTTP p99 medians across the two measurement series were 6.19 and 2.00 ms.

These measurements describe loopback workloads. See the [benchmark commands](../oracle/trials/README.md) for reproduction.

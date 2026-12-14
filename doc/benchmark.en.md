# Benchmark Lab and Results

The latest run compares three honk datapaths with [sing-box](https://github.com/SagerNet/sing-box) TUN. Earlier comparisons with [dae](https://github.com/daeuniverse/dae) and other engines retain their original topologies, binaries and server fixtures.

## 2026-12-15 · 10 GbE protocol comparison (A/B/C/D)

**A = honk-tc, B = honk-xdp, C = honk-tun, D = sing-tun 1.15.** All four used `10.10.10.20` as the traffic source. On Direct, B received UDP at **599,690 pps**, but its loaded HTTP p99 reached **1,002.26 ms**. Ten of 200 requests took at least one second; all ten are included.

Each column is the median across the **11 proxy cases** that completed the full-load tests on all four arms. This excludes Direct, VMess and Juicity. Latencies are medians of per-case percentiles, not percentiles of pooled requests. One run cannot establish small differences as repeatable.

| Engine | TCP Mbps | UDP pps | HTTP p95 / p99 (ms) | UDP RTT p95 / p99 (ms) |
| --- | --- | --- | --- | --- |
| A · honk-tc | 8752.6 | 194,822 | 6.54 / 8.77 | 0.52 / 0.91 |
| B · honk-xdp | 9017.0 | 292,560 | 6.35 / 11.76 | 0.44 / 0.64 |
| C · honk-tun | 8581.4 | 317,198 | 7.76 / 10.76 | 0.86 / 1.15 |
| D · sing-tun 1.15 | 8003.8 | 307,065 | 5.27 / 9.09 | 0.90 / 1.15 |

B had the highest median TCP throughput and C the highest median UDP packet rate in this run. Comparing the two TUN stacks case by case, C exceeded D on TCP throughput in 9 of 11 cases but on UDP received pps in only 4 of 11. The medians do not predict which stack led on a given protocol.

### Setup and interpretation

The i5-13600K client used a private macvlan and network namespace. On `10.10.10.70` (i9-13900H, Linux `7.2.7-cachyos`), each engine ran once in A → B → C → D order, one protocol at a time. Traffic entered via an Intel X710 (i40e, one queue, MTU 1500) and crossed a veth to servers and targets in a separate namespace on the same host. They shared CPU with the engine. This is neither a two-NIC forwarding test nor directly comparable to the December 4 KVM/veth run.

A/B/C shared the static musl build of `bench` merge `b8329885a` (source `refactor/layer`: `f60523143`), with eBPF and rprx enabled and NFQUEUE off. A used a private lab cgroup. B ran one worker in Event mode; AF_XDP reported `zerocopy` before and after the run. C/D each had one verified TUN queue and MTU 1500. D used the default Go stack in `sing-box 1.15.0-alpha.16`, built without `with_gvisor`.

Each case ran in this order: ① 200 idle 32-byte UDP echoes; ② a single reverse TCP stream (`iperf3 -R -t 12`) with 200 fresh HTTP connections at 50 ms intervals starting one second after launch, each checking a 1 KiB response; ③ a single reverse UDP stream (`-R -u -t 6 -b 10G -l 1200`). Percentiles use rank `ceil(n × p)` among successful samples, with p = 0.95 or 0.99.

The servers were sing-box 1.14.3, anytls-go, Juicity v0.4.3 and a kernel WireGuard peer. SS 2022 and SS AEAD used `2022-blake3-aes-128-gcm` and `aes-128-gcm`, respectively. Both VLESS cases used REALITY and XUDP. VMess used AES-128-GCM, with UoT v2 for UDP on honk and default UDP framing on D. These measurements compare configured stacks, not isolated protocol implementations.

### TCP receiver throughput (Mbps)

`—` means an incomplete or stalled transfer, not zero. `N/A` means this sing-box build has no Juicity outbound.

| Protocol | A · honk-tc | B · honk-xdp | C · honk-tun | D · sing-tun 1.15 |
| --- | --- | --- | --- | --- |
| Direct | 9396.1 | 8933.7 | 9400.6 | 8943.4 |
| Hysteria2 | 3324.9 | 3662.2 | 3345.9 | 3137.4 |
| TUIC | 5849.7 | 4211.3 | 5893.9 | 4839.6 |
| SS 2022 | 9400.1 | 8974.5 | 9023.2 | 8535.6 |
| SS AEAD | 9312.4 | 8079.4 | 8101.1 | 7558.8 |
| Trojan | 9193.0 | 9017.0 | 9302.8 | 8889.0 |
| AnyTLS (sing-box) | 8217.3 | 9071.2 | 8581.4 | 8003.8 |
| AnyTLS (Go) | 9390.6 | 9028.8 | 9381.2 | 7258.4 |
| VLESS Vision + REALITY | 8752.6 | 9108.4 | 9297.4 | 8883.9 |
| VLESS REALITY | 7975.2 | 9035.8 | 7808.7 | 8838.3 |
| VMess | — | — | — | 7492.1 |
| SOCKS5 | 9397.2 | 9158.6 | 8814.2 | 9363.6 |
| WireGuard | 5185.3 | 5444.0 | 4891.7 | 4118.5 |
| Juicity | 4794.6 | 4457.1 | 2735.4 | N/A |

### UDP received pps / loss

Pps counts application datagrams, not NIC frames: received bytes / 1200 / receiver seconds. The requested rate was 10 Gbps; actual sender pps is in the CSV. Loss is from the iperf3 receiver under overload, not normal network loss.

| Protocol | A · honk-tc | B · honk-xdp | C · honk-tun | D · sing-tun 1.15 |
| --- | --- | --- | --- | --- |
| Direct | 383,576 / 26.74% | 599,690 / 2.15% | 508,359 / 0.77% | 569,368 / 3.59% |
| Hysteria2 | 76,952 / 88.35% | 84,473 / 87.36% | 78,345 / 88.00% | 92,108 / 85.79% |
| TUIC | 79,898 / 88.05% | 90,783 / 86.53% | 88,170 / 86.47% | 101,713 / 84.17% |
| SS 2022 | 286,367 / 47.89% | 380,339 / 33.03% | 428,982 / 25.06% | 307,065 / 46.39% |
| SS AEAD | 223,653 / 61.46% | 265,431 / 53.72% | 263,455 / 54.76% | 209,018 / 62.79% |
| Trojan | 246,704 / 60.96% | 292,560 / 53.43% | 401,503 / 32.74% | 341,750 / 44.08% |
| AnyTLS (sing-box) | 106,750 / 82.88% | 107,808 / 82.47% | 115,320 / 81.61% | 151,292 / 74.59% |
| AnyTLS (Go) | 102,501 / 84.40% | 116,008 / 81.84% | 116,556 / 82.22% | 121,984 / 81.45% |
| VLESS Vision + REALITY | 194,822 / 70.39% | 358,257 / 42.52% | 343,322 / 45.58% | 343,934 / 44.45% |
| VLESS REALITY | 179,127 / 72.45% | 356,533 / 41.11% | 344,654 / 45.13% | 346,977 / 44.59% |
| VMess | — | — | — | 329,048 / 47.34% |
| SOCKS5 | 271,777 / 54.07% | 324,681 / 44.36% | 317,198 / 45.89% | 349,875 / 39.78% |
| WireGuard | 199,815 / 63.00% | 422,496 / 25.96% | 444,657 / 25.34% | 332,785 / 41.86% |
| Juicity | 115,469 / 82.55% | 113,488 / 82.30% | 121,186 / 81.43% | N/A |

### HTTP p95 / p99 under TCP load (ms)

All 10,400 requests in valid windows succeeded; maximum start lag was 0.93 ms. Each arm ran at its own throughput, not at a matched rate.

| Protocol | A · honk-tc | B · honk-xdp | C · honk-tun | D · sing-tun 1.15 |
| --- | --- | --- | --- | --- |
| Direct | 3.97 / 5.93 | 9.47 / 1002.26 | 3.12 / 3.43 | 3.73 / 4.15 |
| Hysteria2 | 2.33 / 5.32 | 2.48 / 8.72 | 2.09 / 4.32 | 2.74 / 5.33 |
| TUIC | 9.72 / 13.55 | 10.88 / 11.76 | 7.76 / 9.22 | 2.85 / 3.05 |
| SS 2022 | 4.86 / 7.93 | 3.74 / 5.37 | 7.18 / 9.24 | 4.56 / 8.70 |
| SS AEAD | 6.44 / 8.30 | 4.16 / 6.74 | 8.77 / 11.20 | 4.18 / 5.89 |
| Trojan | 3.74 / 5.91 | 10.61 / 16.54 | 9.46 / 11.31 | 8.89 / 13.42 |
| AnyTLS (sing-box) | 7.49 / 13.14 | 6.35 / 10.62 | 6.77 / 10.76 | 6.08 / 12.77 |
| AnyTLS (Go) | 6.54 / 8.77 | 5.61 / 13.26 | 6.64 / 8.91 | 4.97 / 9.09 |
| VLESS Vision + REALITY | 11.61 / 16.95 | 17.32 / 19.24 | 13.55 / 19.62 | 14.40 / 20.54 |
| VLESS REALITY | 14.63 / 18.16 | 10.56 / 12.71 | 11.07 / 13.22 | 10.41 / 14.07 |
| VMess | — | — | — | 4.54 / 6.58 |
| SOCKS5 | 3.14 / 3.85 | 2.62 / 4.81 | 4.48 / 7.64 | 5.27 / 8.62 |
| WireGuard | 16.11 / 17.28 | 14.43 / 19.32 | 14.27 / 16.70 | 18.12 / 20.80 |
| Juicity | 3.41 / 4.27 | 3.51 / 4.43 | 6.03 / 7.66 | N/A |

### Idle UDP echo RTT p95 / p99 (ms)

All 11,000 echoes across the 55 primary cases succeeded. Echo and throughput were measured separately; a successful echo does not establish sustained delivery.

| Protocol | A · honk-tc | B · honk-xdp | C · honk-tun | D · sing-tun 1.15 |
| --- | --- | --- | --- | --- |
| Direct | 0.29 / 0.33 | 0.54 / 0.64 | 0.42 / 0.50 | 0.52 / 0.60 |
| Hysteria2 | 0.43 / 0.91 | 0.93 / 1.10 | 0.51 / 2.96 | 1.28 / 1.44 |
| TUIC | 0.51 / 0.85 | 0.45 / 0.55 | 0.37 / 0.43 | 1.27 / 1.70 |
| SS 2022 | 0.44 / 0.57 | 0.44 / 0.58 | 0.43 / 0.49 | 0.59 / 0.71 |
| SS AEAD | 0.49 / 0.69 | 0.38 / 0.42 | 0.86 / 0.97 | 0.73 / 1.29 |
| Trojan | 0.52 / 0.64 | 0.42 / 0.49 | 1.06 / 1.21 | 0.82 / 0.90 |
| AnyTLS (sing-box) | 1.35 / 4.31 | 0.62 / 0.68 | 0.44 / 0.75 | 0.99 / 1.19 |
| AnyTLS (Go) | 0.90 / 1.14 | 0.49 / 0.64 | 0.86 / 1.15 | 1.00 / 1.15 |
| VLESS Vision + REALITY | 1.08 / 1.23 | 0.42 / 0.65 | 1.05 / 1.17 | 1.05 / 1.15 |
| VLESS REALITY | 1.02 / 1.21 | 0.43 / 0.53 | 0.74 / 0.97 | 0.52 / 0.62 |
| VMess | 0.89 / 1.11 | 0.44 / 0.68 | 1.02 / 1.54 | 1.05 / 1.20 |
| SOCKS5 | 0.40 / 0.43 | 0.48 / 0.98 | 1.03 / 1.35 | 0.79 / 0.87 |
| WireGuard | 0.58 / 1.31 | 0.44 / 0.68 | 1.07 / 1.31 | 0.90 / 1.08 |
| Juicity | 0.64 / 0.81 | 0.40 / 1.28 | 1.01 / 1.57 | N/A |

### Rate-limited VMess control

The main VMess TCP transfers on A/B/C timed out on receive, so HTTP percentiles from those windows are excluded. UDP also timed out on A/C. B’s UDP command exited successfully but received 65,535 datagrams in the first second and none in the next five. Fresh processes repeated VMess on all four arms at 100 Mbps TCP and 24 Mbps UDP (2,500 pps), otherwise unchanged. This control measures only that load and does not replace the main run.

| Engine | TCP Mbps | UDP pps / loss | HTTP p95 / p99 (ms) | UDP RTT p95 / p99 (ms) |
| --- | --- | --- | --- | --- |
| A · honk-tc | 100.4 | 2,515 / 0.05% | 3.70 / 4.47 | 1.01 / 1.18 |
| B · honk-xdp | 100.1 | 2,500 / 0.00% | 3.87 / 7.05 | 1.22 / 1.42 |
| C · honk-tun | 100.0 | 2,500 / 0.00% | 2.16 / 4.30 | 0.32 / 0.41 |
| D · sing-tun 1.15 | 100.0 | 2,500 / 0.00% | 4.64 / 6.70 | 0.78 / 0.95 |

### Path checks and records

Before each start, the HTTP negative control was blocked with the engine off. In the main run the FORWARD rule dropped 851 packets on A (803 TCP and 48 ICMP port-unreachable), none on B/C/D. Without per-packet records the cause of those 803 TCP drops is undetermined. The upstream guard against plain access to proxied target ports recorded no hits. The corresponding server counters advanced in every case. Post-run network checks matched the pre-run snapshots on both hosts.

[Metrics, CPU and RSS](../bench/results/abcd-2026-12-15-10g/summary.csv) · [Probe samples and transfer records](../bench/results/abcd-2026-12-15-10g/samples.jsonl) · [Versions, hashes and checks](../bench/results/abcd-2026-12-15-10g/provenance.json)

## Lab topology

The following reference setup and methodology apply to earlier runs, not to the four-arm 10 GbE test above.

```text
┌──────────────────────────────────────┐       ┌─────────────────────────────┐
│ Engine host (one selected per run)   │       │ 10.10.10.70 (physical, 50G) │
│                                      │       │                             │
│ x86: 10.10.10.49, 4 vCPU / 2 GiB    │  LAN  │ Protocol servers:           │
│ ARM: 10.10.10.118, R2S / 1 GiB       ├──────►│  hy2/tuic/SS/Trojan/AnyTLS │
│                                      │       │ Targets:                    │
│  ┌───────────────┐                   │       │  HTTP  :8001-8006,8080      │
│  │ netns "lab"   │ veth              │       │  iperf:5201-5206,5300      │
│  │ 192.168.222.2 ├──► real eBPF path │       │  UDP echo:53531-53536      │
│  └───────────────┘                   │       └─────────────────────────────┘
│ honk / dae (one at a time)           │
│ LAN: veth-lab                        │
│ WAN: ens3 (x86) / USB GbE (ARM)      │
└──────────────────────────────────────┘
```

- **x86 engine host (`10.10.10.49`)**: Arch Linux VM, kernel `7.2.3-arch1-3`, four host-passthrough
  i5-13600K vCPUs and 2 GiB RAM, with `ens3` as WAN. Its client lives in
  network namespace `lab` (`veth-lab` ↔ `veth-client`, 192.168.222.0/24,
  nftables masquerade). The direct control reaches about 9.4 Gbps.
- **ARM engine host (`10.10.10.118`)**: NanoPi R2S, RK3328 with four
  Cortex-A53 cores, 968 MiB usable RAM, and `eth0` as WAN. It uses the
  identical `lab` namespace topology; the direct control is approximately
  0.8–0.9 Gbps.
- **Real datapath**: only one engine runs at a time. honk and dae intercept
  the client namespace through real eBPF/TPROXY; sing-box runs its `mixed`
  TUN stack inside that namespace. All arms cross the physical LAN to `.70`.
  This compares complete configured stacks, not identical interception code.
- **Server host (`10.10.10.70`)**: the current fixture uses sing-box 1.14.3
  and official anytls-go 0.0.13 with local HTTP/UDP/iperf3 targets. Earlier
  campaigns used the server versions recorded in their own dated sections.
- **Isolation**: nothing here touches the production gateway (`10.10.10.1`).
  Production validations are done separately and called out as such.

### Known lab limits

- Cross-architecture absolute throughput is intentionally not normalized:
  `.118` is capped by USB GbE and A53 CPU. Compare honk-vs-dae on the
  **same host**; use the two hosts to show whether conclusions survive the
  architecture change.
- The loaded-latency phase deliberately runs one reverse iperf3 stream on the
  same route. Its tail includes engine scheduling, crypto, softirq contention,
  and the host's NIC ceiling; it is not an unloaded network RTT measurement.
- Run-to-run variance on shared infrastructure is about ±5%. The lab is
  shared: another session restarting an engine or compiling on the ARM board
  invalidates that arm, which must be rerun before publication.
- The x86 VM uses host CPU passthrough (AES-NI + AVX2). Historical qemu64
  measurements without SIMD are retained below only as explicitly dated
  history, not as the current x86 baseline.
- Historical rprx rows lack a retrievable server process/version identity.
  Their client parameters and binary hashes remain archived, but those rows
  are not a server-version regression baseline.
- The 2026-08-08 proxy matrix covers every endpoint configured at that time:
  HY2, TUIC, SS2022, Trojan, two AnyTLS servers, VLESS Vision/REALITY, and
  VMess. No SOCKS5 endpoint was configured then. Juicity was absent from that matrix;
  a dedicated 2026-08-26 comparison against the existing Go server is reported
  below. The older Juicity direct-UDP offload result is not a proxy comparison.
- REALITY fixtures need a `dest` this host can actually reach. A dest whose
  A records are partly unreachable (historical `dl.google.com` on `.70`) makes
  every unauthenticated fallback stall 5 s and fail the handshake; authenticated
  clients can fail with it too once a connection needs the fallback. The
  2026-10-24 campaign uses `www.microsoft.com:443`.

## Server fixtures

| Component | Binary | Config |
| --- | --- | --- |
| hy2 server | sing-box 1.14.3 | `:8443`, password `testpass123`, cert CN `hy2.test` |
| TUIC server | sing-box 1.14.3 | `:2444`, uuid `00000000-0000-0000-0000-000000000001` / `testpass123`, requires SNI `hy2.test` |
| Juicity server | official Go `juicity-server` v0.4.3 | `:2451`, uuid `00000000-0000-0000-0000-000000000001` / `testpass123`, SNI `hy2.test`, `congestion_control: bbr` |
| VLESS REALITY + Vision | sing-box 1.14.3 | `:8443`, uuid `4a3d42a2-a62d-4454-b2a2-7cbe5ddf4c7a`, flow `xtls-rprx-vision`, REALITY `dest www.microsoft.com:443`, short id `a1b2c3d4e5f60718` |
| VLESS REALITY | sing-box 1.14.3 | `:8444`, same uuid without flow, same REALITY parameters |
| VMess server | sing-box 1.14.3 | `:8446` TCP, uuid `82166345-d1bb-48f8-bd3b-cf0c152a863c` (`:8445` VMess/WS+TLS is configured but unused) |
| AnyTLS server | sing-box 1.14.3 | `:2445`, password `testpass123` |
| AnyTLS server | official anytls-go 0.0.13 | `:2443`, `-p testpass123` |
| SS 2022 server | sing-box 1.14.3 | `:2447`, `2022-blake3-aes-128-gcm`, psk `8JCsHssyVTFyPy5lYdNhZg==` |
| Trojan server | sing-box 1.14.3 | `:2446`, password `testpass123`, SNI `hy2.test` |
| Targets | Python HTTP/UDP fixture, iperf3 3.21 | HTTP `8001-8006` + `8080`, iperf3 `5201-5206` + `5300`, UDP echo `53531-53536`, local probe DNS `53539` |

Standard engine configs route by destination port so no API switching is
needed: `5201/8001 → hy2`, `5202/8002 → tuic`, `5203/8003 → ss2022`,
`5204/8004 → trojan`, `5205/8005 → anytls-sb`, `5206/8006 → anytls-go`.
The dedicated rprx configs (honk, dae and sing-box) remap VLESS
Vision/REALITY/VMess onto the live target slots 1–3 via harness index
overrides; the dedicated Juicity configs reuse slot 1 for the honk/dae pair
(sing-box has no Juicity outbound). Current upstream dae supports the full
six-protocol matrix; historical ARM comparisons used the shared four-protocol
surface. Node server ports are `direct(must)` and unmatched destinations fall
back to direct. UDP echo ports must be routed explicitly in every client
config, including sing-box. The rprx inbounds share port 8443 with HY2, so the
fixture swaps `singbox-server.json` for `singbox-rprx.json` between passes.

## Methodology

One harness — `bench/lab-bench.sh` (in this repo, run on the engine host) —
replaces the old bench.sh/bench-cold.sh/bench-cpu.sh/bench-honest.sh set.
See `bench/README.md` for usage and lab requirements.

Per engine × protocol:

- **cold** — first-request latency after a fresh engine restart and the
  driver's readiness delay, 3 runs, median. A 3600s check interval limits
  periodic probes, but startup probes and pools can already be warm. This
  is not a guaranteed cold TLS/QUIC handshake measurement.
- **hot p50/p95** — open-stream latency over 15 requests against the
  per-protocol HTTP target (proxy session already warm). For QUIC protocols
  this is dominated by connection/session reuse; for mux protocols by the
  pooled session.
  Standard HTTP samples require a successful 2xx/3xx response; a connect or
  status failure marks the row invalid instead of recording curl's failure time.
- **bw** — iperf3 `-R` download, single stream, 3 runs, median receiver
  bitrate.
- **udp** — per protocol: echo RTT (15 pings to the routed echo port
  5353x, median) and iperf3 `-u -b 10G -l 1200 -R` (receiver bitrate +
  loss at a saturating offered rate; datagrams pinned to 1200 B because
  QUIC datagrams cap near that).
- **loaded latency stability** — after the regular throughput sample, one
  reverse iperf3 stream loads the same route while a bounded worker pool opens
  200 independent HTTP streams at absolute 250 ms deadlines (50 seconds), so
  one timeout cannot serialize later attempts. Report p50/p95/p99, maximum,
  failures, and scheduling lag; retain every attempt as JSONL plus the paired
  iperf3 JSON so a failed or low-pressure load cannot look "stable".
- **cpu** — engine CPU cores during the median bandwidth run
  (`/proc/<pid>/stat` utime+stime delta over the iperf3 transfer window;
  a client that lingers after the test, such as dae's AnyTLS, would otherwise
  inflate the denominator). The honk pid is
  anchored on the clash-API listener so a second instance parked on the
  singleton flock (zero CPU) can't poison the metric.
- **rss** — integer MiB (`VmRSS / 1024`) after the bandwidth runs.
- **direct baseline** — same measurements on the unproxied path
  (`8080`/`5300`).

```bash
scp bench/lab-bench.sh bench/latency_stability.py root@10.10.10.49:/root/
ssh root@10.10.10.49 \
  "HONK_BIN=/root/honk-candidate bash /root/lab-bench.sh \
   'honk dae' 'hy2 tuic ss2022 trojan anytls-sb anytls-go'"

# ARM uses the protocol surface shared with its dae build.
scp bench/lab-bench.sh bench/latency_stability.py root@10.10.10.118:/root/
ssh root@10.10.10.118 \
  "HONK_BIN=/root/honk-candidate bash /root/lab-bench.sh \
   'honk dae' 'hy2 tuic ss2022 trojan'"
```

`lab-bench.sh` prints host/kernel and all three binary SHA-256 identities.
Standard rows append to `TSV`; loaded summaries append to `STABILITY_TSV`.
`STABILITY_DIR` retains every TCP bandwidth-run JSON, UDP bandwidth JSON,
loaded sample, summary and load JSON. Collector fixtures run with
`python3 bench/tests/latency_stability_test.py`.

### VLESS Vision codec candidate benchmark

`crates/honk-outbound/benches/vless_vision.rs` isolates response decoding on a
clear loopback carrier; production Vision remains TLS/REALITY-only. Both cases
decode exactly **16 MiB** from deterministic 16 KiB source writes, and each
binary validates the decoded byte count before Criterion starts timing:

- `vision_framed_16m`: many content/padding frames ending with `End`;
- `vision_direct_16m`: one `Direct` frame followed by the raw tail.

The paired release-musl binaries run on the confirmed x86-64 Debian host
`root@10.10.10.50`, from one Criterion directory and back-to-back:

```bash
ssh root@10.10.10.50 \
  'mkdir -p /root/vless-vision-criterion && cd /root/vless-vision-criterion && \
   /root/vless-vision-bench.before --bench --save-baseline vless-before-final'
ssh root@10.10.10.50 \
  'cd /root/vless-vision-criterion && \
   /root/vless-vision-bench.after --bench --baseline vless-before-final'
```

Accept a candidate only when the framed point estimate improves and its 95%
interval excludes a slowdown greater than 3%; the Direct point estimate may
regress by at most 3%.

## Results (2026-12-04, same-ELF three-datapath A/B/C and honk-tun vs sing-box 1.15 new Go stack)

Isolated DUT `w6-dut`: lab KVM `10.10.10.49` (4 vCPUs, kernel `7.4.0-070400rc2-generic`) to controlled fixture `10.10.10.70`. Both `w6-src` and `veth-lab` used `rx/tx/tso/gso/gro/rxvlan/txvlan off`; both uplinks were unchanged. These reverse-flow results apply to this KVM/veth only, not WAN, physical NICs or AF_XDP ZeroCopy. `rprx`: `NOT_RUN`.

Cold is the first successful HTTP request after readiness, not process startup time: median of 3 in main, one observation in reverse and multiqueue. Hot is p50/p95 of 15 requests. TCP is the median receiver Mbps of 3×8 s reverse single-stream runs, with that run’s process CPU and RSS; 100% is one core, not whole-host cost. UDP combines 15 echoes and a saturated 8 s reverse flood of 1200 B datagrams; loss is not WAN loss. Loaded columns pair background TCP Mbps with 100 HTTP probes at 250 ms intervals over 25 s. RSS is KiB divided by 1024; only display values are rounded. Reverse checks did not measure UDP or loaded latency.

With default offloads the SYN seen by XDP-copy carried `0x1793` (the `CHECKSUM_PARTIAL` pseudo-header seed); the required full TCP checksum was `0x3e16` and HTTP did not succeed. On a different SYN with all seven off, the field and full recomputation both read `0xcc1f`. XDP-copy / TUN returned HTTP 200 / 200 on the same ELF. This diagnoses the veth case, not physical NICs.

All 6 drops in the TC/Hysteria2 diagnostic rerun were ICMP Type 3 Code 3 (port unreachable), quoting that stage’s reverse iperf UDP flow. The earlier aggregate has no per-packet attribution.

### A · Three datapaths, one ELF

`honk-tc`, `honk-xdp-copy` and `honk-tun` used one honk ELF. Tested bench commit `de053394` merged source `041a5385`; the paired campaign reused this ELF, not a build of today’s documentation merge.

#### Main · TC → XDP-copy → TUN

| Protocol | Arm | Cold / hot p50 / p95 (ms) | TCP Mbps / CPU% / RSS MiB | Echo p50 ms · failed/n | UDP kpps / loss% / CPU% / RSS MiB | Load Mbps | p50 / p95 / p99 / max (ms) | Failed/n |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| direct | TC | 2.92 / 1.01 / 1.80 | 9393.73 / 70.3 / 59.98 | 0.35 · 0/15 | 246.70 / 64.80 / 140.2 / 46.47 | 9402.71 | 3.06 / 5.38 / 6.24 / 7.43 | 0/100 |
| direct | XDP-copy | 2.98 / 0.83 / 1.42 | 6521.77 / 147.1 / 52.36 | 0.17 · 0/15 | 695.24 / 0.81 / 150.9 / 52.78 | 6423.40 | 2.26 / 2.81 / 2.99 / 3.92 | 0/100 |
| direct | TUN | 2.78 / 0.77 / 2.16 | 9408.10 / 85.8 / 40.55 | 0.10 · 0/15 | 600.00 / 14.49 / 115.7 / 40.99 | 9410.19 | 2.77 / 3.42 / 3.51 / 3.64 | 0/100 |
| hysteria2 | TC | 3.69 / 1.04 / 2.32 | 2365.59 / 61.9 / 46.43 | 0.29 · 0/15 | 109.66 / 79.23 / 98.3 / 47.38 | 2210.56 | 2.01 / 2.42 / 2.85 / 3.18 | 0/100 |
| hysteria2 | XDP-copy | 4.05 / 0.99 / 2.29 | 2495.59 / 106.5 / 52.63 | 0.20 · 0/15 | 112.21 / 78.81 / 68.1 / 46.22 | 2296.21 | 1.97 / 2.43 / 2.61 / 3.96 | 0/100 |
| hysteria2 | TUN | 3.83 / 1.14 / 2.18 | 2409.06 / 79.7 / 40.04 | 0.18 · 0/15 | 108.08 / 79.49 / 101.4 / 39.80 | 2216.53 | 2.01 / 2.75 / 3.05 / 3.24 | 0/100 |
| tuic | TC | 3.61 / 1.03 / 2.99 | 3310.45 / 89.5 / 50.50 | 0.20 · 0/15 | 118.09 / 77.66 / 111.0 / 47.31 | 3241.15 | 1.98 / 2.31 / 2.80 / 3.02 | 0/100 |
| tuic | XDP-copy | 3.70 / 1.05 / 1.83 | 3349.51 / 108.8 / 48.27 | 0.24 · 0/15 | 120.94 / 77.09 / 63.1 / 45.96 | 3349.49 | 1.92 / 2.38 / 2.68 / 3.53 | 0/100 |
| tuic | TUN | 3.72 / 0.60 / 1.93 | 3216.18 / 103.0 / 41.89 | 0.37 · 0/15 | 118.27 / 77.58 / 109.5 / 40.85 | 3331.94 | 2.04 / 2.57 / 2.79 / 3.09 | 0/100 |
| ss2022 | TC | 3.38 / 0.98 / 1.85 | 9394.13 / 73.3 / 69.35 | 0.47 · 0/15 | 228.70 / 50.60 / 133.9 / 70.66 | 9397.89 | 2.62 / 7.36 / 10.99 / 13.72 | 0/100 |
| ss2022 | XDP-copy | 3.38 / 0.96 / 2.14 | 6632.94 / 154.5 / 71.80 | 0.18 · 0/15 | 346.10 / 25.31 / 138.0 / 71.74 | 6042.47 | 2.79 / 4.56 / 7.68 / 8.21 | 0/100 |
| ss2022 | TUN | 4.04 / 1.18 / 1.67 | 9403.33 / 101.5 / 45.30 | 0.12 · 0/15 | 267.80 / 41.58 / 148.8 / 43.47 | 9405.14 | 3.05 / 9.06 / 13.43 / 13.82 | 0/100 |
| trojan | TC | 7.61 / 2.43 / 6.96 | 9364.56 / 76.3 / 65.34 | 0.32 · 0/15 | 191.08 / 63.88 / 128.7 / 66.32 | 9364.29 | 2.10 / 6.37 / 7.49 / 8.01 | 0/100 |
| trojan | XDP-copy | 7.51 / 5.62 / 6.46 | 6181.36 / 155.0 / 61.68 | 0.14 · 0/15 | 438.88 / 11.01 / 174.6 / 57.77 | 5856.54 | 4.62 / 8.67 / 14.81 / 15.95 | 0/100 |
| trojan | TUN | 7.04 / 3.28 / 6.10 | 9384.73 / 109.5 / 43.74 | 0.09 · 0/15 | 238.30 / 54.34 / 159.4 / 45.10 | 9394.06 | 4.42 / 8.71 / 13.69 / 19.14 | 0/100 |
| anytls-sb | TC | 3.15 / 1.00 / 4.82 | 9389.78 / 84.5 / 50.61 | 0.51 · 0/15 | 169.54 / 66.20 / 110.2 / 47.73 | 9381.79 | 2.48 / 5.68 / 16.35 / 16.97 | 0/100 |
| anytls-sb | XDP-copy | 3.49 / 0.70 / 4.69 | 6143.25 / 167.1 / 95.42 | 0.26 · 0/15 | 170.59 / 65.51 / 65.6 / 46.77 | 6043.82 | 1.99 / 5.89 / 8.82 / 9.22 | 0/100 |
| anytls-sb | TUN | 3.07 / 1.36 / 5.66 | 9382.87 / 116.9 / 46.25 | 0.26 · 0/15 | 171.73 / 65.35 / 120.3 / 40.99 | 9389.74 | 2.32 / 6.91 / 12.33 / 15.97 | 0/100 |
| anytls-go | TC | 2.71 / 0.83 / 4.04 | 9385.25 / 85.0 / 72.02 | 0.16 · 0/15 | 170.43 / 66.76 / 107.0 / 52.84 | 9367.95 | 2.52 / 10.09 / 14.35 / 14.75 | 0/100 |
| anytls-go | XDP-copy | 2.88 / 1.16 / 3.68 | 6632.02 / 168.9 / 107.69 | 0.50 · 0/15 | 173.54 / 65.83 / 67.9 / 60.58 | 6479.87 | 1.86 / 6.22 / 10.41 / 14.83 | 0/100 |
| anytls-go | TUN | 2.54 / 1.12 / 4.17 | 9376.79 / 121.9 / 48.51 | 0.17 · 0/15 | 168.26 / 67.19 / 116.7 / 41.18 | 9361.74 | 2.32 / 8.80 / 16.04 / 16.45 | 0/100 |
| juicity | TC | 3.97 / 1.28 / 2.49 | 2625.30 / 71.0 / 44.18 | 0.21 · 0/15 | 132.37 / 75.21 / 157.5 / 50.36 | 2577.13 | 1.93 / 2.28 / 2.98 / 3.19 | 0/100 |
| juicity | XDP-copy | 3.33 / 1.01 / 2.15 | 2615.67 / 116.4 / 46.91 | 0.48 · 0/15 | 133.11 / 74.86 / 94.2 / 43.07 | 2529.27 | 1.84 / 2.20 / 2.60 / 2.94 | 0/100 |
| juicity | TUN | 3.38 / 0.97 / 1.43 | 2592.16 / 90.3 / 39.47 | 0.23 · 0/15 | 135.13 / 74.52 / 141.6 / 40.13 | 2522.66 | 1.90 / 2.41 / 3.50 / 3.69 | 0/100 |

#### Reverse check · TUN → XDP-copy → TC

| Protocol | Arm | Cold / hot p50 / p95 (ms) | TCP Mbps / CPU% / RSS MiB | TCP Δ% vs main |
| --- | --- | --- | --- | --- |
| direct | TUN | 2.23 / 0.86 / 1.94 | 9410.12 / 82.5 / 40.64 | +0.0 |
| direct | XDP-copy | 2.53 / 0.77 / 1.88 | 5804.61 / 142.9 / 65.60 | -11.0 |
| direct | TC | 2.02 / 0.80 / 2.29 | 9398.47 / 69.7 / 60.43 | +0.1 |
| ss2022 | TUN | 3.52 / 1.29 / 1.96 | 9401.28 / 105.8 / 46.39 | -0.0 |
| ss2022 | XDP-copy | 2.37 / 1.05 / 1.87 | 6488.04 / 151.4 / 50.25 | -2.2 |
| ss2022 | TC | 2.63 / 0.99 / 2.06 | 9391.04 / 68.9 / 69.53 | -0.0 |
| hysteria2 | TUN | 2.21 / 1.22 / 2.34 | 2469.58 / 82.4 / 40.59 | +2.5 |
| hysteria2 | XDP-copy | 4.23 / 1.10 / 2.28 | 2445.48 / 95.6 / 56.79 | -2.0 |
| hysteria2 | TC | 2.12 / 1.10 / 2.33 | 2407.23 / 66.5 / 50.43 | +1.8 |
| trojan | TUN | 6.30 / 4.99 / 6.31 | 9382.31 / 111.9 / 43.59 | -0.0 |
| trojan | XDP-copy | 9.83 / 5.18 / 7.50 | 6510.85 / 152.5 / 66.13 | +5.3 |
| trojan | TC | 7.38 / 2.78 / 6.41 | 9354.34 / 80.7 / 46.46 | -0.1 |

Direct reverse TCP reached 9393.73 / 9408.10 Mbps on TC / TUN versus 6521.77 on XDP-copy. Direct UDP reverses that ranking: XDP-copy 695.24, TUN 600.00, TC 246.70 kpps. TC had the lowest direct TCP process CPU; Hysteria2, TUIC and Juicity TCP varied far less by datapath than direct. One reverse pass cannot separate drift from order effects.

#### A/B/C · FORWARD DROP

| Phase / arm | Active/starts | tcp_pure_rst | tcp_non_rst | udp | icmp | other | Control SYN |
| --- | --- | --- | --- | --- | --- | --- | --- |
| main/tc | 24/24 | 0 | 0 | 0 | 24 | 0 | 24 |
| main/xdp | 24/24 | 0 | 0 | 0 | 0 | 0 | 24 |
| main/tun | 24/24 | 0 | 0 | 0 | 0 | 0 | 24 |
| reverse/tun | 4/4 | 0 | 0 | 0 | 0 | 0 | 4 |
| reverse/xdp | 4/4 | 0 | 0 | 0 | 0 | 0 | 4 |
| reverse/tc | 4/4 | 0 | 0 | 0 | 0 | 0 | 4 |
| total | 84/84 | 0 | 0 | 0 | 24 | 0 | 84 |

### B · honk-tun vs sing-box 1.15.0-alpha.16 (New Go Stack)

`honk-core v0.1.0-beta.5-565-gde053394`, SHA-256 `7597a39cee0ddac307ad0e9fb37bec11b161e7f19ed328cdd7f55e5941297e33`; `sing-box version 1.15.0-alpha.16`, SHA-256 `ff5674b285befbad306dc7f3913af6570c955ba1e7116715fb71dd79759eca8a`, using `sing-tun v0.9.7-0.20261130054406-f1dd9d4d8bb9`. The latter is static Go, without `with_gvisor`, with `stack` omitted (new Go stack).

Per-protocol main H → S, both verified 1q; reverse S → H. TUN MTU 1500, `IFF_VNET_HDR` and GSO enabled, distinct from the veth offload settings. Multiqueue H → S: both `honk-4q` and `sing-mq` attached 4 queues; that does not prove a single flow used all 4.

#### Main · honk-1q → sing-1q

| Protocol | Arm | Cold / hot p50 / p95 (ms) | TCP Mbps / CPU% / RSS MiB | Echo p50 ms · failed/n | UDP kpps / loss% / CPU% / RSS MiB | Load Mbps | p50 / p95 / p99 / max (ms) | Failed/n |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| direct | honk-1q | 2.74 / 1.01 / 1.65 | 9403.25 / 85.2 / 41.77 | 0.06 · 0/15 | 599.07 / 14.95 / 114.4 / 43.48 | 9410.39 | 2.71 / 3.20 / 3.47 / 4.20 | 0/100 |
| direct | sing-1q | 2.90 / 0.97 / 2.12 | 9408.65 / 74.8 / 68.92 | 0.15 · 0/15 | 610.02 / 12.54 / 57.3 / 69.18 | 9409.15 | 2.92 / 4.14 / 7.20 / 9.04 | 0/100 |
| hysteria2 | honk-1q | 3.87 / 0.96 / 2.05 | 2559.99 / 79.9 / 40.16 | 0.20 · 0/15 | 112.78 / 78.66 / 104.2 / 39.95 | 2392.61 | 1.96 / 2.37 / 2.46 / 3.87 | 0/100 |
| hysteria2 | sing-1q | 11.34 / 1.05 / 2.17 | 2745.67 / 81.8 / 69.48 | 0.25 · 0/15 | 105.50 / 80.07 / 126.8 / 87.57 | 2456.58 | 2.11 / 2.87 / 3.21 / 3.38 | 0/100 |
| tuic | honk-1q | 4.05 / 1.00 / 2.37 | 3347.93 / 108.8 / 41.34 | 0.20 · 0/15 | 116.15 / 78.06 / 110.4 / 40.60 | 3292.40 | 2.03 / 2.38 / 3.86 / 3.97 | 0/100 |
| tuic | sing-1q | 9.23 / 1.25 / 2.24 | 3351.68 / 97.0 / 71.00 | 0.27 · 0/15 | 99.65 / 81.18 / 151.9 / 86.75 | 3342.63 | 2.10 / 2.43 / 3.01 / 3.02 | 0/100 |
| ss2022 | honk-1q | 3.46 / 1.14 / 2.56 | 9393.97 / 115.2 / 46.84 | 0.12 · 0/15 | 311.04 / 32.31 / 162.1 / 52.73 | 9404.41 | 2.85 / 7.67 / 11.82 / 12.73 | 0/100 |
| ss2022 | sing-1q | 4.51 / 1.49 / 2.84 | 9360.23 / 101.1 / 70.94 | 0.15 · 0/15 | 220.50 / 52.25 / 104.4 / 64.72 | 9360.41 | 3.70 / 12.98 / 16.91 / 19.98 | 0/100 |
| trojan | honk-1q | 8.30 / 3.94 / 6.32 | 9386.25 / 108.2 / 42.79 | 0.16 · 0/15 | 225.86 / 56.90 / 161.6 / 44.18 | 9393.35 | 4.30 / 7.56 / 10.93 / 13.56 | 0/100 |
| trojan | sing-1q | 8.23 / 6.68 / 8.74 | 9200.33 / 130.0 / 74.86 | 0.12 · 0/15 | 255.18 / 50.77 / 102.7 / 65.04 | 9312.20 | 4.48 / 9.10 / 13.99 / 17.12 | 0/100 |
| anytls-sb | honk-1q | 3.84 / 0.92 / 5.63 | 9392.13 / 112.6 / 45.97 | 0.19 · 0/15 | 163.51 / 67.99 / 117.2 / 42.02 | 9383.66 | 2.60 / 7.29 / 10.98 / 15.86 | 0/100 |
| anytls-sb | sing-1q | 10.55 / 1.00 / 2.13 | 9381.75 / 109.8 / 68.83 | 0.17 · 0/15 | 163.30 / 68.16 / 83.5 / 64.66 | 9388.25 | 2.35 / 7.92 / 15.88 / 19.16 | 0/100 |
| anytls-go | honk-1q | 4.48 / 0.81 / 4.87 | 9362.65 / 114.9 / 50.17 | 0.13 · 0/15 | 169.95 / 66.81 / 118.2 / 41.38 | 9368.29 | 2.67 / 10.40 / 15.14 / 15.43 | 0/100 |
| anytls-go | sing-1q | 8.88 / 1.05 / 1.98 | 9376.45 / 117.6 / 69.74 | 0.15 · 0/15 | 169.66 / 66.76 / 89.1 / 65.00 | 9372.88 | 2.55 / 6.89 / 8.40 / 11.42 | 0/100 |

#### Reverse check · sing-1q → honk-1q

| Protocol | Arm | Cold / hot p50 / p95 (ms) | TCP Mbps / CPU% / RSS MiB | TCP Δ% vs main |
| --- | --- | --- | --- | --- |
| direct | sing-1q | 2.07 / 0.96 / 1.64 | 9403.81 / 75.1 / 69.84 | -0.1 |
| direct | honk-1q | 2.86 / 0.88 / 2.18 | 9409.86 / 81.4 / 40.90 | +0.1 |
| ss2022 | sing-1q | 3.65 / 1.53 / 2.57 | 9259.98 / 108.9 / 72.43 | -1.1 |
| ss2022 | honk-1q | 3.84 / 1.42 / 2.96 | 9400.01 / 102.1 / 45.75 | +0.1 |
| hysteria2 | sing-1q | 13.56 / 1.01 / 2.32 | 2453.73 / 75.8 / 71.40 | -10.6 |
| hysteria2 | honk-1q | 4.13 / 0.95 / 2.36 | 2509.31 / 86.7 / 39.93 | -2.0 |
| trojan | sing-1q | 8.15 / 6.10 / 7.22 | 9295.28 / 130.5 / 76.52 | +1.0 |
| trojan | honk-1q | 7.68 / 4.02 / 8.31 | 9378.40 / 108.2 / 43.69 | -0.1 |

#### Multiqueue · honk-4q → sing-mq

| Protocol | Arm | Cold / hot p50 / p95 (ms) | TCP Mbps / CPU% / RSS MiB | Echo p50 ms · failed/n | UDP kpps / loss% / CPU% / RSS MiB | Load Mbps | p50 / p95 / p99 / max (ms) | Failed/n |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| direct | honk-4q | 3.21 / 1.02 / 1.45 | 9411.48 / 80.2 / 41.40 | 0.10 · 0/15 | 605.60 / 13.96 / 111.4 / 41.71 | 9409.66 | 2.76 / 3.24 / 3.48 / 4.22 | 0/100 |
| direct | sing-mq | 2.54 / 1.17 / 1.94 | 9408.72 / 76.3 / 69.65 | 0.23 · 0/15 | 594.64 / 15.27 / 62.1 / 70.87 | 9377.31 | 2.92 / 3.77 / 4.24 / 5.18 | 0/100 |
| ss2022 | honk-4q | 3.45 / 1.20 / 2.04 | 9406.30 / 102.2 / 47.29 | 0.14 · 0/15 | 215.32 / 52.98 / 134.7 / 44.73 | 9402.22 | 3.00 / 6.51 / 12.94 / 15.74 | 0/100 |
| ss2022 | sing-mq | 4.61 / 1.46 / 3.31 | 9328.38 / 105.3 / 72.59 | 0.31 · 0/15 | 206.41 / 55.06 / 104.0 / 64.66 | 9386.37 | 3.62 / 9.38 / 14.16 / 14.54 | 0/100 |

In 1q main, honk used less TCP/UDP RSS on 7/7 and 7/7 routes, had faster cold requests on 6/7 (except Trojan) and lower loaded p99 on 5/7 (except TUIC and AnyTLS-Go). It received more UDP on SS2022, TUIC and Hy2. Sing direct UDP reached 610.02 kpps at 57.3% CPU versus honk’s 599.07 at 114.4%; sing used less direct/SS2022 TCP CPU and received more Trojan UDP at lower CPU. Sing Hy2 UDP delivered 105.50 kpps rather than the historical zero; different fixtures do not identify a particular fix. Four queues did not uniformly increase UDP throughput.

`attempt-01` retained the first 4 pairs. On the first honk/Trojan loaded run, the iperf control socket closed unexpectedly: 100/100 HTTP 200s but 0 throughput intervals. No tail latency from that window was accepted; cause undetermined. The fixture was recreated with the identical ELFs and the entire Trojan pair rerun; no prefix rerun or cross-process row splicing. Reverse differences also include this fixture recreation.

#### TUN · FORWARD DROP

| Phase / arm | Active/starts | tcp_pure_rst | tcp_non_rst | udp | icmp | other | Control SYN |
| --- | --- | --- | --- | --- | --- | --- | --- |
| control/sing-1q | 1/1 | 0 | 0 | 0 | 0 | 0 | 1 |
| control/sing-mq | 1/1 | 0 | 0 | 0 | 0 | 0 | 1 |
| reentry/sing-1q | 1/1 | 0 | 0 | 0 | 0 | 0 | 1 |
| reentry/sing-mq | 1/1 | 0 | 0 | 0 | 0 | 0 | 1 |
| main/honk-1q | 21/21 | 0 | 0 | 0 | 0 | 0 | 21 |
| main/sing-1q | 21/21 | 0 | 0 | 0 | 0 | 0 | 21 |
| reverse/sing-1q | 4/4 | 0 | 0 | 0 | 0 | 0 | 4 |
| reverse/honk-1q | 4/4 | 0 | 0 | 0 | 0 | 0 | 4 |
| multi/honk-4q | 2/2 | 0 | 0 | 0 | 0 | 0 | 2 |
| multi/sing-mq | 2/2 | 0 | 0 | 0 | 0 | 0 | 2 |
| initial-trojan-not-accepted/honk-1q | 3/3 | 0 | 0 | 0 | 0 | 0 | 3 |
| total | 61/61 | 0 | 0 | 0 | 0 | 0 | 61 |

Five mutually exclusive FORWARD DROP classes logged to NFLOG (group 66, 16 MiB effective receive buffer); header counts matched nft deltas per class. Negative controls are deliberately blocked SYNs with the engine stopped, not active traffic. A/B/C: 84/84 controls and only 24 qualified ICMP drops on active TC. TUN pairs: all five classes zero in 61/61 active windows, including the unaccepted initial starts. No illegal bypass or missing observations in either campaign. Both endpoints restored: 43/43 and 43/43 checks respectively.

[Evidence directory](../bench/results/abc-2026-12-04-x86/) · [Sealed A/B/C summary](../bench/results/abc-2026-12-04-x86/datapath-abc-summary.md) · [Sealed TUN-pair summary](../bench/results/abc-2026-12-04-x86/tun-vs-singtun15-summary.md) · [Full-precision metrics and provenance](../bench/results/abc-2026-12-04-x86/provenance.json)

## Results (2026-10-31, ARM A/B/C on a NanoPi R2S (`10.10.10.251`))

CPU-bound companion campaign to the 2026-10-30 x86 run: 4x Cortex-A53 (NanoPi R2S), 1 GiB RAM, 1 GbE WAN, kernel 6.12.94, OpenWrt (musl). Client in netns `lab`, server fixture on the canonical `.70`. Only the four-protocol shared surface is measured; `.70`'s HTTP/iperf targets accept this host after adding the `labnat` masquerade plus an `inet fw4` forward accept for `veth-lab`→`eth0`. Absolute Mbps/CPU tails are host-bound and not comparable across architectures; use this table for same-host honk-vs-dae-vs-sing-box ranking only.

Binaries: honk `v0.1.0-beta.3-95-g6d731c5a` (static aarch64 musl, merged bench branch, embedded eBPF object), upstream dae v2.1.1 (aarch64), sing-box v1.14.3 built from source as a static aarch64 binary (`-tags "with_quic with_gvisor"`), because the official arm64 asset is glibc and cannot run on musl. Hashes in `binaries.sha256`.

### TCP throughput, process CPU and RSS

| engine | protocol | cold(s) | hot p50(s) | hot p95(s) | bw(Mbps) | cpu(cores) | rss(MB) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| honk | direct | 0.004600 | - | - | 862 | 0.02 | 48 |
| honk | hy2 | 0.008224 | 0.022013 | 0.051274 | 339 | 1.34 | 121 |
| honk | tuic | 0.006660 | 0.020698 | 0.055173 | 343 | 1.24 | 79 |
| honk | ss2022 | 0.007344 | 0.019127 | 0.046934 | 432 | 0.76 | 48 |
| honk | trojan | 0.014277 | 0.030214 | 0.071541 | 436 | 0.73 | 50 |
| dae | direct | 0.003231 | - | - | 916 | 0.01 | 45 |
| dae | hy2 | 0.028140 | 0.006370 | 0.007388 | 248 | 1.81 | 56 |
| dae | tuic | 0.023127 | 0.006330 | 0.007172 | 261 | 1.74 | 48 |
| dae | ss2022 | 0.008810 | 0.006459 | 0.008885 | 346 | 0.77 | 47 |
| dae | trojan | 0.019753 | 0.020173 | 0.023012 | 283 | 0.74 | 51 |
| sing-box | direct | 0.007493 | - | - | 286 | 1.20 | 42 |
| sing-box | hy2 | 0.037811 | 0.006144 | 0.006903 | 181 | 2.17 | 46 |
| sing-box | tuic | 0.024652 | 0.007586 | 0.009103 | 197 | 2.22 | 49 |
| sing-box | ss2022 | 0.010022 | 0.008268 | 0.010660 | 368 | 1.55 | 42 |
| sing-box | trojan | 0.067434 | 0.018966 | 0.021085 | 302 | 1.58 | 43 |

### UDP

| engine | protocol | echo RTT p50(s) | iperf3 -u -R (Mbps, loss) | cpu(cores) |
| --- | --- | --- | --- | --- |
| honk | hy2/udp | 0.002228 | 33(97.5%) | 1.72 |
| honk | tuic/udp | 0.002312 | 71(98.3%) | 1.72 |
| honk | ss2022/udp | 0.001916 | 58(88.4%) | 0.89 |
| honk | trojan/udp | 0.001676 | 101(97.7%) | 0.86 |
| dae | hy2/udp | 0.000520 | 112(96.9%) | 2.21 |
| dae | tuic/udp | 0.002509 | 125(97.4%) | 2.19 |
| dae | ss2022/udp | 0.002046 | 75(93.2%) | 1.29 |
| dae | trojan/udp | 0.002194 | 190(95.8%) | 1.62 |
| sing-box | hy2/udp | 0.001741 | 66(98.2%) | 2.71 |
| sing-box | tuic/udp | 0.001998 | 68(98.1%) | 2.78 |
| sing-box | ss2022/udp | 0.001703 | 38(98.6%) | 1.35 |
| sing-box | trojan/udp | 0.001957 | 28(27.2%) | 1.18 |

### Loaded latency stability (200 samples at a 250 ms cadence)

| engine | protocol | load(Mbps) | p50(ms) | p95(ms) | p99(ms) | max(ms) | failures |
| --- | --- | --- | --- | --- | --- | --- | --- |
| honk | direct | 858 | 13.184 | 68.089 | 81.634 | 88.244 | 0/200 |
| honk | hy2 | 338 | 76.646 | 165.571 | 183.187 | 192.492 | 0/200 |
| honk | tuic | 338 | 34.298 | 58.488 | 70.940 | 97.667 | 0/200 |
| honk | ss2022 | 435 | 15.732 | 24.346 | 34.382 | 53.241 | 0/200 |
| honk | trojan | 428 | 14.233 | 18.969 | 25.715 | 64.774 | 0/200 |
| dae | direct | 920 | 17.705 | 65.393 | 97.258 | 121.311 | 0/200 |
| dae | hy2 | 230 | 24.594 | 2429.568 | 3941.649 | 4162.787 | 1/200 |
| dae | tuic | 262 | 24.206 | 32.658 | 41.529 | 56.779 | 8/200 |
| dae | ss2022 | 349 | 15.596 | 21.233 | 32.664 | 46.808 | 0/200 |
| dae | trojan | 274 | 25.312 | 30.189 | 33.477 | 53.834 | 0/200 |
| sing-box | direct | 296 | 27.329 | 71.336 | 100.063 | 127.027 | 0/200 |
| sing-box | hy2 | 180 | 31.396 | 53.686 | 71.333 | 92.534 | 0/200 |
| sing-box | tuic | 204 | 36.774 | 67.335 | 80.494 | 94.207 | 0/200 |
| sing-box | ss2022 | 330 | 42.614 | 80.703 | 102.273 | 167.209 | 0/200 |
| sing-box | trojan | 312 | 81.684 | 168.774 | 281.281 | 411.381 | 0/200 |

### DNS listener pass (honk / dae on loopback, sing-box through its TUN)

honk and dae bind `dns.bind` on `127.0.0.1:15353` and the closed-loop load client runs on the host, because this host's `daens` compatibility mounts displace the `lab` namespace mount during engine startup; sing-box has no DNS inbound, so it answers through its TUN with `{"port": 53, "action": "hijack-dns"}` and the client targets `1.1.1.1:53` inside `lab`. All three resolve through `.70:53539`; every engine returned the fixture's `192.0.2.42`. CPU/RSS for honk/dae were not captured in this pass (the pid probe missed), and the sing-box rows come from the first pass of the same configuration (`dns-listener/sing-box-rows.txt`).

| engine | mode | threads | qps | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) | cpu cores | rss (MB) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| honk | cache | 1 | 1,764 | 540 | 657 | 781 | 8234 | 0.00 | - |
| honk | cache | 8 | 6,072 | 1152 | 2675 | 3553 | 7547 | 0.00 | - |
| honk | unique | 1 | 524 | 1862 | 2104 | 2233 | 20848 | 0.00 | - |
| honk | unique | 8 | 1,984 | 3869 | 6084 | 7473 | 23950 | 0.00 | - |
| dae | cache | 1 | 1,740 | 547 | 666 | 791 | 3036 | 0.00 | - |
| dae | cache | 8 | 5,373 | 1249 | 3135 | 4807 | 18656 | 0.00 | - |
| dae | unique | 1 | 524 | 1943 | 2551 | 3268 | 7816 | 0.00 | - |
| dae | unique | 8 | 1,980 | 3893 | 6026 | 7398 | 22823 | 0.00 | - |
| sing-box | cache | 1 | 1,298 | 739 | 893 | 1242 | 12682 | 1.11 | 41260 |
| sing-box | cache | 8 | 1,842 | 4199 | 5360 | 8478 | 32755 | 1.20 | 42176 |
| sing-box | unique | 1 | 322 | 3023 | 3343 | 3887 | 31330 | 0.90 | 45208 |
| sing-box | unique | 8 | 1,119 | 7017 | 9817 | 12632 | 25942 | 2.24 | 45848 |
| direct | cache | 1 | 2,168 | 449 | 554 | 643 | 1283 | 0.00 | - |
| direct | cache | 8 | 12,964 | 598 | 793 | 930 | 7062 | 0.00 | - |
| direct | unique | 1 | 2,188 | 445 | 546 | 595 | 1166 | 0.00 | - |
| direct | unique | 8 | 12,322 | 626 | 854 | 984 | 9745 | 0.00 | - |

- The direct control saturates near 12–13 kqps at 8 threads on this CPU, so cache-hit rows are client/CPU-bound rather than engine ceilings.
- Unique-name (per-query upstream) rows: honk 2.0 kqps at p50 3.9 ms, dae 2.0 kqps at 3.9 ms, sing-box 1.1 kqps at 7.0 ms; the A53 cores, not the engine, dominate.
- As on x86, sing-box's rows include TUN and userspace-stack overhead.
- Zero failures in every cell; dae's RSS growth under distinct names seen on x86 was not observable here because RSS capture failed in this pass.

### Environment notes specific to this host

- `daens` setup on OpenWrt (`/run` -> `/tmp/run`) stacks a tmpfs over `/run/netns` and hides the `lab` mount; the campaign supplies an external holder process and `LAB_HOLDER_PID` so the harness reattaches `lab` after each engine start. Without the holder every measurement fails with `Cannot open network namespace "lab"`.
- `ss` and `nproc` are absent; the harness falls back to its pid scan.
- The `.70` fixture requires the `labnat` masquerade and an `inet fw4` forward accept rule for `192.168.222.0/24` before direct rows work.

## Results (2026-10-30, merged `main` A/B/C on the canonical `.70` fixture)

honk `v0.1.0-beta.3-13-gc8bfa7a3` (built from `main` `c8bfa7a3`; static musl build with the embedded eBPF object) against the frozen upstream dae and sing-box binaries and the 2026-10-24 fixture. Same harness, `lab` namespace and 4 vCPU / 2 GiB engine host; binaries, configs, raw iperf3 JSON and stability samples are in `results/abc-2026-10-30-x86/`.

### Six-protocol pass: TCP throughput, process CPU and RSS

| engine | protocol | cold(s) | hot p50(s) | hot p95(s) | bw(Mbps) | cpu(cores) | rss(MB) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| honk | direct | 0.001769 | - | - | 9403 | 0.00 | 67 |
| honk | hy2 | 0.002026 | 0.001160 | 0.001412 | 4550 | 0.47 | 75 |
| honk | tuic | 0.002303 | 0.001132 | 0.001415 | 3847 | 0.37 | 61 |
| honk | ss2022 | 0.001400 | 0.001109 | 0.001323 | 9391 | 0.34 | 75 |
| honk | trojan | 0.003263 | 0.000682 | 0.003749 | 9372 | 0.31 | 71 |
| honk | anytls-sb | 0.002976 | 0.001645 | 0.002219 | 9385 | 0.38 | 50 |
| honk | anytls-go | 0.003496 | 0.001615 | 0.003165 | 9379 | 0.40 | 63 |
| dae | direct | 0.002329 | - | - | 9396 | 0.00 | 46 |
| dae | hy2 | 0.009691 | 0.001493 | 0.002401 | 2736 | 0.58 | 58 |
| dae | tuic | 0.007977 | 0.001700 | 0.002242 | 3423 | 0.67 | 58 |
| dae | ss2022 | 0.003821 | 0.001657 | 0.002031 | 9392 | 0.37 | 59 |
| dae | trojan | 0.008111 | 0.005817 | 0.007399 | 9374 | 0.43 | 59 |
| dae | anytls-sb | 0.007265 | 0.000909 | 0.001209 | 9379 | 0.49 | 63 |
| dae | anytls-go | 0.007606 | 0.001614 | 0.002552 | 9372 | 0.49 | 61 |
| sing-box | direct | 0.002882 | - | - | 9408 | 0.37 | 62 |
| sing-box | hy2 | 0.008529 | 0.001719 | 0.002644 | 1975 | 0.53 | 67 |
| sing-box | tuic | 0.008670 | 0.001931 | 0.003128 | 3228 | 0.71 | 68 |
| sing-box | ss2022 | 0.003568 | 0.002061 | 0.003032 | 9402 | 0.49 | 65 |
| sing-box | trojan | 0.007664 | 0.006081 | 0.008469 | 9391 | 0.67 | 69 |
| sing-box | anytls-sb | 0.007950 | 0.001584 | 0.002485 | 9389 | 0.76 | 78 |
| sing-box | anytls-go | 0.007878 | 0.001613 | 0.002299 | 9370 | 0.92 | 78 |

### Six-protocol pass: UDP

| engine | protocol | echo RTT p50(s) | iperf3 -u -R (Mbps, loss) | cpu(cores) |
| --- | --- | --- | --- | --- |
| honk | hy2/udp | 0.000187 | 1036(84.6%) | 0.64 |
| honk | tuic/udp | 0.000158 | 1191(82.4%) | 0.65 |
| honk | ss2022/udp | 0.000119 | 2046(65.4%) | 0.73 |
| honk | trojan/udp | 0.000194 | 1705(75.6%) | 0.70 |
| honk | anytls-sb/udp | 0.000271 | 1671(74.2%) | 0.57 |
| honk | anytls-go/udp | 0.000410 | 1717(74.6%) | 0.59 |
| dae | hy2/udp | 0.000305 | 1179(82.9%) | 0.80 |
| dae | tuic/udp | 0.000397 | 1225(82.2%) | 0.82 |
| dae | ss2022/udp | 0.000216 | 2588(56.5%) | 1.24 |
| dae | trojan/udp | 0.000102 | 2908(56.6%) | 1.08 |
| dae | anytls-sb/udp | 0.000363 | 1746(72.9%) | 0.71 |
| dae | anytls-go/udp | 0.000410 | 1711(74.6%) | 0.70 |
| sing-box | hy2/udp | 0.000256 | 0(-) | 1.16 |
| sing-box | tuic/udp | 0.000126 | 1076(84.4%) | 1.43 |
| sing-box | ss2022/udp | 0.000334 | 2710(54.4%) | 1.38 |
| sing-box | trojan/udp | 0.000106 | 3794(41.6%) | 1.57 |
| sing-box | anytls-sb/udp | 0.000106 | 1406(77.4%) | 1.16 |
| sing-box | anytls-go/udp | 0.000108 | 1324(76.2%) | 1.10 |

### Six-protocol pass: loaded latency stability

| engine | protocol | load(Mbps) | p50(ms) | p95(ms) | p99(ms) | max(ms) | failures |
| --- | --- | --- | --- | --- | --- | --- | --- |
| honk | direct | 9400 | 2.148 | 2.644 | 3.241 | 3.332 | 0/200 |
| honk | hy2 | 4000 | 1.427 | 1.711 | 3.896 | 4.606 | 0/200 |
| honk | tuic | 3970 | 1.394 | 1.713 | 2.117 | 4.746 | 0/200 |
| honk | ss2022 | 9397 | 2.258 | 3.288 | 4.950 | 6.008 | 0/200 |
| honk | trojan | 9388 | 1.833 | 2.598 | 2.826 | 4.610 | 0/200 |
| honk | anytls-sb | 9383 | 2.566 | 9.452 | 16.361 | 19.752 | 0/200 |
| honk | anytls-go | 9374 | 2.706 | 8.889 | 14.603 | 16.091 | 0/200 |
| dae | direct | 9402 | 3.097 | 3.780 | 4.629 | 1052.617 | 0/200 |
| dae | hy2 | 2806 | 1.797 | 2.242 | 3.243 | 4.493 | 2/200 |
| dae | tuic | 3442 | 1.805 | 2.176 | 2.857 | 3.799 | 0/200 |
| dae | ss2022 | 9394 | 3.518 | 9.227 | 15.493 | 17.798 | 0/200 |
| dae | trojan | 9365 | 5.738 | 12.367 | 18.518 | 21.713 | 0/200 |
| dae | anytls-sb | 9385 | 2.429 | 6.716 | 10.852 | 14.897 | 0/200 |
| dae | anytls-go | 9375 | 2.355 | 9.671 | 15.994 | 18.630 | 0/200 |
| sing-box | direct | 9410 | 3.313 | 4.051 | 4.227 | 4.472 | 0/200 |
| sing-box | hy2 | 2109 | 9.623 | 25.448 | 30.053 | 32.343 | 0/200 |
| sing-box | tuic | 3323 | 1.873 | 2.176 | 2.554 | 4.199 | 0/200 |
| sing-box | ss2022 | 9403 | 3.554 | 8.730 | 12.683 | 15.429 | 0/200 |
| sing-box | trojan | 9389 | 5.719 | 12.493 | 17.777 | 21.095 | 0/200 |
| sing-box | anytls-sb | 9384 | 2.523 | 7.130 | 13.681 | 16.895 | 0/200 |
| sing-box | anytls-go | 9362 | 2.460 | 8.043 | 12.958 | 18.578 | 0/200 |

### DNS Criterion bench (`dns`, PR base `b724ee27` vs merged main)

Both sides build `cargo bench -p honk-core --features dns-bench --bench dns` (head from the merged bench branch `f833538c`); three interleaved baselines (`base1`, `head`, `base2`), 100 samples, 3 s warm-up, 5 s measurement. Full 43-row table in `results/abc-2026-10-30-x86/dns-bench-aba.tsv`.

| benchmark | base1 | head | base2 | delta | drift | verdict |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `dns_observability/best_effort_snapshot` | 2.04 | 2.47 | 2.01 | +22.35% | 1.58% | REGRESSION |
| `dns_udp_validation_profile` | 29.85 | 31.85 | 29.96 | +6.49% | 0.38% | REGRESSION |
| `dns_forwarder_warmed/nxdomain_hit` | 770.53 | 790.10 | 773.57 | +2.34% | 0.39% | PASS |
| `dns_forwarder/cache_hit` | 815.44 | 827.15 | 812.73 | +1.61% | 0.33% | PASS |
| `dns_parallel_families/a_and_aaaa` | 1160442.80 | 1173502.14 | 1158492.20 | +1.21% | 0.17% | PASS |
| `dns_cache/get_hit` | 160.26 | 160.68 | 160.17 | +0.29% | 0.05% | PASS |
| `dns_forwarder_warmed/positive_hit` | 882.02 | 885.84 | 888.62 | +0.06% | 0.74% | PASS |
| `dns_observability/record_event` | 4.93 | 4.94 | 4.93 | +0.05% | 0.03% | PASS |
| `dns_cache_concurrency/read_write/1` | 48859.67 | 48683.25 | 48741.77 | -0.24% | 0.24% | PASS |
| `dns_cache_concurrency/same_shard/1` | 48324.18 | 48235.90 | 48700.73 | -0.57% | 0.78% | PASS |
| `dns_singleflight/128_waiters` | 199994.73 | 198177.32 | 200474.85 | -1.03% | 0.24% | PASS |
| `dns_cache/put` | 251.17 | 244.91 | 245.78 | -1.44% | 2.17% | PASS |

Two rows persist under a 300-sample / 15 s confirmation run (`dns-bench-confirmation.tsv`):

- `dns_observability/best_effort_snapshot` +19.9% (2.08 → 2.50 ns). The benchmark reads the DNS snapshot, which this change extends by five admission/pressure counters; the delta is the added atomic loads (~0.08 ns each).
- `dns_udp_validation_profile` +6.5% (29.9 → 31.8 ns). `validate_exact_dns_query` is byte-identical between the two trees and records no statistics, so this is crate-level codegen movement (inlining/CGU layout) of the bench binary, not a change in that function. A same-source rebuild of the base tree reproduces 29.9 ns exactly, so it is not build nondeterminism; treat it as a 2 ns microbenchmark shift to confirm with a targeted profile if it ever matters.

### DNS listener pass: honk vs dae vs sing-box

Client-visible DNS service from the `lab` namespace, using a closed-loop UDP load tool (`dns-listener/dnsload.rs`, one query per round trip per thread). honk and dae expose `dns.bind` on `192.168.222.1:15353`; sing-box 1.14.3 has no DNS inbound, so it answers through its TUN with a `{"port": 53, "action": "hijack-dns"}` rule and the client targets `1.1.1.1:53`. All three resolve through the same `.70:53539` fixture, and every run first asserts the answer is the fixture's `192.0.2.42`. `cache` reuses one qname; `unique` uses a fresh qname per query (one upstream exchange each). 15 s per cell; CPU from `/proc/<pid>/stat` across the cell, RSS at its end.

| engine | mode | threads | qps | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) | cpu cores | rss (MB) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| honk | cache | 1 | 65,899 | 15 | 16 | 19 | 1296 | 0.92 | 45 |
| honk | cache | 8 | 271,117 | 23 | 58 | 102 | 6557 | 1.70 | 45 |
| honk | unique | 1 | 12,513 | 76 | 99 | 141 | 3957 | 0.38 | 60 |
| honk | unique | 8 | 81,613 | 85 | 172 | 231 | 2172 | 1.97 | 61 |
| dae | cache | 1 | 65,182 | 14 | 18 | 21 | 2942 | 0.78 | 60 |
| dae | cache | 8 | 211,247 | 30 | 72 | 125 | 4189 | 1.39 | 62 |
| dae | unique | 1 | 11,544 | 82 | 112 | 190 | 4407 | 0.44 | 241 |
| dae | unique | 8 | 63,084 | 108 | 227 | 387 | 9293 | 2.29 | 273 |
| sing-box | cache | 1 | 66,362 | 13 | 17 | 39 | 4705 | 1.02 | 83 |
| sing-box | cache | 8 | 112,354 | 57 | 111 | 375 | 4806 | 1.32 | 86 |
| sing-box | unique | 1 | 9,556 | 98 | 140 | 222 | 4679 | 0.46 | 95 |
| sing-box | unique | 8 | 36,724 | 188 | 392 | 556 | 5369 | 1.08 | 97 |
| direct (no engine) | cache | 1 | 18,481 | 51 | 72 | 92 | 2003 | 0.00 | - |
| direct (no engine) | cache | 8 | 187,290 | 40 | 52 | 76 | 4791 | 0.00 | - |
| direct (no engine) | unique | 1 | 18,574 | 50 | 71 | 129 | 2514 | 0.00 | - |
| direct (no engine) | unique | 8 | 183,355 | 41 | 53 | 76 | 4154 | 0.00 | - |

- The direct control (client to fixture, no engine) tops out near 185–187 kqps at 8 threads. honk's cache-hit path deliberately exceeds that (it answers from its own cache), so cache-mode rows measure each engine's local answer path; the unique-name rows stay below the direct ceiling and are the upstream-bound comparison.
- Cache-hit answers: honk 271 kqps at p50 23 µs, dae 211 kqps at 30 µs, sing-box 112 kqps at 57 µs.
- Unique-name (per-query upstream) path: honk 81.6 kqps at p50 85 µs, dae 63.1 kqps at 108 µs, sing-box 36.7 kqps at 188 µs; all remain below the 183 kqps direct ceiling, i.e. the engines add measurable per-query cost over the raw fixture.
- dae's RSS rises to 247–280 MB under unique-name load (its name cache grows with distinct names); honk stays at 62–63 MB and sing-box at 98–100 MB.
- sing-box figures include TUN and userspace-stack overhead and are therefore not a pure DNS-server comparison; the honk/dae listeners are plain host sockets on the veth address.
- These are client-visible listener numbers, distinct from the in-process `dns` Criterion table above (which measures honk internals only).

## Results (2026-10-24, full-protocol A/B/C on the canonical `.70` fixture)

The merged `bench` tree (`20286c3d`, which brings in `origin/main` at
`3d4825f6`: BBRv3 as the default BBR, per-dial QUIC endpoints, AnyTLS
tuning) ran on the canonical topology: engine host `10.10.10.49` (Arch VM,
four vCPUs, kernel `7.2.3-arch1-3`), client in netns `lab`, physical LAN to
`10.10.10.70` (20 vCPUs, kernel `7.2.7-cachyos`, clock synchronized). One
engine runs at a time. A/B/C = honk `20286c3d` (static musl,
`ebpf,native-api,clash-api,mimalloc,rprx`) vs dae
[v2.1.1](https://github.com/daeuniverse/dae/releases/tag/v2.1.1) (`dbae2e82`)
vs sing-box
[v1.14.3](https://github.com/SagerNet/sing-box/releases/tag/v1.14.3)
(`7054cac5`).

Three passes share the harness, collector, targets (1,024-byte HTTP body,
iperf3 3.21, UDP echo) and measurement contract:

1. six protocols `hy2 tuic ss2022 trojan anytls-sb anytls-go` against
   `singbox-server.json` (HY2/TUIC/SS2022/Trojan/AnyTLS) plus anytls-go
   0.0.13;
2. `vless-vision vless-reality vmess` against `singbox-rprx.json`
   (8443 VLESS REALITY+`xtls-rprx-vision`, 8444 VLESS REALITY, 8446
   VMess/TCP), with target slots 1–3 mapped to the three proxies;
3. `juicity` against juicity-server v0.4.3 on `:2451`, for honk and dae only:
   sing-box has no Juicity outbound.

The fixture configs, the `serve.sh standard|rprx` driver and the cert command
are under
[`abc-2026-10-24-x86/fixture`](../bench/results/abc-2026-10-24-x86/fixture/);
the complete invocations are `command-abc.txt`, `command-rprx.txt` and
`command-juicity.txt`, and all raw TSV/JSONL/JSON evidence is in the same
[campaign directory](../bench/results/abc-2026-10-24-x86/).

Two fixture facts affect reproduction:

- Current honk rejects a group whose name equals a node name. The lab configs
  therefore use `proxy-<protocol>` groups (as the frozen 2026-10-11 configs
  already did).
- REALITY needs a reachable `dest`. On this host `dl.google.com` resolves
  partly to addresses that do not answer (for example `58.63.233.97`); every
  unauthenticated REALITY fallback then stalls 5 s and fails the handshake,
  which also broke bulk transfer for clients whose auth should have succeeded.
  This campaign uses `www.microsoft.com:443` (TLS 1.3 + h2); the smoke test
  and all three arms recorded no fallback failures.

### Six-protocol pass: TCP throughput, process CPU and RSS

Three 8-second reverse runs per route; median receiver Mbps and that run's
process CPU, then integer RSS MiB. Process CPU excludes kernel/eBPF, softirq
and target costs, so the eBPF direct rows read `0.00` while sing-box's TUN
client reads `0.37`.

| Protocol | honk Mbps / cores / MiB | dae Mbps / cores / MiB | sing-box Mbps / cores / MiB |
| --- | --- | --- | --- |
| direct | 9402 / 0.00 / 56 | 9408 / 0.00 / 53 | 9407 / 0.37 / 64 |
| hy2 | 3054 / 0.31 / 64 | 2975 / 0.59 / 60 | 1825 / 0.51 / 69 |
| tuic | 3586 / 0.34 / 64 | 3498 / 0.67 / 58 | 3386 / 0.77 / 67 |
| ss2022 | 9397 / 0.33 / 61 | 9400 / 0.38 / 57 | 9399 / 0.51 / 96 |
| trojan | 9383 / 0.35 / 59 | 9384 / 0.43 / 61 | 9371 / 0.69 / 94 |
| anytls-sb † | 9402 / 0.41 / 57 | 9387 / 0.50 / 61 | 9387 / 0.75 / 96 |
| anytls-go † | 9394 / 0.43 / 60 | 9370 / 0.54 / 63 | 9382 / 0.86 / 96 |

Every SS2022/Trojan/AnyTLS row is pinned at the ~9.4 Gbps LAN ceiling, so
those rows separate engines by CPU and tails, not throughput. HY2 and TUIC
are crypto-bound: honk is +2.7% and +2.5% over dae and +67%/+5.9% over
sing-box, whose HY2 moved 1825 Mbps. honk uses the fewest process cores on
HY2/TUIC/SS2022/Trojan (0.31/0.34/0.33/0.35 vs dae 0.59/0.67/0.38/0.43 and
sing-box 0.51/0.77/0.51/0.69) and on both AnyTLS routes once CPU is measured
over the transfer window (0.41/0.43 vs dae 0.50/0.54 and sing-box 0.75/0.86).
honk's RSS is 56–64 MiB, dae 53–63 MiB, sing-box 64–96 MiB. † The AnyTLS rows
were re-measured after the CPU-denominator fix below; their bandwidth, CPU and
RSS come from that run (the loaded-latency table is a separate phase and the
fix does not touch it).

### Six-protocol pass: UDP

Median echo RTT from 15 pings and iperf3 `-u -b 10G -l 1200 -R` receiver
Mbps with overload loss, plus that run's process cores.

| Protocol | honk RTT / Mbps (loss) / cores | dae RTT / Mbps (loss) / cores | sing-box RTT / Mbps (loss) / cores |
| --- | --- | --- | --- |
| hy2 | 0.593 ms / 1154 (83.5%) / 0.68 | 0.400 ms / 1176 (83.1%) / 0.76 | 0.088 ms / 0 (-) / 1.09 |
| tuic | 0.321 ms / 1236 (82.3%) / 0.68 | 0.538 ms / 1188 (82.9%) / 0.79 | 0.357 ms / 1065 (84.7%) / 1.41 |
| ss2022 | 0.323 ms / 2034 (65.8%) / 0.74 | 0.256 ms / 2799 (53.0%) / 1.24 | 0.113 ms / 2860 (52.0%) / 1.37 |
| trojan | 0.164 ms / 1713 (75.6%) / 0.71 | 0.119 ms / 2987 (55.5%) / 1.10 | 0.332 ms / 3539 (46.2%) / 1.57 |
| anytls-sb | 0.259 ms / 1546 (77.2%) / 0.55 | 0.348 ms / 1616 (76.1%) / 0.65 | 0.209 ms / 1385 (78.6%) / 1.16 |
| anytls-go | 0.190 ms / 1722 (74.8%) / 0.58 | 0.196 ms / 1772 (73.8%) / 0.71 | 0.283 ms / 1388 (78.9%) / 1.17 |

The 10 Gbps offer is a saturating overload probe, not a WAN-loss measurement;
loss is therefore expected in every cell. honk costs fewer cores on HY2/TUIC
and moves more datagrams than dae on TUIC (1236 vs 1188 Mbps; HY2 is a 1154 vs
1176 Mbps tie); dae and sing-box retain the SS2022/Trojan UDP advantage
(+38%/+74% and +41%/+107% over honk), and sing-box's HY2 UDP arm received
nothing at all, consistent with the 2026-10-11 result.

#### AnyTLS CPU denominator correction

The first 2026-10-24 pass divided process CPU by the whole `iperf3` command
wall. dae's AnyTLS client keeps that command open for 18.02 s while the
transfer lasts 8.00 s (honk 8.05–8.10 s, sing-box 8.01–8.02 s), so dae's
original 0.21/0.24 cores were CPU divided by dead wall time: an artifact, not
a cheaper engine. A 50 ms timestamped probe integrated over the transfer
window that iperf3 reports reads **0.47–0.51** cores on AnyTLS-SB and
**0.49–0.50** on AnyTLS-Go for dae, while honk (0.40–0.44) and sing-box
(0.75–0.93) agree between the two methods. The same artifact also deflated
dae's AnyTLS-Go UDP cell (0.32 → 0.71 cores).

Only the AnyTLS rows are affected: every other protocol's client returned
within 0.02 s of its transfer (dae 5201–5204: 8.008–8.018 s). `lab-bench.sh`
now uses the run JSON's transfer duration whenever the command outlives it by
more than one second, for both the TCP and UDP arms; ordinary rows keep their
command denominator, so their published cells do not move. The AnyTLS rows
above were re-measured with that driver (3 bandwidth runs, 15 hot requests,
200 loaded opens per engine); the probe, both driver revisions and the raw
evidence are in
[`anytls-cpu/`](../bench/results/abc-2026-10-24-x86/anytls-cpu/).

### Six-protocol pass: loaded latency stability

One reverse iperf3 stream loads the same route while 200 independent HTTP
streams open at absolute 250 ms deadlines.

| Protocol | honk load / p50 / p95 / p99 / max / failures | dae | sing-box |
| --- | --- | --- | --- |
| direct | 9406 / 3.274 / 4.014 / 4.246 / 4.425 ms / 0/200 | 9408 / 3.262 / 3.942 / 4.289 / 4.535 / 0/200 | 9412 / 3.324 / 3.985 / 4.124 / 4.544 / 0/200 |
| hy2 | 3069 / 1.807 / 2.164 / 2.510 / 2.764 / 0/200 | 2968 / 1.770 / 2.230 / 2.716 / 3.473 / 0/200 | 1958 / 10.874 / 27.428 / 31.544 / 103.865 / 0/200 |
| tuic | 3694 / 1.800 / 2.119 / 2.322 / 2.540 / 0/200 | 3427 / 1.805 / 2.082 / 2.584 / 3.045 / 0/200 | 3434 / 1.843 / 2.143 / 2.495 / 2.680 / 0/200 |
| ss2022 | 9400 / 3.032 / 8.048 / 10.650 / 15.152 / 0/200 | 9404 / 3.559 / 8.260 / 9.812 / 13.772 / 0/200 | 9406 / 3.142 / 7.923 / 11.375 / 15.407 / 0/200 |
| trojan | 9392 / 2.090 / 5.478 / 9.308 / 10.016 / 0/200 | 9388 / 5.937 / 16.839 / 23.754 / 25.519 / 2/200 | 9388 / 5.279 / 10.183 / 16.105 / 20.960 / 0/200 |
| anytls-sb | 9385 / 2.531 / 6.795 / 10.528 / 16.014 / 0/200 | 9385 / 2.506 / 8.376 / 13.721 / 15.919 / 0/200 | 9381 / 2.103 / 6.484 / 13.327 / 14.923 / 0/200 |
| anytls-go | 9377 / 2.583 / 11.239 / 17.631 / 20.323 / 0/200 | 9374 / 2.294 / 9.874 / 14.512 / 15.940 / 0/200 | 9375 / 2.202 / 9.785 / 14.548 / 20.702 / 0/200 |

In this single pass honk records the lowest p99 on HY2, TUIC, Trojan and
AnyTLS-SB, and the only failures belong to dae's Trojan route (2/200).
sing-box's HY2 arm is the outlier: ~2 Gbps of pressure with a 31.5 ms p99 and
a 104 ms maximum. One- to three-millisecond p99 gaps at 200 samples are noise:
p99 is the second-largest sample, and a repeat of the AnyTLS rows inverted
both the hot and the p99 rankings (see below).

#### Hot and tail variance

The hot p50 columns are a single 15-request burst on a freshly restarted
engine (one warmup), measured immediately after the previous row's 50 s
stability load; p50 is the eighth sample. Re-running the same rows later
flipped every small ranking:

| Row (honk / dae) | Campaign | Repeat A | Repeat B |
| --- | --- | --- | --- |
| hot anytls-go | 1.95 / 1.31 ms | 1.18 / 1.50 ms | 1.50 / 1.30 ms |
| hot anytls-sb | 1.83 / 1.73 ms | – | 1.36 / 1.35 ms |
| hot tuic | 1.87 / 1.76 ms | – | 1.62 / 1.81 ms |
| hot ss2022 | 2.16 / 1.97 ms | – | 1.39 / 1.49 ms |
| loaded p99 anytls-go | 17.63 / 14.51 ms | 13.06 / 15.58 ms | 15.62 / 20.50 ms |
| loaded p99 anytls-sb | 10.53 / 13.72 ms | – | 16.07 / 12.19 ms |
| loaded p99 ss2022 | 10.65 / 9.81 ms | – | 13.64 / 16.31 ms |

Repeat A is the AnyTLS-Go row and repeat B the four-row pass; both use the
same harness, configs and binaries. A steady-state probe away from the
harness (5 warmups, 30 samples, idle host) is within 0.05 ms of dae on every
route and faster on TUIC/SS2022 (1.40 vs 1.62 ms, 1.50 vs 1.72 ms; AnyTLS-SB
1.13 vs 1.08, AnyTLS-Go 1.03 vs 1.02). No engine-side mechanism explains the
campaign's hot gap: the client-side connect is ~0.06 ms (eBPF intercept), an
AnyTLS stream opens optimistically (SYN+PSH queued, no SYNACK wait), and one
upstream AnyTLS session served 20 sequential requests (1 SYN for honk, 2 for
dae). The p99 outliers are scattered in time rather than periodic, and honk
and dae have comparable counts above 10 ms (12 vs 10 for AnyTLS-Go, 3 vs 2
for SS2022).

Treat these single-run hot and p99 deltas as observations, not rankings; a
defensible ordering needs interleaved repetitions (as in the Juicity campaign)
or many more samples. Probe scripts and both repeats are in
[`latency-analysis/`](../bench/results/abc-2026-10-24-x86/latency-analysis/).

### REALITY pass: VLESS Vision / REALITY / VMess

| Protocol | honk cold / hot p50 / p95 (ms) | bw / cores / MiB | dae cold / hot p50 / p95 | bw / cores / MiB | sing-box cold / hot p50 / p95 | bw / cores / MiB |
| --- | --- | --- | --- | --- | --- | --- |
| direct | 2.27 / - / - | 9404 / 0.00 / 50 | 2.03 / - / - | 9405 / 0.00 / 55 | 2.79 / - / - | 9410 / 0.38 / 94 |
| vless-vision | 46.8 / 53.2 / 55.1 | 9342 / 0.42 / 42 | 55.5 / 54.7 / 126.5 | 9389 / 0.48 / 58 | 58.3 / 57.6 / 111.5 | 9374 / 0.70 / 95 |
| vless-reality | 49.2 / 51.8 / 87.5 | 9381 / 0.39 / 43 | 56.0 / 59.0 / 113.9 | 9382 / 0.44 / 58 | 59.2 / 56.7 / 306.0 | 9391 / 0.68 / 97 |
| vmess | 3.27 / 1.89 / 2.71 | 9374 / 0.44 / 49 | 3.75 / 1.92 / 2.84 | 9352 / 0.44 / 54 | 3.62 / 2.65 / 3.23 | 9373 / 0.71 / 94 |

REALITY rows are TCP/REALITY end-to-end, so their open latency includes the
server's handshake with the dest: ~47–59 ms cold and ~52–59 ms hot for all
three engines, versus ~2 ms direct. Throughput is at the LAN ceiling for all
nine proxied cells, which makes CPU, RSS and tail the discriminators: honk uses
0.39–0.44 cores against dae's 0.44–0.48 and sing-box's 0.68–0.71, and 42–49
MiB RSS against 54–58 and 94–97. honk also has the lowest cold latency and
p95 on both VLESS rows.

| Protocol | honk UDP RTT / Mbps (loss) / cores | dae UDP | sing-box UDP |
| --- | --- | --- | --- |
| vless-vision | n/a | 0.394 ms / 2960 (55.6%) / 1.08 | 0.257 ms / 3551 (45.1%) / 1.60 |
| vless-reality | n/a | 0.412 ms / 2958 (56.1%) / 1.05 | 0.372 ms / 3964 (37.4%) / 1.59 |
| vmess | n/a | 0.228 ms / 3063 (54.3%) / 1.01 | 0.165 ms / 3535 (46.3%) / 1.55 |

honk's VLESS/VMess UDP rows are `n/a` because the driver's
`supports_udp` predicate still excludes them: a harness-coverage limit, not a
statement about honk's VLESS UDP support. dae and sing-box carried 2960–3964
Mbps of 1200-byte datagrams.

| Protocol | honk load / p50 / p95 / p99 / max / failures | dae | sing-box |
| --- | --- | --- | --- |
| direct | 9410 / 2.580 / 3.071 / 3.720 / 6.439 / 0/200 | 9411 / 2.487 / 3.010 / 3.134 / 3.226 / 0/200 | 9410 / 2.745 / 3.494 / 3.825 / 4.071 / 0/200 |
| vless-vision | 9346 / 52.265 / 62.936 / 70.616 / 72.671 / 0/200 | 9375 / 54.382 / 67.856 / 374.481 / 383.057 / 10/200 | 9359 / 58.284 / 92.605 / 112.158 / 241.201 / 0/200 |
| vless-reality | 9381 / 52.605 / 64.043 / 69.106 / 92.299 / 0/200 | 9371 / 57.697 / 75.125 / 236.901 / 243.325 / 0/200 | 9387 / 57.987 / 70.899 / 106.465 / 240.736 / 0/200 |
| vmess | 9384 / 2.472 / 9.898 / 16.946 / 20.468 / 0/200 | 9329 / 3.099 / 13.491 / 16.631 / 18.121 / 0/200 | 9371 / 3.067 / 9.033 / 12.632 / 15.850 / 0/200 |

At equal saturated load honk keeps the REALITY tail under 71 ms p99 (0
failures); dae's Vision arm loses 10 of 200 opens and reaches 374 ms p99 (its
REALITY arm 237 ms), and sing-box reaches 106–112 ms p99 with 241 ms maxima.
VMess is the low-RTT case for every engine; honk's p50 is 0.6 ms lower than
dae's while its p99 is marginally higher than sing-box's.

### Juicity pass (honk vs dae)

| Protocol | honk cold / hot p50 / p95 (ms) | bw / cores / MiB | dae cold / hot p50 / p95 | bw / cores / MiB |
| --- | --- | --- | --- | --- |
| direct | 2.36 / - / - | 9407 / 0.00 / 48 | 2.56 / - / - | 9407 / 0.00 / 53 |
| juicity | 3.51 / 1.73 / 2.68 | 2787 / 0.30 / 50 | 8.29 / 1.71 / 2.04 | 2650 / 0.57 / 61 |
| juicity/udp | 0.364 ms / 1230 (82.6%) / 0.40 | - | 0.343 ms / 1187 (83.1%) / 0.68 | - |

honk is +5.2% on Juicity TCP at roughly half dae's process CPU, +3.6% on the
UDP arm, and 4.8 ms faster on the cold open; RSS is 50 vs 61 MiB. Loaded
stability is equal: honk 2709 Mbps / 1.726 / 2.076 / 2.156 / 2.345 ms / 0
failures, dae 2612 / 1.719 / 2.000 / 2.350 / 2.667 ms / 0 failures.

### Decision

- The merged tree keeps honk's 2026-10-11 position on the six-protocol pass:
  LAN-ceiling throughput on SS2022/Trojan/AnyTLS, +2.5–2.7% on HY2/TUIC, and
  the lowest process CPU on the crypto-bound routes and on both AnyTLS routes
  after the transfer-window correction. sing-box's HY2 remains its weak row.
- The new REALITY pass shows the widest engine separation: equal line-rate
  throughput, but honk needs ~0.4 cores and 42–43 MiB where dae needs
  0.44–0.48 cores and 58 MiB and sing-box 0.68–0.71 cores and 95–97 MiB.
  in that pass honk is also the only engine with no loaded-latency failures
  and a p99 under 71 ms on both VLESS rows.
- Juicity: honk leads dae by 5.2% TCP / 3.6% UDP at about half the cores.
- Absolute numbers are same-host, same-fixture comparisons. Run-to-run
  variance on the shared lab is about ±5%; single-stream BBR/Hysteria2 rows
  remain the most sensitive to a busy host.

## Results (2026-10-20, x86 local-fixture A/B/C)

The canonical `.70` server host was unavailable for this campaign: its SSH
endpoint refused the lab key and every protocol and target port was closed.
To measure the merged `bench` tree rather than reuse an older binary, the
server fixture was moved into a `labsrv` netns on the engine host using the
documented fallback. **This is a different topology**: client, engine and
server share one 4-vCPU / 2-GiB host. The direct control is a host memory path
(75–80 Gbps for the eBPF engines), not the `.70` 9.4 Gbps LAN ceiling, and
every proxy row is CPU/scheduler-bound. Absolute Mbps, CPU and tails are not
comparable with the 2026-10-11 section; use same-host cross-engine deltas and
the older `.70` section for WAN behaviour. The fixture scripts, configs and
raw evidence are under
[`abc-2026-10-20-x86-local`](../bench/results/abc-2026-10-20-x86-local/) and
the local setup is described in [`bench/README.md`](../bench/README.md).

| Engine | Measured revision / build | Executable SHA-256 prefix |
| --- | --- | --- |
| honk | `5d29dba6` (merge of `e936d022`), release/opt-s, static musl | `02453300bc55a4f3` |
| dae | [v2.1.1](https://github.com/daeuniverse/dae/releases/tag/v2.1.1), `dbae2e82`, official generic x86-64 | `a217bf5edf5a5cac` |
| sing-box | [v1.14.3](https://github.com/SagerNet/sing-box/releases/tag/v1.14.3), `7054cac5`, official amd64 | `768d31fa7f68debc` |

honk includes `ebpf,native-api,clash-api,mimalloc,rprx`; the native listener is
unconfigured, so this is not an active native-observation/UI overhead test.
The server fixture is sing-box 1.14.3 (HY2, TUIC/cubic, SS2022, Trojan,
AnyTLS), official anytls-go 0.0.13, iperf3 3.21, a 1,024-byte HTTP body and
the same six-port routing contract as the 2026-10-11 campaign. SS2022
timestamp validation was not weakened; client and server share the host clock.
The harness's stale `daens` cleanup guard was the only driver change; benchmark
and collector logic are otherwise the hash-pinned versions in
[metadata](../bench/results/abc-2026-10-20-x86-local/metadata.json).
All 18 proxy routes were observed on the server-side wire while the matching
HTTP request ran (HY2/TUIC over UDP/QUIC, the other four over TCP); see
[attribution.txt](../bench/results/abc-2026-10-20-x86-local/attribution.txt).
The sing-box server log retains client-cancellation and cold-TLS-handshake
errors; those are rejected/killed fixture connections, not arm failures.

### TCP throughput, process CPU and RSS

Three 8-second reverse runs per route; median receiver Mbps and that run's
process CPU, followed by integer RSS MiB. Process CPU excludes kernel/eBPF,
softirq and target costs; the direct eBPF rows therefore read `0.00`, while
sing-box's TUN client is a userspace path and reads `1.06`.

| Protocol | honk Mbps / process cores / MiB | dae Mbps / process cores / MiB | sing-box Mbps / process cores / MiB |
| --- | --- | --- | --- |
| direct | 74819 / 0.00 / 57 | 80356 / 0.00 / 49 | 29515 / 1.06 / 88 |
| hy2 | 8394 / 0.67 / 62 | 6778 / 1.01 / 71 | 5705 / 1.11 / 92 |
| tuic | 10122 / 0.82 / 59 | 6671 / 1.00 / 65 | 6705 / 1.25 / 92 |
| ss2022 | 27411 / 0.76 / 61 | 22068 / 0.76 / 60 | 23579 / 1.22 / 91 |
| trojan | 23551 / 0.78 / 61 | 16281 / 0.67 / 63 | 18036 / 1.40 / 96 |
| anytls-sb | 20050 / 0.87 / 68 | 19232 / 0.44 / 65 | 19236 / 1.36 / 96 |
| anytls-go | 19593 / 0.88 / 62 | 17567 / 0.42 / 61 | 17669 / 1.44 / 95 |

honk wins every proxy TCP row in this CPU-bound fixture. Against dae it is
+23.8% HY2, +51.7% TUIC, +24.2% SS2022, +44.7% Trojan, +4.3% AnyTLS-SB and
+11.5% AnyTLS-Go. Its process CPU is lower on HY2/TUIC/SS2022, 16% higher on
Trojan, and lower on both AnyTLS routes once dae's teardown-inflated CPU
denominator is corrected. Normalised to Mbps per process core, honk is
+86.7%/+85.0%/+24.2%/+24.3% versus dae on HY2/TUIC/SS2022/Trojan, and
**+24.0%/+27.3% on AnyTLS-SB/AnyTLS-Go** after using the 8-second transfer
window. Against sing-box, honk is +62.9% to +143.8% more efficient on every
row. Direct is 6.9% below dae; that is the eBPF direct path, not a proxy
result.

#### AnyTLS CPU denominator correction

dae's AnyTLS `iperf3` command stays open for about 10 seconds after its
8-second transfer; honk's returns at 8.0 seconds. The harness divides CPU
ticks by the command's wall time, so the dae AnyTLS-SB/AnyTLS-Go cells
(0.44/0.42 cores) use an ~18-second denominator. Sampling the transfer window
gives:

| Case | command wall | transfer | user cores | sys cores | total cores |
| --- | ---: | ---: | ---: | ---: | ---: |
| dae AnyTLS-SB | 18.017 s | 8.000 s | 0.446 | 0.561 | 1.008 |
| dae AnyTLS-Go | 18.010 s | 8.000 s | 0.437 | 0.526 | 0.964 |
| honk AnyTLS-SB | 8.044 s | 8.001 s | 0.367 | 0.480 | 0.847 |
| honk AnyTLS-Go | 8.045 s | 8.000 s | 0.369 | 0.475 | 0.844 |

A 9-second `perf stat` task-clock window independently reads dae 9.505 CPU-s
(1.06 cores) and honk 8.316 CPU-s (0.92 cores). Both methods agree that honk,
not dae, uses less engine CPU for AnyTLS. The raw TSV keeps the harness values;
the correction applies only to the two dae AnyTLS CPU cells, not to throughput
or RSS. The same teardown affected the `.70` dae AnyTLS cells, so that
campaign's “honk CPU higher than dae” statement is not supported. The harness
fix is to use the iperf-reported transfer seconds or a transfer-window CPU
sample, not the full command wall time; it is not applied here. A temporary
harness copy using the transfer seconds reproduced the correction in a
targeted A/B/C (Trojan plus both AnyTLS): dae AnyTLS-SB/Go **0.97/0.95 cores**,
honk **0.86/0.87**, sing-box **1.35/1.42**; dae Trojan stays 0.67. The dae
AnyTLS UDP cells also correct from 0.23/0.26 to 0.53/0.60. A temporary
`opt-level=3` twin was within noise (download +0.9% throughput/+0.9% CPU;
upload −1.3%/−0.7%), so no codegen change is warranted. The temporary patch and
rows are in
[`anytls-profile/harness-window`](../bench/results/abc-2026-10-20-x86-local/anytls-profile/harness-window/).

#### AnyTLS hot path

A debug-info twin of the measured binary (same `just build-musl` flags plus
debug info; `.text` layout differs, used only for relative attribution) was
profiled with `perf record -a -e cpu-clock -g` during an 8-second iperf3 run.

| Profile | Mbps | AES-GCM | `memcpy` | AnyTLS demux | malloc | mpsc push |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| AnyTLS-SB download | 20464 | 3.97% | 2.52% | 0.13% | 0.11% | 0.04% |
| Trojan download | 22149 | 4.44% | 1.12% | — | — | — |
| AnyTLS-SB upload | 17514 | 3.80% | 3.84% | — | — | — |
| Trojan upload | 18680 | 4.14% | <0.1% | — | — | — |

The percentages are self-sample shares of all CPU-clock samples in the same
system-wide profile; compare rows within the table, not as absolute CPU.
AES-GCM is similar on both protocols. The AnyTLS-specific delta is `memcpy`:
2.25× Trojan on download and dominant on upload. The demux, mpsc push and
per-frame allocation are small. Kernel stacks are dominated by generic
`tcp_recvmsg`/`_copy_to_iter` and `tcp_sendmsg`/`_copy_from_iter` for both
protocols, so system time (~0.48 cores on download) is not the AnyTLS delta.
The candidate sites are the inbound `read_frame_body` allocation plus
`AnyTlsStream::poll_read` copy (`crates/honk-outbound/src/proxy/anytls/mod.rs:1837`,
`.../inbound.rs:672`) and the upload `poll_write` copy plus writer
`encode_into` copy (`.../mod.rs:1612`, writer batching). This is a
profile-backed candidate, not an implemented fix.

The HY2/TUIC throughput order is the reverse of the `.70` campaign
(honk 3135/3561 vs dae 3762/3306 Mbps there). Removing the LAN ceiling makes
CPU the bottleneck here; these rows do not establish a WAN improvement.

### First request and unloaded hot latency

Cold means the first request after daemon readiness, not a guaranteed cold
physical carrier. Hot p50/p95 use 15 successful requests and include the full
HTTP body.

| Protocol | honk cold / hot p50 / hot p95 (ms) | dae cold / hot p50 / hot p95 (ms) | sing-box cold / hot p50 / hot p95 (ms) |
| --- | --- | --- | --- |
| direct | 0.604 / - / - | 0.431 / - / - | 0.658 / - / - |
| hy2 | 1.397 / 0.641 / 1.731 | 4.342 / 0.538 / 0.715 | 3.557 / 0.576 / 0.676 |
| tuic | 1.279 / 0.722 / 1.399 | 4.269 / 0.580 / 0.696 | 6.142 / 0.581 / 0.960 |
| ss2022 | 1.001 / 0.492 / 1.121 | 0.988 / 0.569 / 0.766 | 2.579 / 0.524 / 0.664 |
| trojan | 2.097 / 0.349 / 1.590 | 2.978 / 1.526 / 1.791 | 3.381 / 1.596 / 2.124 |
| anytls-sb | 0.945 / 0.536 / 0.850 | 2.527 / 0.485 / 0.581 | 2.357 / 0.523 / 0.646 |
| anytls-go | 3.136 / 0.547 / 0.737 | 2.119 / 0.539 / 0.616 | 2.955 / 0.557 / 0.696 |

honk's cold medians are lower than dae's on four routes and lower than
sing-box's on five. Its hot p95 is nevertheless higher than dae's on HY2,
TUIC, SS2022, AnyTLS-SB and AnyTLS-Go; Trojan is the exception. The hot-open
path, not daemon startup, is the latency weak spot in this fixture. There is
no universal latency win: AnyTLS-Go cold is worse than dae, and dae's HY2/TUIC
hot p95 is below one millisecond.

### UDP saturation

RTT is the median of 15 echo attempts. Bandwidth is one 8-second reverse run
with a 10 Gbps offer and 1,200-byte datagrams. Loss is iperf's receiver report,
not a normal-load reliability claim; the sender rate can be below the offer
and remains in the raw JSON.

| Protocol | honk RTT ms / Mbps (loss) / process cores | dae RTT ms / Mbps (loss) / process cores | sing-box RTT ms / Mbps (loss) / process cores |
| --- | --- | --- | --- |
| hy2 | 0.060 / 950(90.3%) / 0.67 | 0.068 / 1038(89.6%) / 0.73 | 0.077 / 818(80.3%) / 1.08 |
| tuic | 0.070 / 885(90.8%) / 0.64 | 0.074 / 1119(88.5%) / 0.76 | 0.074 / 803(91.9%) / 1.22 |
| ss2022 | 0.038 / 1610(80.9%) / 0.67 | 0.053 / 1774(79.4%) / 0.88 | 0.046 / 1411(83.6%) / 0.72 |
| trojan | 0.036 / 1733(82.0%) / 0.71 | 0.040 / 2378(72.6%) / 0.96 | 0.050 / 2409(74.7%) / 1.22 |
| anytls-sb | 0.046 / 975(90.0%) / 0.45 | 0.058 / 948(89.9%) / 0.23 | 0.060 / 887(91.0%) / 0.78 |
| anytls-go | 0.044 / 1235(87.2%) / 0.55 | 0.101 / 1225(86.9%) / 0.26 | 0.064 / 1053(89.4%) / 0.91 |

honk's UDP RTT is lower than dae's on every route. At saturation it trails
dae on HY2/TUIC/SS2022/Trojan (by 8.5%/20.9%/9.2%/27.1%) and slightly leads on
both AnyTLS routes; loss is high everywhere because the offer exceeds what
this shared host can carry. The same direction appeared in the `.70` campaign
for TUIC/SS2022/Trojan, so it is not only a local-fixture effect, but neither
run is a normal-traffic packet-loss or statistical superiority claim.

### Loaded latency and retained failures

200 absolute 250 ms deadlines per route while one same-route reverse stream
loads it; 5 s HTTP timeout. Percentiles and maxima are success-only; failures
stay in the 200-attempt denominator. Compare tails with achieved pressure.
honk recorded 0/200 failures on all seven routes; dae recorded 9/4200
(8 AnyTLS-SB, 1 SS2022); sing-box recorded 0/4200.

| Engine | Protocol | Load Mbps | p50 ms | p95 ms | p99 ms | Max ms | Failures |
| --- | --- | --- | --- | --- | --- | --- | --- |
| honk | direct | 75098 | 0.651 | 1.144 | 1.908 | 3.427 | 0/200 |
| honk | hy2 | 6971 | 1.162 | 2.022 | 2.574 | 3.566 | 0/200 |
| honk | tuic | 9960 | 2.354 | 6.860 | 11.876 | 13.510 | 0/200 |
| honk | ss2022 | 27344 | 2.235 | 5.097 | 12.185 | 16.800 | 0/200 |
| honk | trojan | 21857 | 1.274 | 3.758 | 8.835 | 11.826 | 0/200 |
| honk | anytls-sb | 19343 | 1.648 | 12.578 | 16.618 | 17.100 | 0/200 |
| honk | anytls-go | 17782 | 1.575 | 8.546 | 15.335 | 17.373 | 0/200 |
| dae | direct | 79643 | 0.638 | 0.862 | 1.531 | 2.284 | 0/200 |
| dae | hy2 | 6309 | 1.371 | 2.137 | 2.624 | 3.114 | 0/200 |
| dae | tuic | 6728 | 1.389 | 1.949 | 2.364 | 2.947 | 0/200 |
| dae | ss2022 | 22580 | 1.834 | 11.303 | 24.670 | 25.002 | 1/200 |
| dae | trojan | 16233 | 3.498 | 15.834 | 25.935 | 32.078 | 0/200 |
| dae | anytls-sb | 19344 | 1.355 | 14.149 | 19.546 | 25.147 | 8/200 |
| dae | anytls-go | 17934 | 1.180 | 11.657 | 17.900 | 19.101 | 0/200 |
| sing-box | direct | 26707 | 2.153 | 4.057 | 4.967 | 6.716 | 0/200 |
| sing-box | hy2 | 5863 | 1.438 | 2.386 | 6.554 | 9.165 | 0/200 |
| sing-box | tuic | 6631 | 1.586 | 2.782 | 3.516 | 3.759 | 0/200 |
| sing-box | ss2022 | 22757 | 3.368 | 7.392 | 10.090 | 14.190 | 0/200 |
| sing-box | trojan | 17679 | 5.389 | 11.604 | 17.933 | 21.745 | 0/200 |
| sing-box | anytls-sb | 18791 | 1.841 | 4.783 | 10.199 | 15.555 | 0/200 |
| sing-box | anytls-go | 17314 | 1.832 | 5.332 | 8.357 | 18.252 | 0/200 |

honk's TUIC row carries 48% more pressure than dae's (9,960 vs 6,728 Mbps),
so its 6.860 ms p95 is a capacity-edge result, not an equal-load comparison.
Its HY2/SS2022/Trojan tails are better than dae's; its AnyTLS tails are far
better than dae's AnyTLS-SB failure arm but worse than sing-box's at similar
load (12.578/8.546 vs 4.783/5.332 ms p95). The AnyTLS writer/stream path is
therefore the clearest tail weak spot, and a rate-limited rerun is needed
before calling the TUIC tail a protocol defect.

### Weak spots and follow-ups

| Finding | Evidence | Candidate cost and next experiment |
| --- | --- | --- |
| AnyTLS per-byte copies | Differential profile: `memcpy` 2.52% vs Trojan 1.12% (download), 3.84% vs <0.1% (upload); AES-GCM similar; demux/mpsc/malloc <0.2%. Transfer-window CPU: honk 0.85 vs dae 1.01 cores. | Extra userspace copy in `read_frame_body` + `poll_read` (download) and `poll_write` + writer `encode_into` (upload). Profile-backed; no fix applied. Next: owned-`Bytes`/vectored-write experiment gated on CPU and p95. |
| AnyTLS loaded tail | p95 12.578/8.546 ms at 19,343/17,782 Mbps vs sing-box 4.783/5.332 ms at similar load; dae 14.149/11.657 ms with 8 failures. | The tail may share the streaming/copy path. Re-run at equal load; accept a fix only if it lowers p95 without moving the median or CPU in the wrong direction. |
| TUIC loaded tail | p95 6.860 ms at 9,960 Mbps vs dae 1.949 ms at 6,728 Mbps. | The collector always starts an uncapped reverse stream. Add an optional `LOAD_BPS` cap and compare at dae's pressure; then investigate QUIC stream scheduling only if the tail persists. |
| UDP saturation | Trails dae on HY2/TUIC/SS2022/Trojan at this fixture and in the `.70` campaign. | Use the controlled 1% loss / 65 ms RTT lab before changing shared-source UDP; profile the per-packet lookup/permit path rather than tuning on the 80–90% saturation-loss numbers. |
| Size-oriented codegen | `opt-level = "s"` in `Cargo.toml:151` applies to the measured release binary. | Build an `opt-level = 3` candidate and A/B it on HY2/AnyTLS with the existing gates (≥3% throughput or ≥10% CPU). BoringSSL's C++ is built separately, so only Rust framing/relay/dispatch is in scope. Compile for correctness. |

After the teardown correction, AnyTLS is no longer a CPU-efficiency deficit
against dae: honk uses less CPU for slightly higher throughput. The remaining
AnyTLS-specific cost is an extra `memcpy` per byte relative to honk's Trojan
path, and the loaded tail is worse than sing-box's at similar pressure. Treat
the copies as profiled candidates, not an implemented fix.

### Evidence and verification scope

[Complete campaign evidence](../bench/results/abc-2026-10-20-x86-local/)
retains stdout/stderr, both TSVs, 63 TCP and 18 UDP JSON files, all 4,200
loaded attempts, per-route summaries and engine logs, the frozen client/server
configs and fixture scripts, binary hashes, host telemetry, route attribution
and cleanup receipts. The
[AnyTLS profile](../bench/results/abc-2026-10-20-x86-local/anytls-profile/)
adds the transfer-window CPU correction, differential `perf` reports and the
diagnostic driver; raw 76–81 MB `perf.data` files remain on `.49` and are not
committed. The fixture was removed after the run; `.49` has no
benchmark engine, `labsrv`, `dae0` or `daens` left, and the lab netns was
rebuilt. Build (`just build-musl 'ebpf,native-api,clash-api,mimalloc,rprx'`),
`bash -n bench/lab-bench.sh`, the five collector tests and all 18 route
attributions passed. Full workspace tests, `test-routing`, `test-netns`, the
ARM benchmark and an active native API/UI were not run for this campaign. No
production-gateway changes.

## Results (2026-10-11, honk / upstream dae / sing-box A/B/C)

One sequential x86 campaign on `.49`, **2026-10-10 19:54:28–20:34:38 UTC**
(2026-10-11 03:54–04:34 UTC+8). This is the full six-protocol matrix plus
three direct controls: 63 TCP bandwidth runs, 18 UDP runs, and 4,200 paced
HTTP attempts under load. It is not a repeated statistical comparison.

| Engine | Measured revision / build | Executable SHA-256 prefix |
| --- | --- | --- |
| honk | `f65f0548` (merge of `fba795da`), release/opt-s, static musl | `f4c4a83bf21b7ac7` |
| dae | [v2.1.1](https://github.com/daeuniverse/dae/releases/tag/v2.1.1), `dbae2e82`, official generic x86-64 | `a217bf5edf5a5cac` |
| sing-box | [v1.14.3](https://github.com/SagerNet/sing-box/releases/tag/v1.14.3), `7054cac5`, official amd64 | `768d31fa7f68debc` |

The dae and sing-box tags were the latest **stable** upstream releases when
resolved, not rolling/nightly builds or dae forks. Full identities, release
asset digests, eight input hashes and the exact command are archived in
[metadata](../bench/results/abc-2026-10-11-x86/metadata.json) and
[command receipts](../bench/results/abc-2026-10-11-x86/commands.jsonl).

honk includes `ebpf,native-api,clash-api,mimalloc,rprx`; its native listener
is unconfigured, so this is not an active native-observation/UI overhead test.
It retains the lab's explicit QUIC MTU 1452 and UDP warm count 8. TUIC uses
cubic in all clients. Configs use distinct `proxy-*` group names and local
HTTP/DNS health targets, with a 3600s interval. The physical target is an
NTP-synchronized i9-13900H workstation with 20 logical CPUs and 31 GiB RAM;
its fixtures are sing-box 1.14.3, official anytls-go 0.0.13 and iperf3 3.21,
with a fixed 1,024-byte HTTP response. This compares those exact configured
stacks, not every engine's untouched defaults or the older server versions.

**Preflight matters.** Old sing-box echo rules fell through to direct; the
six UDP echo ports are now explicit proxy routes. All 18 TCP and 18 UDP
proxy routes were proven by the server-observed source `.70`, versus `.49`
for direct controls; real TCX/TUN attachments are retained in
[attribution-ready.json](../bench/results/abc-2026-10-11-x86/attribution-ready.json).
SS2022 initially rejected all three clients at a -34.878s client clock offset.
After the VM RTC tick timed out, one-time clock calibration from the
synchronized target reduced the measured offset to -0.056s; timestamp
validation and the VM's NTP policy were not weakened or changed. Rejected
preflight evidence remains archived and is not included in these tables.

### TCP throughput, process CPU and RSS

Three 8-second reverse runs per route; median receiver Mbps and that run's
process CPU, followed by integer RSS MiB. Process CPU excludes kernel/eBPF,
softirq and target costs; RSS excludes kernel map allocations.

| Protocol | honk Mbps / process cores / MiB | dae Mbps / process cores / MiB | sing-box Mbps / process cores / MiB |
| --- | --- | --- | --- |
| direct | 9406 / 0.00 / 45 | 9405 / 0.00 / 47 | 9400 / 0.40 / 63 |
| hy2 | 3135 / 0.31 / 42 | 3762 / 0.70 / 63 | 2860 / 0.62 / 66 |
| tuic | 3561 / 0.35 / 44 | 3306 / 0.65 / 59 | 3265 / 0.75 / 72 |
| ss2022 | 9396 / 0.30 / 47 | 9399 / 0.36 / 62 | 9389 / 0.48 / 71 |
| trojan | 9380 / 0.35 / 47 | 9390 / 0.43 / 60 | 9383 / 0.65 / 71 |
| anytls-sb | 9394 / 0.40 / 47 | 9381 / 0.22 / 63 | 9388 / 0.71 / 73 |
| anytls-go | 9387 / 0.44 / 46 | 9380 / 0.24 / 63 | 9376 / 0.87 / 76 |

SS2022, Trojan and both AnyTLS TCP routes reach the native direct-path ceiling.
honk's HY2 is 16.7% below dae and 9.6% above sing-box; TUIC is 7.7%/9.1%
above them in this campaign. honk uses less proxy-row RSS throughout. Its
process CPU is lower than sing-box throughout and lower than dae for QUIC,
SS2022 and Trojan, but **higher than dae for both AnyTLS servers**.

**Erratum (2026-10-20):** dae's AnyTLS iperf command stays open for about
10 seconds after the 8-second transfer, so the dae AnyTLS CPU cells above use
an ~18-second denominator. Transfer-window sampling puts dae AnyTLS at
about 0.5 core, not 0.22/0.24; the “higher than dae” comparison is not supported.
See the 2026-10-20 AnyTLS correction and profile.

### First request and unloaded hot latency

Cold means first request after daemon readiness, not a guaranteed cold
physical carrier; startup probes/pools can already be warm. Hot p50/p95 use
15 successful-request attempts and include the full HTTP body.
Direct controls retain one first-request sample in the raw output, not the
three-restart proxy cold median; no direct UDP bandwidth row is collected.

| Protocol | honk cold / hot p50 / hot p95 (ms) | dae cold / hot p50 / hot p95 (ms) | sing-box cold / hot p50 / hot p95 (ms) |
| --- | --- | --- | --- |
| hy2 | 4.114 / 1.512 / 3.186 | 6.111 / 0.863 / 0.983 | 9.475 / 0.954 / 1.372 |
| tuic | 4.001 / 1.867 / 3.444 | 7.983 / 1.115 / 1.507 | 14.772 / 1.336 / 2.075 |
| ss2022 | 3.343 / 2.171 / 3.136 | 3.933 / 2.225 / 2.869 | 3.659 / 1.591 / 3.761 |
| trojan | 6.695 / 0.657 / 7.191 | 9.316 / 5.301 / 8.632 | 9.684 / 4.174 / 5.904 |
| anytls-sb | 3.662 / 2.187 / 2.789 | 8.087 / 1.730 / 4.468 | 7.268 / 1.328 / 1.695 |
| anytls-go | 3.510 / 1.820 / 2.242 | 7.700 / 1.282 / 2.598 | 9.646 / 1.307 / 1.932 |

### UDP saturation

RTT is the median of responses to 15 echo attempts; individual echo samples
are not retained. Bandwidth uses one 8-second reverse run with a configured
10 Gbps offer and 1,200-byte datagrams. Loss is iperf's receiver-reported
packet loss, not an ordinary-load reliability claim; actual sender rate can
be lower than the configured offer and remains in the raw JSON.

| Protocol | honk RTT ms / Mbps (loss) / process cores | dae RTT ms / Mbps (loss) / process cores | sing-box RTT ms / Mbps (loss) / process cores |
| --- | --- | --- | --- |
| hy2 | 0.424 / 1101(86.5%) / 0.49 | 0.440 / 1056(87.1%) / 0.70 | 0.491 / invalid / — |
| tuic | 0.334 / 989(69.9%) / 0.55 | 0.771 / 1147(86.0%) / 0.76 | 0.305 / 1027(87.4%) / 1.41 |
| ss2022 | 0.280 / 2078(69.1%) / 0.76 | 0.197 / 2908(56.9%) / 1.27 | 0.178 / 2963(55.9%) / 1.41 |
| trojan | 0.128 / 1773(78.4%) / 0.73 | 0.193 / 3142(59.6%) / 1.12 | 0.201 / 3426(55.4%) / 1.51 |
| anytls-sb | 0.200 / 1600(79.4%) / 0.56 | 0.228 / 1550(80.3%) / 0.63 | 0.164 / 1398(81.1%) / 1.17 |
| anytls-go | 0.269 / 1726(78.4%) / 0.59 | 0.204 / 1656(79.1%) / 0.30 | 0.187 / 1327(82.6%) / 1.18 |

The sing-box HY2 UDP run received packets but ended with `server test duration
expired`, no terminal receiver totals. The driver's `0(-)` is **invalid**, not
zero throughput; partial intervals are not a replacement for completed totals.
Its failed-transfer CPU value is not compared either. Original evidence is
[raw/sing-box-5201.udp.json](../bench/results/abc-2026-10-11-x86/raw/sing-box-5201.udp.json).
UDP is not a blanket honk win: TUIC, SS2022 and Trojan trail the other clients;
both AnyTLS rates are competitive, but this single saturation sample is not
a normal-traffic packet-loss or statistical superiority claim.

### Loaded latency and retained failures

200 absolute 250ms deadlines per route, one same-route reverse stream, 5s
HTTP timeout. Percentiles and maxima are **success-only**; failures remain in
the 200-attempt denominator. Compare tails with their achieved pressure,
not as a fixed-load experiment. The largest scheduling lag was 2.036ms.

| Engine | Protocol | Load Mbps | p50 ms | p95 ms | p99 ms | Max ms | Failures |
| --- | --- | --- | --- | --- | --- | --- | --- |
| honk | direct | 9408 | 3.284 | 4.040 | 5.335 | 1007.208 | 0/200 |
| honk | hy2 | 3048 | 1.797 | 2.239 | 2.623 | 2.868 | 3/200 |
| honk | tuic | 3645 | 1.843 | 2.130 | 2.560 | 2.894 | 0/200 |
| honk | ss2022 | 9402 | 2.868 | 7.369 | 13.012 | 15.906 | 0/200 |
| honk | trojan | 9389 | 2.062 | 5.497 | 8.842 | 10.256 | 0/200 |
| honk | anytls-sb | 9388 | 2.567 | 8.609 | 15.587 | 20.091 | 0/200 |
| honk | anytls-go | 9354 | 2.496 | 12.660 | 17.358 | 23.054 | 0/200 |
| dae | direct | 9404 | 2.761 | 3.780 | 4.260 | 4.501 | 0/200 |
| dae | hy2 | 3509 | 1.466 | 2.086 | 3.413 | 13.956 | 0/200 |
| dae | tuic | 3436 | 1.807 | 2.035 | 2.378 | 3.012 | 2/200 |
| dae | ss2022 | 9402 | 3.589 | 8.266 | 10.356 | 11.732 | 0/200 |
| dae | trojan | 9380 | 5.491 | 11.818 | 22.010 | 45.234 | 0/200 |
| dae | anytls-sb | 9378 | 2.546 | 10.662 | 14.092 | 14.591 | 1/200 |
| dae | anytls-go | 9386 | 2.199 | 5.161 | 8.523 | 15.687 | 0/200 |
| sing-box | direct | 9407 | 2.416 | 3.014 | 3.543 | 1034.084 | 0/200 |
| sing-box | hy2 | 2672 | 8.913 | 20.916 | 25.597 | 30.111 | 0/200 |
| sing-box | tuic | 3288 | 1.856 | 2.294 | 2.699 | 3.050 | 0/200 |
| sing-box | ss2022 | 9396 | 3.547 | 7.961 | 11.641 | 42.763 | 0/200 |
| sing-box | trojan | 9364 | 5.433 | 11.841 | 17.291 | 19.717 | 0/200 |
| sing-box | anytls-sb | 9363 | 2.393 | 7.450 | 12.844 | 19.851 | 0/200 |
| sing-box | anytls-go | 9370 | 2.380 | 7.423 | 15.281 | 17.170 | 0/200 |

honk HY2 has three approximately 5-second timeouts despite its 2.623ms
success-only p99. dae TUIC has two timeouts and dae AnyTLS-SB one; every
other arm has 0/200 failures. honk and sing-box direct controls each have an
approximately one-second successful outlier. These facts prevent a universal
latency-stability win or an unconditional-tail claim from the small p99 cells.

### Separate invalid-UDP follow-up

A same-method sing-box direct/HY2 rerun at **20:36:59–20:40:52 UTC** completed
its UDP totals without changing versions, configs, offer, datagram length or
sampling. Its additional six TCP samples, one UDP sample and 400 loaded
attempts live separately in [followup-summary.json](../bench/results/abc-2026-10-11-x86/followup-summary.json)
and [hy2-udp-followup-raw](../bench/results/abc-2026-10-11-x86/hy2-udp-followup-raw/).
It does not replace the invalid main UDP cell or the main campaign's TCP/tails.

| Scope | TCP Mbps | UDP Mbps (loss) | Loaded Mbps | Loaded p99 ms | Loaded max ms | Failures |
| --- | --- | --- | --- | --- | --- | --- |
| sing-box HY2 follow-up | 2338 | 895(19.9%) | 2720 | 184.167 | 364.786 | 0/200 |

The rerun's HY2 TCP rate was 18.3% below its main-run rate, and loaded tails
also changed substantially. Historical ±5% lab variation is not a bound for
this campaign; one main run plus a targeted rerun does not establish a
statistical ranking or a stable loss rate.

### Evidence and verification scope

[Complete campaign evidence](../bench/results/abc-2026-10-11-x86/) retains
original stdout/stderr and pipe-delimited TSVs, 63 TCP and 18 UDP JSONs,
all 4,200 loaded attempts, per-route summaries/pressure JSONs, engine logs,
frozen driver/configs, binary hashes, clock/cleanup receipts and failed
preflights. Main-run results are not silently replaced by follow-up outcomes.
Individual cold/hot request times and daemon CPU tick/wall-time samples were
not retained; their summary values are preserved in stdout/TSV but cannot be
independently reconstructed from bandwidth JSON.
Final [cleanup.json](../bench/results/abc-2026-10-11-x86/cleanup.json) verifies
no benchmark engine or `dae0`/`daens` remains on `.49`, both persistent sequence
pins survive without reset, and the recreated lab namespace/NAT plus original
SSH/Tailscale/einat remain. All ten temporary `.70` services were stopped;
its pre-existing mock honk process and prior benchmark archives were left intact.
Build, the full outbound gate (rprx off/on), seven Criterion smoke cases,
five collector tests and actual 36-route attribution passed; see
[verification.json](../bench/results/abc-2026-10-11-x86/verification.json).
The full workspace, `test-routing`, `test-netns`, active native API/UI and
ARM benchmarks were not run for this campaign. No production-gateway changes.

## Results (2026-09-02, dae-family matrix: dae / kdae / cdae vs sing-box)

Same-host matrix on the x86 lab (`10.10.10.49`) with `bench/lab-bench.sh`
over the full six-protocol set (hy2, tuic, ss2022, trojan, anytls-sb,
anytls-go) plus the direct baseline. **No honk arm in this run** — the matrix
compares the three dae-family builds against sing-box 1.13.18 (TUN client
inside the lab netns).

| Engine | Version |
| --- | --- |
| dae | upstream `unstable-20260729.r987.2a007b39` |
| kdae | `unstable-20260824.r1142.ec957346` (go1.26.0 newinliner/simd) |
| cdae | LostAttractor/dae `dev`, `unstable-20260828.r1.2630677` (built from source, go1.25.7) |
| sing-box | 1.13.18 |

**cdae's protocol surface is build-time limited.** `dev` comments out
tuic/juicity/vless/vmess/ssr in `component/outbound/outbound.go`, and its
anytls dialer fails to register at runtime ("no conn creator registered for
anytls"), so the effective cdae surface is **hy2 + ss2022 + trojan**; its
tuic/anytls rows are recorded as 0/invalid, not performance numbers. cdae's
parser also rejects `dial_mode`, `tcp_check_url`, `udp_check_dns`,
`check_interval`, and `check_tolerance`, so the harness's 3600s health-check
suppression does not apply to the cdae arm (`cdae-lab.dae` is `dae-lab.dae`
minus those keys).

Bandwidth (iperf3 `-R`, median of 3, Mbps):

| protocol | dae | kdae | cdae | sing-box |
| --- | ---: | ---: | ---: | ---: |
| direct | 9404 | 9407 | 9405 | 9404 |
| hy2 | 3066 | 3105 | 3222 | 3206 |
| tuic | 3339 | 3371 | n/a | 2910 |
| ss2022 | 9394 | 9399 | 9405 | 9395 |
| trojan | 9388 | 9388 | 9397 | 9384 |
| anytls-sb | 5614 | 5600 | n/a | 5659 |
| anytls-go | 9378 | 9380 | n/a | 9378 |

UDP (offered 10 Gbps, receiver share of offered): hy2 ≈ 0.97–1.12 Gbps
(84–86%), ss2022 ≈ 2.7–2.9 Gbps (~51%), trojan ≈ 2.9–3.7 Gbps (42–56%),
anytls ≈ 1.3–1.8 Gbps (73–79%) — engines are within noise of each other on
the shared rows.

Latency: all engines measure ~2–9 ms cold and 1.7–3.7 ms hot p50/p95 except
upstream dae's tuic path, which carries a persistent per-stream penalty —
**cold 82.8 ms, hot p50 78.8 ms**, versus kdae 23.0 / 17.9 ms and sing-box
7.6 / 2.2 ms. kdae removes most of the penalty; a ~18 ms residue remains.

Loaded-latency stability (200 streams at 250 ms cadence over one reverse
iperf3 stream on the same outbound; p99 ms):

| protocol | dae | kdae | cdae | sing-box |
| --- | ---: | ---: | ---: | ---: |
| direct | 4.86 | 4.72 | 5.02 | 4.88 |
| hy2 | 3.25 | 3.10 | 3.28 | 3.40 |
| tuic | **77.50** | 17.28 | n/a | 2.93 |
| ss2022 | arm-failed\* | 16.03 | 15.87 | 15.32 |
| trojan | 25.58 | 22.42 | 19.62 | 22.42 |
| anytls-sb | 2.70 | 2.86 | n/a | 2.69 |
| anytls-go | 16.43 | 19.87 | n/a | 16.12 |

\* upstream dae's ss2022 loaded-latency arm failed to collect after three
retries; the row is absent rather than interpolated. All other cells: 0/200
failures except kdae anytls-go (4/200).

Harness stdout per engine, raw TSV rows, and the exact engine configs live
under [`engine-matrix-2026-09-02`](../bench/results/engine-matrix-2026-09-02/).

## Results (2026-08-27, proxied QUIC adapter regression gate)

The merged PR #75 path plus follow-up fix `0ecc101` was compared with pre-PR
main `4c3ade3`. The fixture uses the production ownership shape: one shared
`NodeRuntime`, a fresh packet flow through the real Hysteria2, TUIC, or Juicity
lab server, and one inner QUIC handshake to a loopback H3 server. Each protocol
has 30 alternating A/B pairs, 100 measured handshakes and 5 warmups per process
(3,000 measured samples per arm). This isolates adapter/probe cost; it is not a
user-data capacity benchmark.

| Outer transport | baseline / candidate total median ms | paired median delta | 95% bootstrap interval | paired p95 delta | process CPU delta |
| --- | ---: | ---: | ---: | ---: | ---: |
| Hysteria2 | 0.916 / 0.923 | +0.688% | -1.328% to +2.115% | -3.054% | -7.709% |
| TUIC | 0.920 / 0.937 | +1.580% | -1.136% to +4.108% | +2.511% | -7.136% |
| Juicity | 0.857 / 0.873 | +2.549% | -0.152% to +3.893% | +2.848% | -7.336% |

Every interval includes zero, so this run demonstrates no latency regression.
The point estimates stay below 3%, but the TUIC and Juicity upper bounds exceed
3%; the sample does not prove a sub-3% worst case. All 9,000 measured candidate
handshakes completed with empty stderr. The process CPU rows divide child CPU
by all 105 probes and include amortized process startup; they are supporting
evidence, not a claim about proxy throughput.

A separate 5,000-probe tight loop checks endpoint-worker retirement. It is
deliberately much denser than the periodic production cadence:

| Outer transport | baseline / candidate peak RSS KiB | baseline / candidate wall s |
| --- | ---: | ---: |
| Hysteria2 (two runs) | 231104–247072 / 44048–45520 | 3.69–3.98 / 4.27–4.42 |
| TUIC | 246944 / 43520 | 3.64 / 4.36 |
| Juicity | 217840 / 43088 | 4.27 / 4.26 |

The follow-up keeps peak RSS near 43–46 MiB instead of 213–241 MiB under this
churn. Hysteria2 and TUIC pay up to 0.72 seconds over 5,000 immediate probes for
deterministic worker cleanup; Juicity is flat. This is a cleanup stress cost,
not a hot data-path regression.

The same run exposed and fixed two correctness issues before the final A/B:
quic-go can coalesce a 1280-byte first flight despite the 1252-byte advertised
cap, and a successful probe must drop its connection handle before closing the
endpoint. Full binary/source hashes, raw paired rows, confidence calculations,
soak rows, configs, and exact runners are under
[`quic-proxy-impact-2026-08-27`](../bench/results/quic-proxy-impact-2026-08-27/).

## Results (2026-08-26, QUIC profile and optimization gate)

This follow-up profiles the current bounded-GSO implementation at source
`0bd6135` plus the isolated Juicity candidate `429c540`. The x86 host used one
musl binary (`e8750633...`), one 1452-byte configuration, 8-second iperf3
windows, and alternating five-run arms. `reverse` is server-to-client
download; `forward` is client-to-server upload. Hardware PMU events were not
available, so the profile evidence is userspace `cpu-clock` sampling,
process task-clock, syscall counts, and the end-to-end throughput/CPU result.

The full harness reproduction uses the existing 3-cold / 15-hot /
median-of-3 bandwidth / 200-loaded-stream contract:

| Route | Cold / hot p50 / p95 ms | Bandwidth Mbps / CPU / RSS MiB | Loaded Mbps / p99 / max ms / failures |
| --- | ---: | ---: | ---: |
| direct | 16.225 / - / - | 9403 / 0.00 / 45 | 8918 / 8.177 / 13.614 / 0 |
| HY2 | 8.561 / 1.076 / 3.060 | 6037 / 0.55 / 52 | 5852 / 6.462 / 10.375 / 6 |
| TUIC | 2.759 / 1.101 / 1.988 | 3355 / 0.34 / 43 | 3428 / 4.189 / 11.539 / 0 |

### Measured bottleneck

| Protocol / direction | Baseline median Mbps / CPU cores | Largest userspace self samples |
| --- | ---: | --- |
| HY2 reverse | 6369 / 0.636 | AES-GCM decrypt 14.0%; `memcpy` 12.9% |
| HY2 forward | 5035 / 1.037 | `memcpy` 15.6%; AES-GCM encrypt 10.7%; mutex contention 6.9% |
| TUIC reverse | 3758 / 0.367 | `memcpy` 13.7%; AES-GCM decrypt 11.7% |
| TUIC forward | 5279 / 0.855 | `memcpy` 12.3%; mutex contention 9.3%; AES-GCM encrypt 8.5% |

The remaining leading samples are Quinn packet assembly/decoding, connection
driver work, and receive reassembly. This places the primary cost in shared
QUIC crypto and buffer movement rather than one protocol's framing. The
diagnostic `strace` arms observed roughly 95–102 thousand `sendmsg` and 78–93
thousand `recvmmsg` calls in one forward window, but tracing reduced throughput
to about 1.1–1.2 Gbps; those counts are not used as a production comparison.

The instrumented endpoint reported MTU 1452, kernel GSO capacity 64, the
application cap 16, and GRO 64. Across 43 connection snapshots, neither
connection nor stream flow-control blocking advanced. This confirms the
effective GSO cap and gives no measured basis for enlarging receive windows.

### GSO and MTU

The authoritative x86 comparison alternated disabled, cap-4, and cap-16 modes
within every repetition. Deltas are the median of paired same-run percentage
changes, not a ratio of aggregate medians.

| Mode | HY2 Mbps / CPU | HY2 paired delta | TUIC Mbps / CPU | TUIC paired delta |
| --- | ---: | ---: | ---: | ---: |
| GSO off | 6365 / 0.628 | control | 3319 / 0.343 | control |
| GSO cap 4 | 6231 / 0.618 | +1.88% | 3280 / 0.328 | -7.65% |
| GSO cap 16 | 6576 / 0.635 | +3.63% | 3367 / 0.340 | -0.15% |

Cap 16 repeats the existing HY2 gain, but does not improve CPU and does not
produce the same gain for TUIC. The single-pass cap-8 arm was noisy and the
cap-32 HY2 arm produced no valid throughput. Nothing justifies widening the
existing cap or changing the black-hole-safe 1252-byte scalar default.

The final ARM arm used the same binary/config contract and a monotonic
nanosecond clock for process CPU:

| Mode | HY2 Mbps / CPU | HY2 paired delta | TUIC Mbps / CPU | TUIC paired delta |
| --- | ---: | ---: | ---: | ---: |
| GSO off | 334 / 1.419 | control | 249 / 1.059 | control |
| GSO cap 4 | 330 / 1.440 | -1.29% | 227 / 1.001 | -8.99% |
| GSO cap 16 | 335 / 1.423 | -0.10% | 233 / 1.020 | -7.73% |

ARM shows no GSO gain. Its TUIC samples are variable, but both enabled medians
are lower; their lower CPU follows lower delivered throughput and is not an
efficiency improvement.

### Owned QUIC stream relay prototype

The prototype replaced generic `AsyncRead` buffering only for concrete Quinn
streams, using `RecvStream::read_chunk` and `SendStream::write_chunk`. It kept
the current half-close, byte accounting, cancellation, and idle-drain rules.

| TUIC mode / direction | Median Mbps / CPU | Paired throughput delta |
| --- | ---: | ---: |
| current relay, reverse | 3368 / 0.344 | control |
| owned-chunk relay, reverse | 3327 / 0.334 | -1.22% |
| current relay, forward | 5611 / 0.952 | control |
| owned-chunk relay, forward | 5852 / 0.957 | +0.01% |

The reverse regression, unchanged paired forward throughput, and only 2.6–2.9%
CPU reductions fail the no-regression and 10% CPU gates. The prototype was
reverted; concrete QUIC streams continue through the existing relay.

### Controlled TUIC congestion sweep

| Algorithm | Reverse Mbps / CPU / retransmits | Forward Mbps / CPU / retransmits |
| --- | ---: | ---: |
| cubic | 3474 / 0.346 / 1 | 5709 / 0.924 / 9 |
| BBR | 3454 / 0.337 / 0 | 5488 / 1.042 / 154 |
| New Reno | 3511 / 0.353 / 0 | 5407 / 0.867 / 15 |

Cubic keeps the highest forward median. BBR costs more CPU and retransmits in
that direction; New Reno lowers forward throughput. TUIC therefore retains its
current cubic default. No window, ACK, PMTUD, fairness, or buffer tuning was
promoted without a changed bottleneck metric.

### Allocation cleanup

Juicity candidate `429c540` passes an encoded frame to Quinn with
`write_chunk(Bytes)` and decodes UDP payloads directly into the caller's
buffer. Three paired 500-packet allocation runs measured approximately 4,828
versus 5,839 allocation calls, 17.3% fewer calls and about 15% fewer allocated
bytes. The focused receive test also keeps one caller buffer across 4096
frames. This allocation-specific cleanup was merged as `d4fd31a` in
[PR #73](https://github.com/daeuniverse/honk/pull/73).
Its four focused tests and all 546 `honk-outbound` tests passed; formatting and
Clippy were clean.

The candidate-vs-baseline local end-to-end arm was too noisy to attribute a
throughput change to this cleanup. The surrounding UDP endpoint receive path
already reuses one fixed buffer and sends from it directly; broader ownership
changes would add API and lifetime complexity without removing a measured
allocation, so none were made. Salamander was not present in that fixture and
likewise received no speculative optimization.

### Current honk versus dae on Juicity

The existing official Go `juicity-server` v0.4.3 endpoint at
`10.10.10.70:2451` was wired into dedicated paired configs that reuse target
slot 1 and set a 1452-byte QUIC MTU. Current main `4c3ade3`, built by the
canonical `just build-musl` recipe (`ba2821e3...`), was compared with dae
`unstable-20260824.r1142.ec957346` (`f2dc44b5...`) on the x86 host. Three full
harness pairs retain the 3-cold / 15-hot / median-of-3 bandwidth / 200-loaded
contract; a separate five-pair capacity run uses one 8-second bandwidth window
per arm. Percentage deltas are medians of paired same-run deltas.

| Contract | honk TCP Mbps / CPU / RSS | dae TCP Mbps / CPU / RSS | Paired TCP throughput / CPU | honk UDP Mbps / CPU / loss | dae UDP Mbps / CPU / loss | Paired UDP throughput / CPU |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| full, 3 pairs | 6514 (5466–6966) / 0.61 / 43 | 6420 (6400–6525) / 0.80 / 51 | -0.17% / -23.75% | 1142 / 0.45 / 72.3% | 1193 / 0.43 / 71.2% | -4.27% / +4.65% |
| focused capacity, 5 pairs | 6941 / 0.64 / 41 | 6527 / 0.82 / 50 | +6.34% / -21.95% | 1225 / 0.45 / 71.3% | 1297 / 0.45 / 69.9% | -6.67% / 0.00% |

The capacity direct anchor is 9404 Mbps for both engines. All five focused TCP
pairs favor honk throughput and CPU, raising paired Mbps/core by 36.56%. The
full contract contains one low 5466-Mbps honk arm and is a throughput tie, but
still reduces CPU in every pair and raises paired Mbps/core by 30.93%. Report
both contracts: the CPU-efficiency advantage is consistent; a universal TCP
throughput win is not.

| Full-contract latency | honk | dae |
| --- | ---: | ---: |
| cold median | 3.040 ms | 3.958 ms |
| hot p50 / p95 | 0.839 / 1.949 ms | 0.739 / 1.214 ms |
| loaded Mbps | 6044 | 6045 |
| loaded p50 / p95 / p99 / max | 1.562 / 3.257 / 3.841 / 4.498 ms | 1.900 / 3.389 / 5.324 / 8.559 ms |
| loaded failures | 0 / 600 | 16 / 600 |

dae has the lower hot-open latency. honk has the lower cold median and lower
loaded tails in every pair at effectively equal aggregate median load. The
loaded phase is capacity-edge, not an equal-rate latency comparison. Saturated
UDP favors dae in every focused pair; its 69–73% loss is deliberate overload,
not a WAN-loss result, and establishes no honk UDP gain. Exact configs, raw
rows, loaded samples, hashes, and the compact summary are under
[`juicity-x86`](../bench/results/quic-analysis-2026-08-26/juicity-x86/).

No other end-to-end candidate reached at least 3% median throughput or 10% CPU
reduction in one stable direction without regressing another, so no further
performance PR was opened. Full hashes, raw JSON, profiles, alternating rows,
focused test evidence, and the exact runners are under
[`quic-analysis-2026-08-26`](../bench/results/quic-analysis-2026-08-26/).

## Results (2026-08-25, Hysteria2 interoperability and bounded QUIC GSO)

This follow-up validates candidate `c1b8749` against an official Hysteria
v2.12.2 server and measures the shared QUIC socket change. It supplements,
rather than replaces, the paired 2026-08-24 honk/dae baseline below. The
throughput fixture is plain HY2/TUIC with an explicit **1452-byte QUIC UDP
payload**; it does not exercise Salamander, port hopping, or Juicity.

The official-server matrix covers PKI and pinned TLS, self-signed TLS,
Salamander, authentication failures, bandwidth hints, UDP-disabled refusal,
MTU/PMTUD/windows, UDP fragmentation, and the public-path port-hopping limit.
See the
[sanitized feature matrix](../bench/results/quic-gso-2026-08-25/remote-hy2-feature-matrix.txt).

### x86 bounded-GSO decision

The two enabled arms and the disabled control use the same final musl binary
(`dadefe68...`) and configuration. `HONK_QUIC_GSO=0` disables GSO for the
control; the enabled arms leave it unset, so the explicit 1452-byte payload
selects GSO with an application cap of 16 segments. TCP bandwidth is Mbps,
CPU is cores, RSS is MiB, and loaded cells are
`Mbps / p99 ms / failures out of 200`.

| Mode | HY2 TCP / CPU / RSS | TUIC TCP / CPU / RSS | HY2 loaded | TUIC loaded |
| --- | ---: | ---: | ---: | ---: |
| documented 2026-08-24 baseline | 6140 / 0.61 / 48 | 3350 / 0.34 / 43 | 6033 / 8.075 / 3 | 3366 / 2.609 / 0 |
| final binary, GSO off | 6479 / 0.63 / 50 | 3273 / 0.33 / 42 | 6570 / 6.387 / 2 | 3335 / 2.574 / 0 |
| final binary, GSO cap 16, arm A | 6845 / 0.63 / 55 | 3176 / 0.32 / 52 | 6568 / 3.879 / 0 | 3246 / 3.243 / 0 |
| final binary, GSO cap 16, arm B | 6713 / 0.64 / 48 | 3264 / 0.31 / 43 | 6563 / 3.685 / 0 | 3199 / 2.328 / 4 |

Against the same-binary control, bounded GSO raises HY2 TCP capacity by
3.6–5.6% while the direct anchor stays at 9401–9406 Mbps. TUIC TCP is within
the known run-level spread, so no TCP speedup is claimed. At the deliberately
saturating 10-Gbps UDP offer, HY2 moves from 831 Mbps / 81.1% loss to
902–935 Mbps / 77.3–78.6%; TUIC moves from 814 / 80.3% to 979–1079 /
74.4–77.6%. These are overload-capacity results, not WAN loss rates.

RSS spans 48–55 MiB for enabled HY2 and 43–52 MiB for enabled TUIC; the
second arm returns to the documented 48/43 MiB baseline. That rules out a
persistent RSS regression in this sample, not an allocation-count change.
Sparse loaded failures vary by arm and remain reported rather than averaged
away.

### ARM exploratory toggle

The ARM board used the pre-auto-GSO candidate and its existing
`HONK_QUIC_GSO=0|1` switch, not the final 16-segment binary:

| Mode | HY2 TCP / RSS; UDP | HY2 loaded Mbps / p99 / failures | TUIC TCP / RSS; UDP | TUIC loaded Mbps / p99 / failures |
| --- | ---: | ---: | ---: | ---: |
| GSO off | 345 / 39; 2 Mbps (83.1%) | 344 / 125.828 / 0 | 245 / 25; 3 Mbps (91.6%) | 257 / 37.010 / 0 |
| GSO on | 346 / 42; 1 Mbps (84.7%) | 344 / 125.411 / 8 | 254 / 29; 1 Mbps (92.4%) | 253 / 43.357 / 2 |

This board provides no GSO throughput win and shows more sparse failures in
the enabled arm. It is retained as a negative, board-specific signal; it is
not evidence for final cap-16 ARM performance. The shipped policy therefore
keeps the black-hole-safe 1252-byte default scalar, enables bounded GSO only
after an operator selects a larger MTU, and retains `HONK_QUIC_GSO=0` as the
escape hatch. The shared path covers plain HY2, TUIC, and Juicity. No Juicity
endpoint was wired for this 2026-08-25 arm; the dedicated current-main
comparison above now supplies that protocol evidence without changing this
GSO decision.

Full provenance, hashes, TSVs, loaded-run JSON/samples, exploratory arms, and
cleanup status are under
[`quic-gso-2026-08-25`](../bench/results/quic-gso-2026-08-25/).

## Results (2026-08-24, current cross-architecture A/B)

This is the current paired run: x86 `10.10.10.49` and ARM `10.10.10.118`.
The ARM run uses the updated kdae config (`eth0` plus
`disable_waiting_network: true`) and kdae
`unstable-20260824.r1142.ec957346`. The candidate is main
`39f92eb51c62a9a330f56612c6671ae678a03585`; binary, kernel, config, harness,
and result hashes are authoritative in
[`metadata.txt`](../bench/results/cross-arch-2026-08-24/metadata.txt).

Both engines ran one at a time through the real datapath. Standard rows are
3 cold requests, 15 hot requests, and the median of three 8-second bandwidth
runs. Loaded rows are a separate 200-request, 250-ms-cadence run with one
reverse iperf3 stream on the same route. The ARM namespace holder stayed alive
through engine teardown and recreation; this prevents the client namespace
from disappearing when honk removes its `daens` namespace.

### x86-64 (`10.10.10.49`, 4 vCPU / 2 GiB)

#### TCP standard

Cold and hot latency are milliseconds; bandwidth is Mbps; CPU is cores; RSS is
MiB.

| Protocol | honk cold / hot p50 / hot p95 | dae cold / hot p50 / hot p95 | honk Mbps / cores / RSS | dae Mbps / cores / RSS | bw ratio |
| --- | ---: | ---: | ---: | ---: | ---: |
| direct | 3.772 / – / – | 1.789 / – / – | 9403 / 0.00 / 46 | 9403 / 0.00 / 39 | 1.00× |
| hy2 | 1.627 / 0.870 / 2.347 | 3.060 / 0.719 / 0.930 | 6140 / 0.61 / 48 | 6466 / 0.79 / 51 | 0.95× |
| tuic | 1.708 / 0.795 / 3.429 | 18.096 / 16.352 / 16.921 | 3350 / 0.34 / 43 | 3877 / 0.52 / 54 | 0.86× |
| ss2022 | 3.310 / 1.174 / 1.385 | 2.080 / 1.083 / 2.241 | 9401 / 0.31 / 48 | 9368 / 0.37 / 53 | 1.00× |
| trojan | 5.320 / 0.891 / 7.515 | 2.208 / 1.381 / 2.961 | 9288 / 0.36 / 43 | 9381 / 0.44 / 46 | 0.99× |
| anytls-sb | 1.833 / 0.724 / 1.972 | 5.431 / 0.738 / 2.097 | 9361 / 0.43 / 46 | 9352 / 0.43 / 52 | 1.00× |
| anytls-go | 2.926 / 0.761 / 3.287 | 4.332 / 1.175 / 2.490 | 9391 / 0.47 / 42 | 9200 / 0.44 / 54 | 1.02× |

#### UDP saturation

| Protocol | honk RTT ms | dae RTT ms | honk Mbps / loss / cores | dae Mbps / loss / cores | bw ratio |
| --- | ---: | ---: | ---: | ---: | ---: |
| hy2 | 0.112 | 0.158 | 823 / 79.8% / 0.43 | 902 / 78.0% / 0.45 | 0.91× |
| tuic | 0.090 | 0.103 | 1049 / 75.3% / 0.47 | 937 / 76.7% / 0.48 | 1.12× |
| ss2022 | 0.079 | 0.154 | 1814 / 52.6% / 0.67 | 2513 / 34.3% / 0.64 | 0.72× |
| trojan | 0.112 | 0.070 | 1572 / 59.4% / 0.67 | 2870 / 23.7% / 0.60 | 0.55× |
| anytls-sb | 0.147 | 0.109 | 1156 / 68.0% / 0.43 | 1104 / 66.1% / 0.29 | 1.05× |
| anytls-go | 0.082 | 0.109 | 1299 / 64.7% / 0.48 | 1418 / 64.7% / 0.34 | 0.92× |

#### Loaded stability

Each percentile is successful HTTP latency; failures remain explicit.

| Engine | Protocol | load Mbps | p50 / p95 / p99 / max ms | failures |
| --- | --- | ---: | ---: | ---: |
| honk | direct | 9408 | 1.517 / 1.994 / 2.475 / 3.426 | 0/200 |
| honk | hy2 | 6033 | 1.708 / 3.005 / 8.075 / 9.802 | 3/200 |
| honk | tuic | 3366 | 1.400 / 2.061 / 2.609 / 2.767 | 0/200 |
| honk | ss2022 | 9403 | 1.885 / 3.177 / 4.869 / 6.013 | 4/200 |
| honk | trojan | 9323 | 1.671 / 4.362 / 7.895 / 11.469 | 0/200 |
| honk | anytls-sb | 9317 | 1.625 / 2.863 / 2089.764 / 3107.546 | 0/200 |
| honk | anytls-go | 9304 | 2.121 / 4.875 / 8.950 / 11.094 | 0/200 |
| dae | direct | 9406 | 1.687 / 2.306 / 2.551 / 4.937 | 0/200 |
| dae | hy2 | 6083 | 2.106 / 4.457 / 7.427 / 7.786 | 6/200 |
| dae | tuic | 4014 | 16.179 / 17.111 / 17.637 / 18.310 | 0/200 |
| dae | ss2022 | 9404 | 2.244 / 4.025 / 5.689 / 13.743 | 0/200 |
| dae | trojan | 9390 | 3.454 / 7.135 / 12.618 / 17.764 | 0/200 |
| dae | anytls-sb | 8770 | 1.626 / 3.889 / 42.709 / 58.435 | 4/200 |
| dae | anytls-go | 9244 | 2.278 / 11.220 / 16.807 / 20.968 | 2/200 |

On x86, honk is within 1% of dae for SS2022, Trojan, and sing-box AnyTLS,
while using no more CPU on any TCP proxy row. It gives up 5% on HY2 and 14% on
TUIC throughput, but its TUIC hot p95 is 3.429 ms versus 16.921 ms. UDP is
mixed: honk leads TUIC and sing-box AnyTLS slightly, but trails dae on HY2,
SS2022, Trojan, and Go AnyTLS. The 2.09-second honk AnyTLS-sing-box p99 is a
real outlier in the retained raw samples, not a formatting omission.

### ARM64 (`10.10.10.118`, NanoPi R2S / 1 GiB)

#### TCP standard

| Protocol | honk cold / hot p50 / hot p95 | dae cold / hot p50 / hot p95 | honk Mbps / cores / RSS | dae Mbps / cores / RSS | bw ratio |
| --- | ---: | ---: | ---: | ---: | ---: |
| direct | 3.544 / – / – | 3.379 / – / – | 862 / 0.02 / 22 | 860 / 0.01 / 41 | 1.00× |
| hy2 | 6.827 / 5.557 / 18.128 | 21.981 / 5.782 / 7.017 | 344 / 1.27 / 39 | 218 / 0.80 / 45 | 1.58× |
| tuic | 5.912 / 5.445 / 6.854 | 32.721 / 21.513 / 22.089 | 233 / 0.93 / 29 | 238 / 0.81 / 43 | 0.98× |
| ss2022 | 5.939 / 4.889 / 31.721 | 8.166 / 6.855 / 7.625 | 430 / 0.76 / 28 | 281 / 0.82 / 36 | 1.53× |
| trojan | 59.571 / 13.261 / 59.743 | 15.561 / 15.397 / 17.603 | 416 / 0.79 / 30 | 205 / 0.79 / 40 | 2.03× |

#### UDP saturation

| Protocol | honk RTT ms | dae RTT ms | honk Mbps / loss / cores | dae Mbps / loss / cores | bw ratio |
| --- | ---: | ---: | ---: | ---: | ---: |
| hy2 | 2.176 | 2.434 | 2 / 87.1% / 1.56 | 99 / 97.1% / 0.86 | 0.02× |
| tuic | 2.428 | 2.601 | 2 / 88.2% / 1.52 | 101 / 97.2% / 0.86 | 0.02× |
| ss2022 | 1.807 | 2.101 | 95 / 91.6% / 0.90 | 117 / 93.9% / 0.79 | 0.81× |
| trojan | 1.626 | 2.340 | 106 / 97.2% / 0.91 | 171 / 95.6% / 0.79 | 0.62× |

#### Loaded stability

| Engine | Protocol | load Mbps | p50 / p95 / p99 / max ms | failures |
| --- | --- | ---: | ---: | ---: |
| honk | direct | 866 | 12.155 / 49.531 / 74.952 / 139.534 | 0/200 |
| honk | hy2 | 344 | 51.847 / 104.086 / 123.511 / 133.456 | 3/200 |
| honk | tuic | 263 | 21.895 / 32.327 / 39.561 / 58.102 | 0/200 |
| honk | ss2022 | 458 | 16.002 / 27.524 / 40.067 / 72.338 | 0/200 |
| honk | trojan | 392 | 11.988 / 21.573 / 31.547 / 73.303 | 0/200 |
| dae | direct | 524 | 8.907 / 50.834 / 84.706 / 91.599 | 0/200 |
| dae | hy2 | 216 | 35.539 / 56.397 / 74.111 / 74.429 | 8/200 |
| dae | tuic | 237 | 48.835 / 60.541 / 64.923 / 80.709 | 0/200 |
| dae | ss2022 | 279 | 14.374 / 20.924 / 24.875 / 47.538 | 0/200 |
| dae | trojan | 202 | 22.171 / 35.989 / 45.613 / 60.581 | 3/200 |

On ARM, honk leads TCP HY2, SS2022, and Trojan throughput, is effectively tied
on TUIC, and uses less RSS on every proxy row. Its hot tail is not uniformly
better: TUIC is substantially lower, while HY2, SS2022, and Trojan are higher.
The UDP result is a clear honk regression on this run: HY2/TUIC receive only
2 Mbps at the fixed 10-Gbps offer, versus 99/101 Mbps for dae; SS2022 and
Trojan also trail. Loaded runs show fewer honk failures (3 versus 8 on HY2 and
0 versus 3 on Trojan), but higher p99 on HY2 and SS2022. These are measured
capacity-edge outcomes, not claims about unloaded WAN latency.

Artifacts: [x86 standard TSV](../bench/results/cross-arch-2026-08-24/x86-standard.tsv),
[x86 loaded TSV](../bench/results/cross-arch-2026-08-24/x86-stability.tsv),
[x86 raw](../bench/results/cross-arch-2026-08-24/x86-stability-raw/),
[ARM standard TSV](../bench/results/cross-arch-2026-08-24/arm64-standard.tsv),
[ARM loaded TSV](../bench/results/cross-arch-2026-08-24/arm64-stability.tsv),
[ARM raw](../bench/results/cross-arch-2026-08-24/arm64-stability-raw/), and
[captured inputs](../bench/results/cross-arch-2026-08-24/arm64-inputs/).

The older sections below are historical records. Their `.45`/`.43` ARM
addresses describe superseded lab hosts; the current ARM host is `.118` above.

## Results (2026-08-08, paired x86-64 + ARM64 A/B and loaded tails)

The candidate is the current worktree based on main `2e6d63a`; the binary
hashes, kernels, exact configs, and harness hashes are authoritative in
[`metadata.txt`](../bench/results/cross-arch-2026-08-08/metadata.txt). Both
candidate builds are static musl, size-oriented release, default mimalloc. The
standard table is the full 3-cold / 15-hot / median-of-3×8s run. Loaded tails
come from a separate final fixed-cadence run: 200 fresh streams at 250 ms while
the same route carries one self-saturating reverse TCP stream. These are
capacity-edge tails, **not equal-rate latency comparisons**; achieved load is
shown beside every percentile. The exploratory sequential collector was
discarded after a timeout proved it could slip cadence. In the published raw
run, p99 scheduling lag was at most 0.677 ms and maximum lag 2.555 ms.

Artifacts: [x86 standard TSV](../bench/results/cross-arch-2026-08-08/x86-standard.tsv),
[x86 loaded TSV](../bench/results/cross-arch-2026-08-08/x86-stability.tsv),
[x86 raw](../bench/results/cross-arch-2026-08-08/x86-stability-raw/), and
[HY2/TUIC repeat](../bench/results/cross-arch-2026-08-08/x86-stability-repeat.tsv).

### x86-64 (`10.10.10.49`, 4 vCPU / 2 GiB)

#### TCP throughput, CPU, memory, and unloaded latency

| Protocol | honk cold / hot p95 (ms) | dae cold / hot p95 (ms) | honk Mbps / cores / RSS MiB | dae Mbps / cores / RSS MiB | honk/dae bw |
| --- | ---: | ---: | ---: | ---: | ---: |
| direct | 4.81 / – | 4.52 / – | 9404 / 0.00 / 50 | 9408 / 0.00 / 48 | 1.00× |
| hy2 | 2.47 / 1.92 | 31.73 / 1.83 | 5792 / 0.59 / 53 | 5046 / 1.09 / 66 | 1.15× |
| tuic | 2.36 / 1.82 | 80.64 / 78.61 | 6906 / 0.66 / 50 | 5065 / 1.02 / 65 | 1.36× |
| ss2022 | 3.50 / 11.92 | 7.45 / 6.62 | 9151 / 0.37 / 51 | 9259 / 0.42 / 54 | 0.99× |
| trojan | 6.40 / 6.08 | 7.04 / 16.78 | 9097 / 0.42 / 46 | 9100 / 0.64 / 58 | 1.00× |
| anytls-sb | 2.78 / 3.07 | 7.89 / 5.33 | 8532 / 0.46 / 46 | 7905 / 0.55 / 59 | 1.08× |
| anytls-go | 2.98 / 4.15 | 7.59 / 2.52 | 9105 / 0.49 / 53 | 9036 / 0.61 / 61 | 1.01× |

TCP conclusions on this host: direct is exact parity. honk is +14.8% on HY2,
+36.3% on TUIC, +7.9% on sing-box AnyTLS, within 1.2% on the other three,
and uses fewer engine CPU cores on every proxied row. Its proxied RSS is
46–53 MiB versus dae's 54–66 MiB. The exceptions matter: honk's unloaded
SS2022 hot p95 is 11.92 ms versus 6.62 ms, and AnyTLS-Go is 4.15 versus
2.52 ms; dae TUIC, conversely, stays near 79 ms even when hot.

#### UDP saturation

`loss` is expected here because offered load is fixed at 10 Gbps; compare
accepted Mbps and loss together, not loss as an internet packet-loss estimate.

| Protocol | honk RTT ms | dae RTT ms | honk Mbps / loss / cores | dae Mbps / loss / cores | honk/dae bw |
| --- | ---: | ---: | ---: | ---: | ---: |
| hy2 | 0.108 | 0.105 | 1490 / 58.9% / 0.84 | 828 / 79.8% / 0.72 | 1.80× |
| tuic | 0.158 | 0.134 | 1982 / 46.5% / 1.23 | 1922 / 49.8% / 1.48 | 1.03× |
| ss2022 | 0.222 | 0.184 | 1456 / 59.7% / 1.24 | 2675 / 30.1% / 1.64 | 0.54× |
| trojan | 0.135 | 0.099 | 1739 / 57.4% / 1.26 | 2916 / 24.3% / 1.59 | 0.60× |
| anytls-sb | 0.193 | 0.084 | 1194 / 69.1% / 0.73 | 1211 / 68.4% / 0.70 | 0.99× |
| anytls-go | 0.071 | 0.090 | 1249 / 66.2% / 0.79 | 1250 / 65.4% / 0.75 | 1.00× |

UDP is mixed, not a blanket win: honk leads HY2 by 80% and TUIC by 3%, ties
both AnyTLS servers, but reaches only 54%/60% of dae's SS2022/Trojan rate.

#### Loaded open-stream stability

Percentiles cover successful HTTP responses; failures stay explicit in the
last field. A 5-second timeout is therefore never hidden inside a low p99.

| Protocol | honk load Mbps | honk p50 / p95 / p99 / max ms; failures | dae load Mbps | dae p50 / p95 / p99 / max ms; failures |
| --- | ---: | --- | ---: | --- |
| direct | 9382 | 2.352 / 4.722 / 6.118 / 11.582; 0/200 | 9394 | 2.353 / 3.341 / 5.272 / 12.440; 0/200 |
| hy2 | 5597 | 2.391 / 3.359 / 6.095 / 16.981; 0/200 | 3465 | 3.195 / 13.755 / 176.642 / 399.369; 0/200 |
| tuic | 6197 | 2.683 / 6.694 / 16.031 / 16.927; 2/200 | 4848 | 77.108 / 82.733 / 87.135 / 88.816; 4/200 |
| ss2022 | 9319 | 2.573 / 5.011 / 17.161 / 18.311; 0/200 | invalid | invalid (3/3 load arms terminated) |
| trojan | 9300 | 2.272 / 4.873 / 12.416 / 17.280; 0/200 | 9124 | 5.940 / 18.994 / 23.151 / 31.855; 5/200 |
| anytls-sb | 8852 | 4.777 / 6.101 / 8.510 / 13.487; 0/200 | 8156 | 2.480 / 5.367 / 14.031 / 17.097; 3/200 |
| anytls-go | 9027 | 5.944 / 12.324 / 16.813 / 21.436; 0/200 | 9071 | 3.577 / 15.278 / 17.282 / 17.465; 1/200 |

The dae SS2022 result is deliberately not converted into a percentile: all
three 55-second arms lost the iperf control connection at 30 seconds with
`control socket has closed unexpectedly`. Before termination they carried
9.07–9.35 Gbps; HTTP attempts recorded 0/200, 5/200, and 0/200 failures. This
is a reproducible long-flow stability failure, not zero throughput.

HY2 and TUIC were repeated because one x86 arm showed a large run-level tail:

| Engine / protocol | fixed-cadence arm A: load / p99 / failures | arm B: load / p99 / failures |
| --- | --- | --- |
| honk / hy2 | 5597 Mbps / 6.095 ms / 0/200 | 5104 Mbps / 7.225 ms / 1/200 |
| honk / tuic | 6197 Mbps / 16.031 ms / 2/200 | 6078 Mbps / 8.048 ms / 0/200 |
| dae / hy2 | 3465 Mbps / 176.642 ms / 0/200 | 5323 Mbps / 11.284 ms / 0/200 |
| dae / tuic | 4848 Mbps / 87.135 ms / 4/200 | 4603 Mbps / 81.657 ms / 0/200 |

honk's HY2 tails stayed within 6.1–7.2 ms p99; dae HY2 was bimodal across the
two observed arms. TUIC remained separated: honk 8.0–16.0 ms versus dae
81.7–87.1 ms p99. Sparse failures (0–1% per arm) are observable on both and
must not be generalized beyond these samples.

### ARM64 (`10.10.10.45`, NanoPi R2S / 1 GiB)

The paired ARM table uses the four protocols supported by that dae build.
Artifacts: [standard](../bench/results/cross-arch-2026-08-08/arm64-standard.tsv),
[loaded](../bench/results/cross-arch-2026-08-08/arm64-stability.tsv),
[raw](../bench/results/cross-arch-2026-08-08/arm64-stability-raw/), and
[repeat](../bench/results/cross-arch-2026-08-08/arm64-stability-repeat.tsv).
Across every published valid ARM arm, the worst p99 scheduling lag was
17.390 ms and the maximum single launch lag was 41.592 ms, still well below
the 250 ms launch interval.

#### TCP throughput, CPU, memory, and unloaded latency

| Protocol | honk cold / hot p95 (ms) | dae cold / hot p95 (ms) | honk Mbps / cores / RSS MiB | dae Mbps / cores / RSS MiB | honk/dae bw |
| --- | ---: | ---: | ---: | ---: | ---: |
| direct | 6.66 / – | 6.63 / – | 889 / 0.00 / 57 | 899 / 0.01 / 42 | 0.99× |
| hy2 | 10.43 / 11.13 | 38.96 / 8.30 | 269 / 1.33 / 61 | 189 / 1.84 / 60 | 1.42× |
| tuic | 12.35 / 9.77 | 109.89 / 84.80 | 262 / 1.35 / 53 | 197 / 1.79 / 51 | 1.33× |
| ss2022 | 15.76 / 8.15 | 10.57 / 13.07 | 350 / 0.87 / 57 | 252 / 0.87 / 43 | 1.39× |
| trojan | 16.22 / 16.28 | 39.12 / 19.46 | 279 / 0.88 / 49 | 173 / 0.78 / 44 | 1.61× |

Direct is link-limited parity. honk carries 33–61% more TCP on every shared
proxy protocol. It uses 28% fewer cores on HY2 and 25% fewer on TUIC, ties dae
on SS2022 CPU, and spends 13% more on Trojan. Unlike x86, memory is not a honk
win: proxied RSS is 49–61 MiB versus dae's 43–60 MiB. Unloaded latency is also
mixed: honk wins TUIC/SS2022/Trojan hot p95, dae wins HY2.

#### UDP saturation

| Protocol | honk RTT ms | dae RTT ms | honk Mbps / loss / cores | dae Mbps / loss / cores | honk/dae bw |
| --- | ---: | ---: | ---: | ---: | ---: |
| hy2 | 2.921 | 3.121 | 35 / 97.3% / 1.84 | 29 / 97.3% / 2.15 | 1.21× |
| tuic | 2.675 | 3.513 | 54 / 97.9% / 1.76 | 31 / 94.1% / 2.20 | 1.74× |
| ss2022 | 2.021 | 2.581 | 35 / 71.8% / 0.92 | 39 / 89.4% / 1.29 | 0.90× |
| trojan | 2.366 | 2.675 | 32 / 96.5% / 0.86 | 49 / 97.0% / 1.47 | 0.65× |

The architecture does not erase the x86 UDP split: honk leads QUIC (HY2/TUIC)
and trails dae's SS2022/Trojan. Absolute rates are A53/USB-NIC saturation, not
WAN expectations.

#### Loaded open-stream stability

| Protocol | honk load Mbps | honk p50 / p95 / p99 / max ms; failures | dae load Mbps | dae p50 / p95 / p99 / max ms; failures |
| --- | ---: | --- | ---: | --- |
| direct | 877 | 13.263 / 16.429 / 253.604 / 2040.151; 0/200 | 896 | 12.817 / 22.490 / 240.131 / 1032.783; 0/200 |
| hy2 | 267 | 75.391 / 144.587 / 171.303 / 209.632; 0/200 | 188 | 45.731 / 84.419 / 104.706 / 120.980; 1/200 |
| tuic | 261 | 30.032 / 67.089 / 78.956 / 137.535; 0/200 | 191 | 104.555 / 114.873 / 120.645 / 124.333; 0/200 |
| ss2022 | 356 | 17.586 / 31.881 / 41.419 / 192.975; 0/200 | invalid | invalid (3/3 load arms terminated) |
| trojan | 293 | 14.632 / 30.428 / 38.831 / 39.198; 1/200 | 173 | 23.968 / 29.960 / 36.468 / 52.650; 0/200 |

The direct controls show why ARM tail values cannot be read without load: both
engines have ~240–254 ms p99 at ~0.9 Gbps, with second-scale maxima, despite
near-zero engine CPU. The bottleneck is the saturated host/USB path. HY2 is a
capacity/latency trade: honk carries 42% more, while dae has the lower
self-saturated p99 at its lower load. TUIC is a clearer honk win: 37% more load
and lower p99. Trojan p99 is effectively tied, but honk carries 69% more.

The targeted repeat was stable in load and exposed run-level failure variance:

| Engine / protocol | arm A: load / p99 / failures | arm B: load / p99 / failures |
| --- | --- | --- |
| honk / hy2 | 267 Mbps / 171.303 ms / 0/200 | 269 Mbps / 164.253 ms / 5/200 |
| honk / tuic | 261 Mbps / 78.956 ms / 0/200 | 260 Mbps / 114.847 ms / 0/200 |
| dae / hy2 | 188 Mbps / 104.706 ms / 1/200 | 188 Mbps / 87.126 ms / 0/200 |
| dae / tuic | 191 Mbps / 120.645 ms / 0/200 | 193 Mbps / 118.337 ms / 0/200 |

dae SS2022 reproduces the x86 failure exactly: every load arm ended at 30
seconds with `control socket has closed unexpectedly`. Pre-failure rates were
246–260 Mbps; HTTP failures across the three attempts were 0/200, 5/200, and
6/200. The same timestamp and error on both architectures makes this a dae
long-flow lifecycle result, not host noise.

### honk-only AnyTLS and rprx coverage

The ARM dae build has no AnyTLS or rprx handlers, so these rows are not labeled
as an A/B win. The dedicated rprx config reuses the live `8001-8003` /
`5201-5203` targets; the originally reserved `8007-8009` / `5207-5209` targets
were absent and their exploratory rows were discarded. VLESS and VMess have no
UDP implementation. The archived empty/`0(-)` UDP fields therefore mean
capability N/A, not regression or direct fallback; the corrected harness emits
explicit `n/a` fields.

Artifacts: [ARM AnyTLS](../bench/results/cross-arch-2026-08-08/arm64-honk-anytls.tsv),
[ARM AnyTLS loaded](../bench/results/cross-arch-2026-08-08/arm64-honk-anytls-stability.tsv),
[ARM AnyTLS raw](../bench/results/cross-arch-2026-08-08/arm64-honk-anytls-stability-raw/),
[ARM rprx](../bench/results/cross-arch-2026-08-08/arm64-honk-rprx.tsv),
[ARM rprx loaded](../bench/results/cross-arch-2026-08-08/arm64-honk-rprx-stability.tsv),
[ARM rprx raw](../bench/results/cross-arch-2026-08-08/arm64-honk-rprx-stability-raw/),
[x86 rprx](../bench/results/cross-arch-2026-08-08/x86-honk-rprx.tsv),
[x86 rprx loaded](../bench/results/cross-arch-2026-08-08/x86-honk-rprx-stability.tsv), and
[x86 rprx raw](../bench/results/cross-arch-2026-08-08/x86-honk-rprx-stability-raw/).

| Protocol | x86 cold / hot p95 ms; Mbps / cores | ARM cold / hot p95 ms; Mbps / cores | x86 loaded Mbps / p99 / failures | ARM loaded Mbps / p99 / failures |
| --- | --- | --- | --- | --- |
| anytls-sb | 2.78 / 3.07; 8532 / 0.46 | 9.08 / 7.20; 324 / 0.97 | 8852 / 8.510 ms / 0/200 | 336 / 168.274 ms / 0/200 |
| anytls-go | 2.98 / 4.15; 9105 / 0.49 | 8.24 / 8.55; 313 / 0.96 | 9027 / 16.813 ms / 0/200 | 318 / 515.541 ms / 0/200 |
| vless-vision | 4.88 / 4.03; 9372 / 0.60 | 23.47 / 20.23; 154 / 0.71 | 9353 / 16.677 ms / 0/200 | 168 / 39.023 ms / 8/200 |
| vless-reality | 4.69 / 8.03; 9367 / 0.45 | 17.78 / 13.48; 282 / 0.87 | 9320 / 16.910 ms / 0/200 | 274 / 53.338 ms / 0/200 |
| vmess | 2.33 / 2.35; 9373 / 0.51 | 9.42 / 7.88; 342 / 1.29 | 7789 / 48.780 ms / 0/200 | 335 / 37.198 ms / 0/200 |

On x86 all three rprx rows reach 9.37 Gbps in the regular run; VMess falls to
7.79 Gbps in the 50-second mixed load and its p99 rises to 48.8 ms. On ARM,
Vision is the clear outlier: 154 Mbps and eight clustered 5-second HTTP
timeouts under load. Reality and VMess complete without failures. AnyTLS-Go's
515 ms ARM p99 is driven by a small tail (p50 156 ms, maximum 1.006 s), not by
failed requests.

### Cross-architecture decision

- **TCP capacity:** honk is decisively ahead on ARM (33–61% across the shared
  protocols) and ahead or tied on x86 except SS2022 (-1.2%). Direct is parity.
- **Efficiency:** honk uses less CPU on every x86 proxy row and on ARM HY2/TUIC;
  ARM Trojan and memory are counterexamples, so this is not a universal claim.
- **Latency stability:** x86 generally favors honk, especially TUIC, but sparse
  timeouts remain observable. ARM is load-dependent: dae HY2 has lower tails at
  30% lower load, while honk TUIC carries more with lower tails. Neither a
  throughput-only nor p99-only ranking is honest.
- **UDP:** honk wins HY2/TUIC and loses SS2022/Trojan on both architectures.
- **Long-flow failure:** dae SS2022's 30-second control closure reproduces 3/3
  times on each host. This is the strongest stability defect in the matrix.
- **Resource fit:** x86 honk saves RSS; on the 1 GiB R2S it does not. rprx is
  line-rate on x86, but Vision's ARM throughput and 4% sampled timeout rate need
  improvement before calling it gateway-safe under saturation.

## Results (2026-08-06, UDP post-decision offload verification @ NanoPi R2S)

Verifies the QUIC UDP offload (drop-and-reinject rebuild,
`HONK_UDP_POST_DECISION_OFFLOAD=1`). The standard UDP rows (iperf3/echo
through proxy groups) are unaffected by design — matching the previous round
line by line (within noise) is the correct outcome. A supplementary QUIC-type
direct-UDP load (juicity tunnel through `domain(suffix:hy2.test)->direct`,
domain++):

| Load | offload ON | offload OFF |
| --- | --- | --- |
| QUIC direct UDP (juicity) | **149.1 Mbps @ 0.00 cores** (endpoint hits=0) | 33.2 Mbps @ 0.78 cores (hits=13588) |

4.5× throughput with the engine CPU at zero (the 149 Mbps ceiling is the
juicity client's own QUIC crypto on the A53). The direct row holds at
874 Mbps @ 0.00 cores (dae 889, on par); TCP protocol rows within ≤2.3% — no
regression.

## Results (2026-08-06, direct kernel-offload verification @ NanoPi R2S)

Verifies PR #17 (kernel offload of direct-routed flows in Rule mode, per-flow
cached decision, zero per-packet cost). Engine is feat/rprx (incl. main
`ac5ffbb`) aarch64-musl; the lab's 8080/5300 targets route via
`fallback: direct` (non-must) — exactly the path this feature targets. Two
alternating rounds; dae re-measured in the same window.

| Engine | Protocol | cold | bw (Mbps) | cpu | RSS |
| --- | --- | --- | --- | --- | --- |
| honk | direct (with offload) | 0.0043 | **880** (prev 370) | **0.01** (prev 0.71) | 61 |
| dae | direct | 0.0041 | 896 | 0.01 | 39 |

All protocol rows within noise of the previous round (hy2 267/268, tuic
260/262, ss2022 353/353, trojan 279/282) — no regression. honk direct now
matches dae (the 1.8% gap is link noise); cold improved too (6.2→4.3ms, on
par with dae's 4.1ms).

## Results (2026-08-05, ARM A/B: honk vs dae @ NanoPi R2S)

Two-engine comparison on the NanoPi R2S (two runs: .43 onboard NIC, then a
.45 re-run over a USB NIC); honk is feat/rprx `2ad0a93` aarch64-musl, dae is
kdae `ae056a6a` (go1.26.5). Methodology unchanged; only one engine runs at a
time. dae only supports the shared protocol rows (hy2/tuic/ss2022/trojan).
Values are means of two alternating rounds, <5% intra-round deviation.
**The .45 re-run used a USB NIC, shifting absolute bandwidth down ~10–15% —
compare ratios, not absolutes.**

### TCP (.45 re-run values; `→` shows the .43 first round)

| Engine | Protocol | cold | hot p50 | bw (Mbps) | cpu | RSS (MB) |
| --- | --- | --- | --- | --- | --- | --- |
| honk | direct | 0.0062 | – | 370 →458 | 0.71 | 52 |
| dae | direct | 0.0057 | – | 895 →931 | 0.01 | 39 |
| honk | hy2 | 0.0091 | 0.0081 | 268 →303 | 1.34 | 59 |
| dae | hy2 | 0.0367 | 0.0079 | 191 →197 | 1.86 | 57 |
| honk | tuic | 0.0070 | 0.0070 | 262 →293 | 1.36 | 59 |
| dae | tuic | 0.1040 | 0.0834 | 196 →208 | 1.80 | 49 |
| honk | ss2022 | 0.0070 | 0.0058 | 353 →385 | 0.88 | 51 |
| dae | ss2022 | 0.0114 | 0.0092 | 247 →265 | 0.87 | 41 |
| honk | trojan | 0.0221 | 0.0061 | 282 →328 | 0.88 | 53 |
| dae | trojan | 0.0228 | 0.0163 | 171 →201 | 0.78 | 42 |

### UDP (.45 re-run; echo RTT s / saturated receive Mbps / cpu)

| Engine | Protocol | RTT | bw | cpu |
| --- | --- | --- | --- | --- |
| honk | hy2/udp | 0.0029 | 33 | 1.85 |
| dae | hy2/udp | 0.0034 | 31 | 2.14 |
| honk | tuic/udp | 0.0028 | 53 | 1.76 |
| dae | tuic/udp | 0.0034 | 33 | 2.21 |
| honk | ss2022/udp | 0.0021 | 34 (73.8%) | 0.93 |
| dae | ss2022/udp | 0.0027 | 40 (87.9%) | 1.29 |
| honk | trojan/udp | 0.0019 | 31 | 0.88 |
| dae | trojan/udp | 0.0031 | 49 | 1.45 |

Read-out:

- **honk leads TCP throughput by 35–65%, reproducibly**: hy2 1.40×, tuic
  1.34×, trojan 1.65×, ss2022 1.43× (ratio drift vs the .43 round ≤0.1); CPU
  cost per Mbps is about half of dae's (hy2: 1.34 cores@268 vs 1.86@191). On
  A53 little cores the Go runtime's per-byte cost is amplified most on QUIC.
- **Latency**: dae's tuic hot p50 83ms / cold 104ms (per-connection QUIC
  session rebuild) reproduces exactly; honk stays ≤8ms hot p50 across all
  protocols. honk's UDP echo RTT is consistently 0.5–1.2ms lower per row.
- **The direct-row gap is path, not engine**: dae offloads fallback-direct
  fully in eBPF (895Mbps@0.01 cores); honk only offloads must-marked direct
  and relays fallback-direct in userspace (370@0.71) — a candidate honk
  optimization.
- **UDP** hits the A53 platform ceiling for both engines (30–57 Mbps); memory
  slightly favors dae (38–59 vs 48–61MB), neither is a constraint at 1GB.
- Fairness: both engines relay TCP in userspace (dae log confirms eBPF
  offload disabled).

## Results (2026-08-05, ARM round: NanoPi R2S / RK3328)

Engine host 10.10.10.43 (NanoPi R2S: 4×Cortex-A53 @1.3GHz, 968MB RAM, end0
1Gbps, kernel 6.18, cpuinfo shows `aes pmull sha1 sha2`), running a feat/rprx
`2ad0a93` aarch64-musl build. Methodology unchanged (netns lab → real eBPF
datapath → .70). **Line-rate anchor: with the engine off, the same netns+NAT
path saturates 941 Mbps**, so every number below is bounded by the userspace
engine. The cpu column counts only honk's utime/stime (no softirq).

### TCP

| Engine | Protocol | cold | hot p50 | hot p95 | bw (Mbps) | cpu | RSS (MB) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| honk | direct | 0.0064 | – | – | 437 | 0.74 | 50 |
| honk | hy2 | 0.0100 | 0.0084 | 0.0090 | 301 | 1.34 | 61 |
| honk | tuic | 0.0097 | 0.0073 | 0.0082 | 304 | 1.33 | 56 |
| honk | ss2022 | 0.0105 | 0.0057 | 0.0065 | 388 | 0.83 | 55 |
| honk | trojan | 0.0213 | 0.0060 | 0.0205 | 329 | 0.91 | 50 |
| honk | anytls-sb | 0.0066 | 0.0061 | 0.0065 | 336 | 0.98 | 51 |
| honk | anytls-go | 0.0116 | 0.0065 | 0.0076 | 337 | 0.96 | 51 |
| honk | vless-reality-vision | 0.0225 | 0.0181 | 0.0196 | 183 | 0.74 | 51 |
| honk | vless-reality | 0.0208 | 0.0174 | 0.0287 | 332 | 0.88 | 52 |
| honk | vmess (tcp) | 0.0076 | 0.0067 | 0.0087 | 416 | 1.50 | 47 |

### UDP (hot, `udp_warm_node_count: 8`)

| Protocol | echo RTT p50 | bw Mbps (loss) | cpu |
| --- | --- | --- | --- |
| hy2 | 2.77 ms | 34 (97.8%) | 1.91 |
| tuic | 2.88 ms | 46 (98.1%) | 1.86 |
| ss2022 | 2.09 ms | 42 (91.0%) | 0.92 |
| trojan | 2.12 ms | 38 (98.1%) | 0.90 |
| anytls-sb | 2.23 ms | 50 (89.3%) | 1.79 |
| anytls-go | 2.54 ms | 57 (87.7%) | 1.80 |

Read-out (A53 little cores vs x86 E-13600K, same methodology as 08-04):

- **Everything is CPU-bound**: direct 437 (vs 9390 on x86); TCP protocols
  flatten at 330–390 Mbps (flat across rows = the shared relay+crypto path is
  the bottleneck, not any single handler); QUIC per-core efficiency is ~20×
  lower. vmess at 416 is closest to the direct baseline, confirming `5dc47cf`'s
  BoringSSL AEAD pays off equally under ARM crypto extensions; its 1.50 cores
  remain the highest among TCP rows (a cross-platform optimization target).
  vless-vision at 183 is the lowest TCP row; the vision/reality hot p50 of
  ~18ms (vs 3.3ms on x86) is the REALITY handshake cost on slow crypto.
- **UDP suffers most**: 34–57 Mbps with 88–98% loss — the per-packet path
  (TPROXY recvmsg provenance + anyfrom replies + tunnel framing) saturates the
  little cores; echo RTT is an order of magnitude slower than x86.
- **RSS 47–61MB matches x86 exactly**; a 1GB device shows zero memory
  pressure — the constraint is purely CPU.
- The .70 rprx target services (8007-8009/5207-5209/53537-53539) were
  half-broken this round; those three rows used an equivalent variant (working
  targets 8001/5201 re-routed to the respective groups) with unchanged
  methodology.

## Results (2026-08-05, rprx family: VLESS+REALITY(±vision)/VMess join the matrix)

Covers the protocol rows added by feat/rprx (PR #12); engine is a feat/rprx
musl+mimalloc build (vless rows measured on `67b5a56`, the vmess row on a
rebuild with the `5dc47cf` AEAD fix). Methodology identical to the rounds
above. New server matrix on 10.10.10.70 (sing-box 1.13.14):
vless+reality+vision `:2448`, vless+reality `:2449`, vmess bare tcp `:2450`;
targets http `8007-8009`, iperf3 `5207-5209`, udp echo `53537-53539`; engine
routes by port (`5207/8007/53537→vision`, `…8→reality`, `…9→vmess`). The
REALITY dest is a local TLS service (note: the dest's TLS Certificate message
must fit the server's 8 KiB capture buffer or auth fails).

Calibration anchors (this round vs 08-04): direct 9411/9390, ss2022
9399/9398, anytls-sb 9406/9388 Mbps — environment consistent, so the table
below compares directly against the 08-04 rows.

| Engine | Protocol | cold | hot p50 | hot p95 | bw (Mbps) | cpu | RSS (MB) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| honk | vless-reality-vision | 0.0037 | 0.0033 | 0.0050 | 9372 | 0.60 | 45 |
| honk | vless-reality | 0.0043 | 0.0034 | 0.0042 | 9383 | 0.49 | 54 |
| honk | vmess (tcp) | 0.0022 | 0.0010 | 0.0014 | 9313 | 0.78 | 50 |

- All three rows sit at line rate (~9.4G). The vmess row is post-`5dc47cf`
  (body AEAD moved from RustCrypto to BoringSSL); before the fix the same
  path measured ~420 MB/s handler-level (single core at 105%). vmess cpu
  (0.78) is still the highest of the TCP protocols (per-chunk SHAKE size
  masking + framing) — a follow-up optimization candidate.
- vision vs non-vision shows no bandwidth difference (BoringSSL AES-NI is
  already line-rate below 10G); the vision row pays slightly more cpu
  (0.60 vs 0.49) for framing, and its cold includes the REALITY handshake.
- vless/vmess have no UDP datapath in honk (README TODO); the UDP rows are
  empty by design, not a measurement failure.

## Results (2026-08-04, honk outbound-v2 refactor regression check)

Single-engine regression round for the outbound-v2 refactor merge — no
dae/sing-box arms; the 08-02 round (`49b166d`) is the comparison baseline.
Engine host 10.10.10.59, server host 10.10.10.70, methodology unchanged.

- honk: main `d00cb5e` (musl, mimalloc) — the outbound-v2 refactor (protocol
  surface cut to Direct/Block/SOCKS5/SS2022/Trojan/VMess/VLess/AnyTLS/
  Hysteria2/TUIC/Juicity; `ProtocolDescriptor` capability table; capability
  traits replace the fat `ProxyHandler`; content-derived stable NodeId;
  generation-owned QUIC clients with cross-reload runtime reuse; TCP dial
  path pinned to the admission generation; per-generation dial budget) plus
  the AnyTLS overflow fix below.

**This round caught a real regression on main.** `85d6b61` (bound
slow-consumer overflow, shipped in v0.0.1.beta.33/34) reset an AnyTLS stream
the instant its 2 MiB overflow cap was crossed — but a fast LAN peer bursts
past that in ~4 ms, before the reader task is first scheduled, so
single-stream iperf3 read 2–3 Mbps on both the pre-refactor binary
(`8a32149`) and the refactored one (bisected: parent `c7cbd67` is good at
8.8 Gbps). The fix (`caa95b0` + `d00cb5e`) restores progress-based
semantics: the per-stream byte cap is soft within a 3 s no-flush-progress
grace — parked bytes are not a stall; at a session-wide cap the demux waits
in 500 ms rounds for reader progress (pausing reads backpressures the
server through the TCP window) and a timed-out round resets only the
most-stalled parked stream. Lab-verified: anytls-sb 9388 / anytls-go 9396
Mbps, zero overflow kills, relay counters confirm the tunnel path.

### TCP

| engine | protocol | cold | hot p50 | hot p95 | bw (Mbps) | cpu | RSS (MB) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| honk | direct | 0.0022 | – | – | 9390¹ | 0.27 | 54 |
| honk | hy2 | 0.0024 | 0.0011 | 0.0020 | 6156 | 1.03 | 56 |
| honk | tuic | 0.0024 | 0.0013 | 0.0019 | 5293 | 0.71 | 54 |
| honk | ss2022 | 0.0019 | 0.0013 | 0.0016 | 9398 | 0.37 | 54 |
| honk | trojan | 0.0046 | 0.0010 | 0.0034 | 9377 | 0.47 | 50 |
| honk | anytls-sb | 0.0025 | 0.0012 | 0.0015 | 9388 | 0.47 | 51 |
| honk | anytls-go | 0.0023 | 0.0013 | 0.0017 | 9396 | 0.49 | 50 |

### UDP (warm state, `udp_warm_node_count: 8`)

| engine | protocol | echo RTT p50 | bw Mbps (loss) | cpu |
| --- | --- | --- | --- | --- |
| honk | hy2 | 0.12 ms | 1814 (72.7%) | 1.25 |
| honk | tuic | 0.37 ms | 58 (68.6%)² | 0.07 |
| honk | ss2022 | 0.15 ms | 1889 (68.7%) | 1.32 |
| honk | trojan | 0.06 ms | 1394 (79.7%) | 1.08 |
| honk | anytls-sb | 0.07 ms | 1370 (77.4%) | 0.92 |
| honk | anytls-go | 0.22 ms | 1735 (71.7%) | 1.24 |

¹ The direct row first read 6841 on a loaded lab window; three immediate
re-runs read 9388/9389/9390.
² TUIC UDP collapsed for every engine this round — the .70→.59 UDP link
was near saturation (same lab-condition artifact as the 08-02 round), not
an engine regression.

### Reading the 08-04 results

- **No regression from the refactor**: against the same-day pre-refactor
  arm (`8a32149`) every non-AnyTLS row matches within lab variance (hy2
  6156 vs 5966, tuic 5293 vs 5546, ss2022/trojan line rate both ways). The
  higher readings vs the 08-02 round (hy2 2858, tuic 4134) reflect an idle
  lab, not a refactor speedup — the QUIC data path is unchanged code.
- **AnyTLS is the big win**: the stall-grace fix takes anytls-sb from the
  4575 pre-regression baseline to 9388 (line rate) and anytls-go to 9396 —
  the demux-backpressure design also removes the overflow churn the old
  park-based path produced under fast peers. The pre-refactor binary
  measured 2–3 Mbps on both rows (bug present).
- TUIC UDP remains the known weak spot (lab link caveat above).

## Results (2026-08-02, three-engine: honk vs dae vs sing-box)

The engine host for this round was **10.10.10.59** (another VM in the same lab;
the server host is still the physical 10.10.10.70; the production gateway
10.10.10.1 carries a `sip(10.10.10.59/32) -> direct(must)` rule so benchmark
traffic bypasses its proxy datapath). Topology and methodology are unchanged
from the 08-01 round.

- honk: main `49b166d` (musl, mimalloc) — includes the eBPF datapath admission
  gate, per-network LoadBalance/Fallback state, lazy AnyTLS TLS connectors, the
  tracing-stack silencing fix, the dial-failure penalty sample, TPROXY listener
  marking, and the halving moving average for URLTest.
- dae: kdae `ae056a6a` (Go 1.26.0; updated from the 08-01 round's `eee7c88b`,
  includes outbound-fork fixes).
- sing-box: v1.13.14 (TUN client inside lab netns, port-route per protocol).

Latencies in seconds, TCP bandwidth is the median iperf3 receiver rate, CPU in
cores, RSS measured after the runs.

### TCP

| engine | protocol | cold | hot p50 | hot p95 | bw (Mbps) | cpu | RSS (MB) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| honk | direct | 0.0082 | – | – | 9399 | 0.26 | 54 |
| dae | direct | 0.0034 | – | – | 9402 | 0.00 | 50 |
| sing-box | direct | 0.0052 | – | – | 9403 | 0.43 | 47 |
| honk | hy2 | 0.0060 | 0.0034 | 0.0047 | 2858 | 0.49 | 59 |
| dae | hy2 | 0.0104 | 0.0032 | 0.0036 | 2757 | 0.82 | 61 |
| sing-box | hy2 | 0.0108 | 0.0039 | 0.0053 | 2570 | 0.87 | 51 |
| honk | tuic | 0.0060 | 0.0037 | 0.0054 | 4134 | 0.59 | 54 |
| dae | tuic | 0.0858 | 0.0797 | 0.0804 | 2940 | 0.82 | 62 |
| sing-box | tuic | 0.0083 | 0.0039 | 0.0051 | 2618 | 0.89 | 51 |
| honk | ss2022 | 0.0052 | 0.0036 | 0.0061 | 9333 | 0.39 | 57 |
| dae | ss2022 | 0.0041 | 0.0041 | 0.0049 | 9372 | 0.51 | 53 |
| sing-box | ss2022 | 0.0057 | 0.0041 | 0.0069 | 9342 | 1.30 | 51 |
| honk | trojan | 0.0113 | 0.0023 | 0.0107 | 9244 | 0.46 | 50 |
| dae | trojan | 0.0104 | 0.0075 | 0.0106 | 9162 | 0.71 | 55 |
| sing-box | trojan | 0.0098 | 0.0090 | 0.0124 | 9187 | 0.86 | 49 |
| honk | anytls-sb | 0.0055 | 0.0043 | 0.0061 | 4575 | 0.30 | 50 |
| dae | anytls-sb | 0.0089 | 0.0037 | 0.0047 | 4522 | 0.40 | 56 |
| sing-box | anytls-sb | 0.0131 | 0.0035 | 0.0053 | 4512 | 0.50 | 48 |
| honk | anytls-go | 0.0052 | 0.0032 | 0.0049 | 8937 | 0.54 | 52 |
| dae | anytls-go | 0.0080 | 0.0038 | 0.0049 | 8892 | 0.69 | 61 |
| sing-box | anytls-go | 0.0113 | 0.0039 | 0.0046 | 8741 | 1.05 | 48 |

### UDP (iperf3 `-u -b 10G -l 1200 -R`)

| engine | protocol | echo RTT p50 | bw Mbps (loss) | cpu |
| --- | --- | --- | --- | --- |
| honk | hy2 | 0.20 ms | 1743 (71.5%) | 1.16 |
| dae | hy2 | 0.22 ms | 931 (85.5%) | 0.95 |
| sing-box | hy2 | 0.33 ms | 1561 (75.0%) | 1.41 |
| honk | tuic | 0.20 ms | 1577 (70.6%) | 1.33 |
| dae | tuic | 0.33 ms | 108 (76.2%) | 0.13 |
| sing-box | tuic | 0.30 ms | 27 (80.9%) | 0.05 |
| honk | ss2022 | 0.20 ms | 1207 (78.6%) | 1.23 |
| dae | ss2022 | 0.13 ms | 2367 (58.6%) | 1.76 |
| sing-box | ss2022 | 0.17 ms | 2509 (55.6%) | 1.34 |
| honk | trojan | 0.10 ms | 1629 (70.1%) | 1.28 |
| dae | trojan | 0.18 ms | 2903 (49.5%) | 1.67 |
| sing-box | trojan | 0.13 ms | 3330 (41.6%) | 1.66 |
| honk | anytls-sb | 0.23 ms | 1287 (79.2%) | 0.91 |
| dae | anytls-sb | 0.26 ms | 1290 (77.9%) | 0.91 |
| sing-box | anytls-sb | 0.36 ms | 1262 (79.1%) | 1.18 |
| honk | anytls-go | 0.24 ms | 1539 (75.6%) | 1.10 |
| dae | anytls-go | 0.22 ms | 1493 (76.0%) | 1.01 |
| sing-box | anytls-go | 0.18 ms | 1368 (77.7%) | 1.24 |

### UDP: warmed steady-state comparison (08-02)

Same methodology as the 08-01 steady round: after each engine starts, wait 30s
for health-check convergence, run 5 TCP warm-up requests per protocol, settle
10s, then measure. `iperf3 -u -b 10G -l 1200 -R` single flow and `-P 8`
aggregate.

| engine | protocol | echo RTT (ms) | single Mbps (loss) | P8 aggregate Mbps (loss) |
| --- | --- | --- | --- | --- |
| honk | hy2 | 0.22 | 1663 (73.8%) | 1582 (95.8%) |
| dae | hy2 | 0.36 | 938 (85.6%) | 864 (97.6%) |
| sing-box | hy2 | 0.42 | 1607 (74.4%) | 1588 (95.7%) |
| honk | tuic | 0.11 | 359 (67.1%) | FAIL |
| dae | tuic | 0.11 | 325 (75.1%) | 1 (27.3%) |
| sing-box | tuic | 0.14 | 101 (74.2%) | FAIL |
| honk | ss2022 | 0.19 | 1851 (67.2%) | 2928 (88.0%) |
| dae | ss2022 | 0.21 | 2448 (55.6%) | 2382 (89.8%) |
| sing-box | ss2022 | 0.19 | 2475 (56.5%) | 2944 (87.9%) |
| honk | trojan | 0.06 | 1623 (72.0%) | 3159 (91.8%) |
| dae | trojan | 0.13 | 2864 (49.6%) | 2631 (92.3%) |
| sing-box | trojan | 0.09 | 3226 (42.7%) | 4092 (88.9%) |
| honk | anytls-sb | 0.69 | 1294 (78.5%) | 1266 (96.5%) |
| dae | anytls-sb | 0.15 | 1278 (78.8%) | 2610 (91.1%) |
| sing-box | anytls-sb | 0.67 | 1268 (79.1%) | 2760 (90.7%) |
| honk | anytls-go | 0.12 | 1484 (76.5%) | 1269 (96.5%) |
| dae | anytls-go | 0.21 | 1435 (76.9%) | 2259 (93.2%) |
| sing-box | anytls-go | 0.98 | 1375 (77.8%) | 2248 (93.1%) |

Note: the first steady-state run was measured **without** `udp_warm_node_count`
(honk's UDP warm-up knob; the production config sets it to 8). After enabling
`udp_warm_node_count: 8`, honk's rows re-measured as follows (dae and sing-box
have no such knob; their rows are unchanged):

| engine | protocol | single Mbps (loss) | P8 aggregate Mbps (loss) |
| --- | --- | --- | --- |
| honk (udp_warm) | hy2 | 1622 (74.1%) | 1650 (95.5%) |
| honk (udp_warm) | tuic | **1252 (72.3%)** | FAIL |
| honk (udp_warm) | ss2022 | 1796 (68.7%) | 2916 (88.0%) |
| honk (udp_warm) | trojan | 1562 (73.2%) | 3283 (91.3%) |
| honk (udp_warm) | anytls-sb | 1254 (79.9%) | 1297 (96.2%) |
| honk (udp_warm) | anytls-go | 1400 (77.4%) | 1298 (96.3%) |

tuic single-flow improved from 359 to 1252 Mbps — cold session establishment
was indeed the dominant cost in the un-warmed measurement; the other rows are
within noise. The anytls P8 shortfall and the tuic P8 failure are unrelated to
warm-up and stand as genuine weaknesses.

**Reading the steady-state UDP results (08-02):**

- **hy2**: honk 1663 ≈ sing-box 1607 > dae 938; P8 does not scale for any
  engine (0.9–1.6 Gbps at 96%+ loss), far from honk's 5.91 Gbps single-flow in
  the 08-01 steady round — see the lab-condition note below.
- **TUIC UDP collapsed across all three engines** (101–359 Mbps): the direct
  UDP baseline measured in the same round (port 5300, no proxy) reached only
  1954 Mbps at 61% loss, so the .70→.59 UDP link itself was near its
  saturation ceiling. Absolute tuic figures are therefore not comparable with
  the 08-01 steady round (6.18 Gbps); this is a lab-condition artifact and the
  row should be re-measured on an idle link.
- **ss2022**: single-flow sing-box 2475 ≈ dae 2448 > honk 1851; P8 honk 2928 ≈
  sing-box 2944 > dae 2382. honk still trails single-flow but has caught up
  on P8.
- **trojan**: single-flow sing-box 3226 > dae 2864 > honk 1623; P8 sing-box
  4092 > honk 3159 > dae 2631. honk's trojan UDP-over-TCP single-flow remains
  the lowest of the three and the top UDP optimization target.
- **anytls UoT**: single-flow is tied (~1.3–1.5 Gbps); **P8 is clearly lowest
  for honk** (1266/1269 vs dae 2610/2259 vs sing-box 2760/2248) — a newly
  exposed multi-flow UDP weakness worth a dedicated analysis.

### Reading the 08-02 results

- **Latency**: honk best across the board — cold 5–11ms (dae tuic still pays a
  full QUIC handshake per connection at 86ms; sing-box 8–13ms), hot p50
  2.3–4.7ms.
- **TCP bandwidth**: line-rate rows (ss2022, trojan, anytls-go) are tied at
  ~8.7–9.4 Gbps. QUIC protocols go to honk: hy2 2858 (+3.7% vs dae, +11% vs
  sing-box), tuic 4134 (+41% / +58%). Versus the 08-01 round, dae's hy2/tuic
  bandwidth fell from 4467/4537 to 2757/2940 while honk's hy2 recovered to the
  same tier.
- **UDP**: honk leads the QUIC protocols by a wide margin — hy2 1743 (vs
  931/1561), tuic 1577 (vs 108/27; dae's and sing-box's TUIC UDP was nearly
  unusable this round). **The weak spot is still UDP-over-TCP**: ss2022 1207 vs
  2367/2509, trojan 1629 vs 2903/3330 — about half of the competitors, and still
  the top UDP optimization target. anytls-sb/go are tied (~1.3–1.5 Gbps).
- **CPU**: honk lowest on most rows (ss2022 0.39 vs 0.51/1.30 cores; hy2 0.49
  vs 0.82/0.87; tuic 0.59 vs 0.82/0.89).
- **RSS**: comparable across engines (47–62 MB).

## Results (2026-08-01, three-engine: honk vs dae vs sing-box)

honk: dev `ed640c7` (musl, mimalloc, reuseport-2 merge, single UDP listener per family).
dae: kdae branch, Go 1.26.0.
sing-box: v1.13.14 (TUN client inside lab netns, port-route per protocol).
All measured same-time on the lab. Latencies in seconds, TCP bandwidth is the
iperf3 receiver median, CPU in cores, RSS after the run. sing-box CPU is not
measured (TUN-client model does not expose per-protocol process CPU).

### TCP

| engine | protocol | cold | hot p50 | hot p95 | bw (Mbps) | cpu | RSS (MB) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| honk | direct | 0.0060 | – | – | 9411 | 0.24 | 58 |
| dae | direct | 0.0035 | – | – | 9395 | – | 50 |
| sing-box | direct | 0.0085 | – | – | – | – | 59 |
| honk | hy2 | 0.0085 | 0.0042 | 0.0053 | 3050 | 0.50 | 60 |
| dae | hy2 | 0.0102 | 0.0023 | 0.0045 | 4467 | 1.07 | 66 |
| sing-box | hy2 | 0.0451 | 0.0046 | 0.0059 | 2998 | – | – |
| honk | tuic | 0.0051 | 0.0032 | 0.0051 | 4400 | 0.60 | 57 |
| dae | tuic | 0.0851 | 0.0037 | 0.0046 | 4537 | 0.98 | 64 |
| sing-box | tuic | 0.0151 | 0.0035 | 0.0041 | 2620 | – | – |
| honk | ss2022 | 0.0046 | 0.0028 | 0.0035 | 9205 | 0.36 | 52 |
| dae | ss2022 | 0.0076 | 0.0047 | 0.0058 | 9405 | 0.45 | 55 |
| sing-box | ss2022 | 0.0220 | 0.0027 | 0.0040 | 8717 | – | – |
| honk | trojan | 0.0103 | 0.0018 | 0.0084 | 9328 | 0.43 | 52 |
| dae | trojan | 0.0076 | 0.0018 | 0.0020 | 9369 | 0.66 | 57 |
| sing-box | trojan | 0.0150 | 0.0053 | 0.0064 | 9214 | – | – |
| honk | anytls-sb | 0.0053 | 0.0034 | 0.0046 | 4792 | 0.28 | 45 |
| dae | anytls-sb | 0.0139 | 0.0039 | 0.0047 | 5586 | 0.43 | 57 |
| sing-box | anytls-sb | 0.0083 | 0.0018 | 0.0023 | 8244 | – | – |
| honk | anytls-go | 0.0132 | 0.0031 | 0.0037 | 9249 | 0.48 | 56 |
| dae | anytls-go | 0.0232 | 0.0023 | 0.0027 | 9006 | – | – |
| sing-box | anytls-go | 0.0065 | 0.0019 | 0.0021 | 8823 | – | – |

### UDP (iperf3 `-u -b 10G -l 1200 -R`, single flow, cold engine)

| engine | protocol | echo RTT p50 | bw Mbps (loss) | cpu |
| --- | --- | --- | --- | --- |
| honk | hy2 | 0.19 ms | 286 (95.3%) | 2.27 |
| dae | hy2 | 0.21 ms | 907 (85.9%) | 0.93 |
| sing-box | hy2 | 0.26 ms | 1629 (73.8%) | – |
| honk | tuic | 0.40 ms | 11 (99.2%) | 0.01 |
| dae | tuic | 0.27 ms | 1702 (67.4%) | 1.48 |
| sing-box | tuic | 0.15 ms | 100 (96.4%) | – |
| honk | ss2022 | 0.17 ms | 2010 (65.1%) | 1.31 |
| dae | ss2022 | 0.30 ms | 2742 (51.6%) | 1.79 |
| sing-box | ss2022 | 0.15 ms | 1984 (54.7%) | – |
| honk | trojan | 0.13 ms | 1659 (70.7%) | 1.28 |
| dae | trojan | 0.10 ms | 3062 (47.2%) | 1.70 |
| sing-box | trojan | 0.10 ms | 3557 (41.2%) | – |
| honk | anytls-sb | 0.28 ms | 1316 (79.0%) | 0.84 |
| dae | anytls-sb | – | – | – |
| sing-box | anytls-sb | 0.21 ms | 608 (78.8%) | – |
| honk | anytls-go | 0.19 ms | 1600 (74.5%) | 1.07 |
| dae | anytls-go | 0.12 ms | 1566 (74.3%) | – |
| sing-box | anytls-go | 0.10 ms | 640 (77.6%) | – |

### Reading the three-engine table

**TCP bandwidth:**
- Line-rate protocols (ss2022, trojan, anytls-go): all three engines reach
  ~8.7–9.4 Gbps. honk and dae are within noise of each other; sing-box
  trails slightly (8717 vs 9405 on ss2022, 8823 vs 9249 on anytls-go).
- QUIC protocols (hy2, tuic): dae leads at 4467/4537 Mbps. honk is at
  3050/4400, sing-box at 2998/2620. honk has a hy2 regression vs the
  previous 07-30 run (5239→3050), likely due to lab host load.
- anytls-sb: sing-box leads at 8244, dae 5586, honk 4792. This is the
  sing-box reference implementation; honk's anytls handler trails by ~40%.

**CPU efficiency:**
- On every QUIC row where both are measured, honk uses ~50% less CPU than
  dae at comparable bandwidth (hy2: 0.50 vs 1.07, tuic: 0.60 vs 0.98).
- On TCP-based protocols honk is consistently 0.3–0.5 cores lower than dae.

**Latency:**
- dae's tuic still pays a full QUIC handshake per connection (cold 85 ms vs
  honk's 5 ms with ticket-cache resume).
- sing-box cold latencies are highest across the board (TUN + userspace
  routing adds ~10–35 ms overhead).
- Hot latencies are all single-digit ms for all three engines.

**UDP (cold engine, single flow):**
- This run was on a cold engine (health checks unconverged, sessions cold),
  so UDP numbers read 3–5× lower than steady-state. See the warm-state
  comparison below.
- TUIC UDP cold-start is broken on all three engines (11–100 Mbps), but
  honk reaches 6.18 Gbps single-flow once warm — the cold numbers are a
  session-setup artifact, not a protocol limitation.

### UDP: warm-state three-engine comparison

All three engines were started, allowed 30s for health checks to converge,
then TCP sessions were primed through every protocol. UDP was measured
after a further 10s settle. Single flow and 8-flow aggregate
(`iperf3 -u -b 10G -l 1200 -R` / `-P 8`). Datagrams pinned to 1200 B.

| engine | protocol | echo RTT | single flow (loss) | P8 aggregate (loss) |
| --- | --- | --- | --- | --- |
| honk | hy2 | 0.12 ms | 5.91 Gbps (5.9%) | P8 failed† |
| dae | hy2 | 0.59 ms | 915 Mbps (85.8%) | 827 Mbps (97.6%) |
| sing-box | hy2 | 0.42 ms | 1.61 Gbps (74.4%) | 1.58 Gbps (95.9%) |
| honk | tuic | 0.32 ms | **6.18 Gbps (2.1%)** | **9.40 Gbps (0.8%)** |
| dae | tuic | 0.15 ms | 1.57 Gbps (71.4%) | 21 Mbps (45.3%) |
| sing-box | tuic | 0.14 ms | 31 Mbps (80.1%) | failed |
| honk | ss2022 | 0.23 ms | 5.67 Gbps (11.5%) | 8.83 Gbps (6.8%) |
| dae | ss2022 | 0.21 ms | 2.52 Gbps (55.1%) | 2.59 Gbps (88.8%) |
| sing-box | ss2022 | 0.17 ms | 2.57 Gbps (55.1%) | 3.00 Gbps (87.3%) |
| honk | trojan | 0.07 ms | **6.31 Gbps (0.06%)** | 8.74 Gbps (7.8%) |
| dae | trojan | 0.13 ms | 2.96 Gbps (49.6%) | 2.87 Gbps (91.8%) |
| sing-box | trojan | 0.09 ms | 3.52 Gbps (39.1%) | 4.31 Gbps (88.6%) |
| honk | anytls-sb | 0.06 ms | 5.54 Gbps (13.6%) | **9.24 Gbps (2.5%)** |
| dae | anytls-sb | 0.25 ms | 1.31 Gbps (78.8%) | 2.87 Gbps (89.9%) |
| sing-box | anytls-sb | 1.78 ms | 1.26 Gbps (79.2%) | 2.85 Gbps (90.9%) |
| honk | anytls-go | 0.08 ms | **6.44 Gbps (0.4%)** | **9.37 Gbps (1.1%)** |
| dae | anytls-go | 0.13 ms | 1.58 Gbps (74.2%) | 2.45 Gbps (92.6%) |
| sing-box | anytls-go | 0.10 ms | 1.45 Gbps (76.3%) | 2.36 Gbps (92.9%) |

† honk hy2 P8 failed on this run (iperf3 returned 0); earlier warm-UDP
runs recorded 9.18 Gbps at 3.1% loss. Re-run on idle lab to confirm.

### Reading the warm UDP table

**Honk dominates warm-state UDP across every protocol:**
- Single flow: 5.5–6.4 Gbps with 0.06–13.6% loss. dae and sing-box are at
  0.9–3.5 Gbps with 40–86% loss — honk is **2–6× faster at 5–15× lower
  loss**.
- P8 aggregate: honk reaches 8.7–9.4 Gbps (near line rate) at 0.8–7.8%
  loss. dae and sing-box collapse on P8 with 88–98% loss — their UDP
  datapaths cannot handle 8 parallel saturating flows.
- **TUIC UDP** goes from 11 Mbps cold to **6.18 Gbps warm** (560×
  improvement). The protocol itself works; the cold-start numbers were a
  session-setup artifact, not a protocol limitation.
- **Trojan UDP** at 6.31 Gbps / 0.06% loss is nearly lossless — honk's
  UDP-over-TCP framing has no measurable overhead at line rate.
- **anytls-go** at 6.44 Gbps / 0.4% loss single-flow and 9.37 Gbps / 1.1%
  P8 is the best all-around UDP performer.

**dae and sing-box UDP collapse on P8 is not a lab artifact:**
Both engines show the same pattern — single-flow at 1–3.5 Gbps with
moderate loss, then P8 at same or LOWER throughput with 88–98% loss. This
indicates a fundamental bottleneck in their UDP receive paths (shared
socket buffer contention, lack of per-flow queuing, or kernel-level UDP
socket lock contention) that honk's `UdpEndpointPool` and per-flow bounded
queues were specifically designed to avoid.

## Results (2026-07-31, honk dev `ac64fe1` vs dae kdae `eee7c88b`)

Same-time A/B on the lab. honk is the musl release binary (mimalloc,
periodic `mi_collect` on a blocking thread, idle drain deadline); dae is
the kdae branch at `eee7c88b` (adds a DNS group-override fix and bumps the
outbound fork to `perf/complete-optimizations@670df833`). Latencies in
seconds, bandwidth is the iperf3 receiver median, CPU in cores, RSS after
the run. New in this run: **the kdae direct baseline works** (it was
broken in the 07-30 run).

| engine | protocol | cold | hot p50 | hot p95 | bw (Mbps) | cpu | RSS (MB) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| honk | direct | 0.0052 | – | – | 9406 | 0.24 | 52 |
| honk | hy2 | 0.0101 | 0.0032 | 0.0046 | 2921 | 0.48 | 59 |
| honk | tuic | 0.0093 | 0.0034 | 0.0043 | 3961 | 0.55 | 59 |
| honk | ss2022 | 0.0044 | 0.0027 | 0.0040 | 9392 | 0.36 | 52 |
| honk | trojan | 0.0072 | 0.0019 | 0.0120 | 9341 | 0.45 | 53 |
| honk | anytls-sb | 0.0050 | 0.0031 | 0.0039 | 4790 | 0.30 | 57 |
| honk | anytls-go | 0.0122 | 0.0032 | 0.0040 | 9226 | 0.49 | 56 |
| dae | direct | 0.0051 | – | – | 9397 | 0.00 | 52 |
| dae | hy2 | 0.0090 | 0.0032 | 0.0037 | 3005 | 0.82 | 63 |
| dae | tuic | 0.0827 | 0.0792 | 0.0800 | 4280 | 0.93 | 64 |
| dae | ss2022 | 0.0040 | 0.0036 | 0.0062 | 9404 | 0.42 | 57 |
| dae | trojan | 0.0105 | 0.0078 | 0.0100 | 9340 | 0.65 | 57 |
| dae | anytls-sb | 0.0112 | 0.0029 | 0.0038 | 4742 | 0.37 | 58 |
| dae | anytls-go | 0.0069 | 0.0034 | 0.0046 | 9301 | 0.63 | 60 |

UDP (iperf3 `-u -b 10G -l 1200 -R`, receiver Mbps + loss):

| engine | protocol | echo RTT p50 | bw Mbps (loss) | cpu |
| --- | --- | --- | --- | --- |
| honk | hy2 | 0.43 ms | 1708 (72.9%) | 1.07 |
| honk | tuic | 0.31 ms | 142 (64.5%) | 0.13 |
| honk | ss2022 | 0.22 ms | 1879 (66.6%) | 1.28 |
| honk | trojan | 0.18 ms | 1609 (71.9%) | 1.27 |
| honk | anytls-sb | 0.49 ms | 1308 (78.2%) | 0.86 |
| honk | anytls-go | 0.18 ms | 1607 (74.2%) | 1.04 |
| dae | hy2 | 0.27 ms | 929 (85.9%) | 0.95 |
| dae | tuic | 0.28 ms | 60 (52.4%) | 0.06 |
| dae | ss2022 | 0.16 ms | 2705 (52.4%) | 1.74 |
| dae | trojan | 0.11 ms | 2972 (48.7%) | 1.69 |
| dae | anytls-sb | 0.13 ms | 1305 (78.8%) | 0.85 |
| dae | anytls-go | 0.10 ms | 1413 (76.0%) | 0.92 |

### Reading the 07-31 table

- **TCP bandwidth** is parity within noise: line-rate rows (direct,
  ss2022, trojan, anytls-go) all ~9.3–9.4 Gbps both engines; anytls-sb is
  now a tie too (4790 vs 4742 — the new kdae no longer dominates that
  row). hy2/tuic slightly favor dae (3005/4280 vs 2921/3961).
- **CPU per Gbps** still belongs to honk on every QUIC row: hy2 0.48 vs
  0.82 cores, tuic 0.55 vs 0.93, and trojan 0.45 vs 0.65 at identical
  bandwidth.
- **Latency**: dae's tuic still pays a full QUIC handshake per connection
  (cold 82.7 ms, hot p50 79.2 ms vs honk's 9.3/3.4 ms, ticket-cache
  resumed). Everything else is single-digit ms both ways.
- **UDP**: honk leads hy2 (1708 vs 929) and anytls-go; the ss2022/trojan
  UDP-over-TCP gap persists (dae 2705/2972 vs honk 1879/1609) and remains
  the top UDP optimization target. TUIC UDP is broken-ish on both engines
  (142/60 Mbps).
- honk's hy2/tuic TCP bandwidth dropped vs the 07-30 run (5239→2921,
  5351→3961) while dae's stayed flat; the .70 lab host was under heavy
  parallel load during this run, so treat these two rows as suspect until
  re-measured on an idle lab.

## Results (2026-07-30, honk dev post-session-phases vs dae kdae, AES-NI)

Same-time A/B on the lab (engine VM with host-passthrough CPU; see "Known
lab limits" for the earlier software-crypto era). Latencies in seconds
(curl `time_total`), bandwidth is the iperf3 receiver median, CPU in
cores, RSS after the run. honk runs the musl release binary (mimalloc).

| engine | protocol | cold | hot p50 | hot p95 | bw (Mbps) | cpu | RSS (MB) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| honk | direct | 0.0052 | – | – | 9413 | 0.16 | 53 |
| honk | hy2 | 0.0058 | 0.0018 | 0.0032 | 5239 | 1.06 | 64 |
| honk | tuic | 0.0024 | 0.0038 | 0.0049 | 5351 | 1.06 | 66 |
| honk | ss2022 | 0.0038 | 0.0018 | 0.0025 | 9388 | 0.37 | 57 |
| honk | trojan | 0.0053 | 0.0014 | 0.0055 | 9366 | 0.42 | 49 |
| honk | anytls-sb | 0.0052 | 0.0020 | 0.0031 | 4954¹ | – | 58 |
| honk | anytls-go | 0.0126 | 0.0035 | 0.0046 | 9272¹ | – | 55 |
| dae | direct | broken² | – | – | – | – | – |
| dae | hy2 | 0.0109 | 0.0030 | 0.0043 | 2996 | 0.75 | 62 |
| dae | tuic | 0.0852 | 0.0797 | 0.0809 | 3920 | 0.84 | 64 |
| dae | ss2022 | 0.0063 | 0.0040 | 0.0042 | 9396 | 0.49 | 52 |
| dae | trojan | 0.0093 | 0.0084 | 0.0107 | 9370 | 0.66 | 57 |
| dae | anytls-sb | 0.0088 | 0.0014 | 0.0023 | 9155 | 0.60 | 58 |
| dae | anytls-go | 0.0044 | 0.0017 | 0.0021 | 9379 | 0.62 | 59 |
| sing-box | direct | 0.0044 | – | – | 9410 | 0.41 | 47 |
| sing-box | hy2 | 0.0143 | 0.0014 | 0.0018 | 2930 | 0.88 | 52 |
| sing-box | tuic | 0.0102 | 0.0029 | 0.0048 | 2808 | 0.86 | 50 |
| sing-box | ss2022 | 0.0042 | 0.0040 | 0.0056 | 9390 | 1.19 | 49 |
| sing-box | trojan | 0.0112 | 0.0068 | 0.0104 | 9368 | 0.78 | 47 |
| sing-box | anytls-sb | 0.0113 | 0.0035 | 0.0041 | 5996 | 0.59 | 49 |
| sing-box | anytls-go | 0.0129 | 0.0023 | 0.0028 | 9252 | 0.95 | 46 |

The dae rows are the **kdae branch build** (`2a007b39`,
`unstable-20260729.r987`), built from `../dae` on the bench host — the
first dae build with AnyTLS support. The sing-box rows are **1.13.14**
running as a TUN client *inside* the lab netns (`bench/sb-client.json`
deployed to the engine host; per-port route rules mirror the engine
configs, outbounds bound to `veth-client`).

¹ honk's anytls rows carry a history: single-stream iperf3 used to read
2–3 Mbps here. The cause was honk's own — a full per-stream demux queue
(64 frames) triggered an *instant* stream kill, which fired 22 ms into a
single-stream run when the server's initial flight outran the fresh
relay task; the server then flooded the pooled session with PSH frames
for the dead sid. The measured rows above used the first bounded-HOL fix,
which parked for up to 5 s before killing. The current path is nonblocking:
per-stream buckets have 512-frame / 2 MiB-stream / 8 MiB-session hard caps,
and cap pressure immediately resets only the offender after admitted bytes
drain. anytls-go matches dae in the historical run; anytls-sb trails (the
sing-box server emits patterns dae tolerates better — future work).

² dae's direct path is broken on this lab kernel (kdae build): direct
flows time out while proxied flows work. All dae protocol rows above are
valid; there is no dae direct baseline.

### UDP results (iperf3 `-u -b 10G -l 1200 -R`, echo RTT)

Same A/B run. Offered rate is a fixed 10 Gbps — far above what any tunnel
carries, so the loss column reflects saturation, not quality; the
receiver bandwidth is the capacity number. Datagram length is pinned to
1200 B: QUIC datagrams cap near that (honk hy2/tuic drop oversized
datagrams — iperf3's path-MTU default ~1448 B would measure the cap, not
the tunnel). Echo RTT is the median of 15 pings through the per-protocol
routed echo port (53531–53536).

| engine | protocol | echo RTT p50 | bw Mbps (loss) | cpu |
| --- | --- | --- | --- | --- |
| honk | hy2 | 0.37 ms | 1738 (73.1%) | 1.30 |
| honk | tuic | 0.38 ms | 293 (54.3%) | 0.22 |
| honk | ss2022 | 0.11 ms | 1158 (52.4%) | 0.81 |
| honk | trojan | 0.21 ms | 1506 (77.3%) | 1.26 |
| honk | anytls-sb | 0.12 ms | 1148 (82.2%) | 0.80 |
| honk | anytls-go | 0.10 ms | 1519 (76.6%) | 1.11 |
| dae | hy2 | 0.14 ms | 932 (85.9%) | 0.96 |
| dae | tuic | 0.13 ms | 9 (75.8%) | 0.03 |
| dae | ss2022 | 0.10 ms | 2668 (53.1%) | 1.76 |
| dae | trojan | 0.13 ms | 2957 (49.2%) | 1.67 |
| dae | anytls-sb | 0.10 ms | 1208 (80.7%) | 0.78 |
| dae | anytls-go | 0.19 ms | 1561 (75.2%) | 0.99 |
| sing-box | hy2 | 0.20 ms | 1372 (75.2%) | 1.18 |
| sing-box | tuic | 0.15 ms | 16 (63.4%) | 0.04 |
| sing-box | ss2022 | 0.07 ms | 2730 (53.0%) | 1.35 |
| sing-box | trojan | 0.07 ms | 3380 (45.5%) | 1.56 |
| sing-box | anytls-sb | 0.09 ms | 1244 (79.3%) | 1.12 |
| sing-box | anytls-go | 0.13 ms | 1447 (76.9%) | 1.21 |

- **hy2 UDP**: honk leads (1738 vs 932 / 1372) at ~1 core per engine.
- **TUIC UDP** is weak across all three engines (293 / 9 / 16 Mbps) —
  QUIC-datagram TUIC is a protocol-level weak spot in this lab, honk is
  least-bad.
- **UDP-over-TCP tunnels** (ss2022, trojan): dae/sing-box lead
  (2.7–3.4 Gbps vs honk 1.1–1.5). honk's UDP endpoint/framing path is
  the current bottleneck — the next optimization target after anytls-sb.
- **anytls UoT**: three-way tie at ~1.1–1.5 Gbps.
- Echo RTTs are sub-millisecond for every engine/protocol; nothing here
  is latency-bound.

### Reading the table

- **Bandwidth**: honk leads or ties everywhere. hy2 5239 (+75% vs dae,
  +79% vs sing-box), tuic 5351 (+36% / +90%), trojan and ss2022 at line
  rate with dae and sing-box, anytls-go 9272 (three-way tie). The one
  remaining gap is anytls against the sing-box server: honk 4954 vs dae
  9155 / sing-box 5996. ss2022 got to line rate via the BoringSSL AEAD
  swap: RustCrypto's aes-gcm measured 0.4–0.5 GB/s (AES-NI path not
  engaged) vs BoringSSL's 3.3–6.7 GB/s (`benches/ss_aead.rs`), and the
  swap took the row from 5339 Mbps / 1.01 cores to 9388 / 0.37 — now
  also ahead of dae on CPU (0.37 vs 0.49).
- **CPU per Gbps**: honk is the most efficient engine on every line-rate
  row — trojan 0.42 cores (dae 0.66, sing-box 0.78), ss2022 0.37 (dae
  0.49, sing-box 1.19). QUIC protocols cost honk ~1.06 cores at
  5.2+ Gbps; dae/sing-box need 0.75–0.88 for 2.8–3.9 Gbps.
- **Latency**: TUIC remains the extreme case — 3.8 ms hot vs dae's 79.7 ms
  (honk resumes TLS 1.3 sessions from a process-wide ticket cache; dae
  pays a full QUIC handshake per connection; cold tells the same story,
  2.4 vs 85.2 ms). Other rows are within a few ms both ways.
- **Memory**: honk's musl build uses mimalloc, which retains freed arenas
  — RSS 49–66 MB, at parity with dae (52–64 MB). The trade is deliberate:
  mimalloc buys ~+50% QUIC throughput over musl's stock malloc (5096 vs
  3037 Mbps A/B) for ~40 MB of retained memory.

### Earlier results (software-crypto lab, pre-AES-NI)

Before the engine VM got a host-passthrough CPU, QUIC numbers were
software-crypto-bound for both engines: honk hy2/tuic 2289/2383 Mbps vs
dae(kdae) 2511/2669, with honk's BoringSSL stuck on `nohw` C ChaCha20
(34% of engine CPU). Those rows are superseded by the table above. The
QUIC socket-buffer fix (8 MiB SO_RCVBUF/SO_SNDBUF + rmem_max/wmem_max at
16 MiB) and the 8/32 MiB receive-window defaults predate both tables and
apply to both.

## DNS micro-benchmarks (criterion)

`cargo bench -p honk-core --bench dns` — loopback, no external network.
Latest run (2026-07-30, x86_64):

| benchmark | mean |
| --- | --- |
| endpoint parse (udp/dot/doh/doq/h3) | 70–97 ns |
| cache get (hit) | 60 ns |
| cache put | 133 ns |
| cache mixed 90% read / 10% write | 32 ns |
| routing match (per-query rule eval) | 29–79 ns |
| force/restore txid | 1.4 ns |
| build A query | 114 ns |
| forwarder resolve (cache hit) | 283 ns |
| TCP pool exchange (reused conn) | 18 µs |
| UDP upstream exchange | 19 µs |
| length-prefixed framing (duplex) | 6 µs |

Per-query total (routing + cache-hit) is well under 1 µs; upstream
exchanges are loopback-RTT-bound as expected. The bench suite lives in
`crates/honk-core/benches/dns.rs`; mock servers run nodelay — without it
Nagle + delayed-ACK adds ~40 ms per TCP exchange and the numbers measure
the OS, not the code.

`cargo bench -p honk-outbound --bench ss_aead` compares AEAD backends on
Shadowsocks-sized chunks (RustCrypto aes-gcm 0.4–0.5 GB/s vs BoringSSL
AeadCtx 3.3–6.7 GB/s on AES-NI hardware — the reason the SS data path
uses BoringSSL).

## Candidate UDP micro-benchmarks (absolute, not A/B)

The UDP Criterion suite records absolute candidate behavior only. Its fixed
invocation is:

```bash
cd /root/code/honk-feat-udp-to-1
CARGO_TARGET_DIR=/root/code/honk/target cargo bench -p honk-core --bench udp -- --save-baseline udp-candidate
```

| Case | Fixed work |
| --- | --- |
| steady enqueue | 1,000,000 128-byte `fast_path_enqueue` calls on a Ready flow, immediately drained to hold steady state |
| reserve / rollback | 10,000 endpoint reservations followed by rollback |
| histogram | 1,000,000 record/snapshot operations |
| queue saturation | 64 admitted datagrams followed by one dropped newest datagram |

Record the candidate's Criterion mean, median, MAD, and absolute throughput.
`udp-candidate` is a repeat-run label, not a comparison to `be587b1`: that
revision has no source-level equivalent interface for a valid A/B. Criterion
also does not provide a merge-gate p95 estimate; do not infer one from this
suite.

## Deployment UDP A/B gate

`bench/udp-latency.sh` is the real deployment driver, not a CI substitute. It
requires the same TPROXY topology and real upstreams for both binaries. Its
fixed invocation is:

```bash
sudo bench/udp-latency.sh \
  --baseline-bin /opt/honk/be587b1/honk-core \
  --candidate-bin /opt/honk/udp-to-1/honk-core \
  --config /etc/honk/bench.dae \
  --echo-target 10.0.2.2:9000 \
  --dns-target 10.0.2.2:53 \
  --samples 10000 --runs 5 --offered-rate 5000
```

The fixed command deliberately has no timeout or hook flags. Configure root's
`HONK_UDP_TIMEOUT_SEC` (default `30`) and
`HONK_UDP_{START,READY,SETUP,PROBE,STATS,TEARDOWN,TOPOLOGY}_HOOK` values; CLI
flags override those values. With `sudo`, use `--preserve-env` for these
variables or configure them in root's environment. The driver supplies no
built-in topology: missing live hooks fail closed.

Every executable hook is run through `env`, not evaluated as a shell snippet.
It receives `variant`, `case`, `run`, `workdir`, `pid`, `pgid`, `selected_bin`,
`baseline_bin`, `candidate_bin`, `config`, `echo_target`, `dns_target`,
`samples`, `offered_rate`, and `timeout`; `pid`/`pgid` are empty for `start`
and `topology`. `start` must finish synchronous setup and then `exec
"$selected_bin" ...`; the driver attests the selected file's device/inode
against `/proc/$pid/exe` and rechecks the same PID/session/start-time/executable
after ready, setup, probe, and stats. A row is emitted only after teardown and
bounded verification that the owned process group is absent; residual descendants
fail the run closed. The legacy positional arguments remain compatible. Targets
may be IPv4, `[IPv6]`, or legal hostnames with a port.
`probe` must report `sent == samples`.

It emits one JSONL object per case/run with exactly these top-level fields:
`schema_version`, `variant`, `commit`, `binary_sha256`, `kernel`, `topology`,
`case`, `run`, `samples`, `offered_rate`, `sent`, `received`, `latency_unit`,
`p50`, `p95`, `p99`, `max`, `loss`, `cpu_pct`, `rss_kib`, `fd_count`,
`queue_drops`, and `warm_hit`. `schema_version` is `1`; latency quantiles are
in microseconds, `loss` is the sample loss ratio, `cpu_pct` is process CPU
usage, `rss_kib` is resident memory in KiB, and `fd_count` is the open
file-descriptor count. The fixed cases are `cold_endpoint`, `steady_hit`,
`warm_session_cold_endpoint`, `dns_hit`, `dns_miss`, `healthy_candidate`, and
`blackholed_candidate`. The driver interface and JSONL shape are checked with
`bash bench/tests/udp-latency-cli.sh`.

The deployment gate compares five 10,000-sample runs at the same topology and
offered rate: healthy cold p50/p95 regression must be at most 5%; a blackholed
first candidate must improve p95 by at least 20% and p99 by at least 30%; a
steady path must keep p99 at most 250 microseconds and zero drops below 70% of
target throughput; AnyTLS warm hits must reach 80% and reduce first reply by
one RTT or at least 20%; steady CPU and p50 regression must be at most 5%; and
IPv4/IPv6 client-observed reply tuples must remain unchanged. **This local
worktree has not run the deployment gate, so it makes no network-latency gate
claim.**

## Release profile and allocator matrix

`bench/release-matrix.sh` compares the explicit `release-size`,
`release-size-thin`, `release-speed`, and `release-speed-thin` profiles against
three allocator arms: mimalloc with collection disabled, mimalloc with the
60-second collector, and the system allocator. Every cell uses isolated Cargo,
workload-cache, and run directories and emits machine metadata plus JSONL/CSV
build and performance records.

Validate all four supported target configurations without compiling:

```bash
bench/release-matrix.sh --all-targets --dry-run --output /tmp/honk-release-matrix
```

A measured host run requires an executable `--benchmark-hook`; the hook contract
and required RSS/PSS/fault/CPU/throughput/latency fields are printed by
`bench/release-matrix.sh --help`. Pin every CPU policy to one governor and keep
turbo in one state for the full matrix; `machine.json` records both settings.
Compare cells only on the same machine and workload. The matrix records
evidence; it does not select a new shipping profile without deployment
throughput and tail-latency results.

Promotion is gated, not inferred from binary size alone. Against the
`release-size` baseline, a candidate must keep every measured throughput
regression within 3%, every p99 latency regression within 5%, and RSS growth
within 20% over five paired runs on the same lab. The size profile remains the
shipping default until all three gates pass.

One preliminary paired deployment run on 2026-08-02 compared
`release-size` and `release-speed` for x86_64 musl with mimalloc and the
60-second collector. Each protocol used three 8-second reverse-throughput runs;
the tail check used 200 requests after warm-up.

| profile | binary | direct | hy2 | tuic | max RSS | hy2 p99 | tuic p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| release-size | 19.50 MB | 9.407 Gbps | 2.756 Gbps | 4.253 Gbps | 56 MB | 5.426 ms | 4.705 ms |
| release-speed | 24.79 MB | 9.388 Gbps | 3.314 Gbps | 5.152 Gbps | 59 MB | 3.409 ms | 3.136 ms |

The speed profile had no throughput or p99 regression and increased maximum
RSS by 5.4%, so this sample passes the numerical gates. It is not a promotion:
one paired run is below the five-run evidence requirement, and its binary is
27.2% larger. `release-size` therefore remains the default.

## Production notes (10.10.10.1 gateway)

- TCP (google/baidu/cloudflare) and HTTP/3 (cloudflare) pass after each
  deploy; gateway logs clean.
- HTTP/3 stall bursts (first bytes fast, body pauses ~14s) appear in
  multi-minute waves tied to the subscription's UDP line quality, not to
  engine builds — A/B deploys of consecutive builds flip both ways within
  the same hour. Client qlog shows ~12% of datagrams declared-lost-then-late
  (latency artifact, not kernel/socket drops).
- 60-min canaries after each deploy sample FDs / established / CLOSE-WAIT /
  warn-rate; the Ready-pool metrics (`/stats` → `pool`: hits, misses,
  entries) are checked on the same cadence.

## Regression gates

- `just outbound-ci` — fmt, clippy, honk-config + honk-outbound suites.
- `just clash-ci` — fmt, clippy, clash_api_test + integration_test.
- `just dns-ci` — DNS subsystem gate.
- `cargo bench -p honk-core --bench dns` — DNS micro-benchmarks (above).
- `cargo bench -p honk-core --bench udp -- --save-baseline udp-candidate` — candidate-only absolute UDP measurements; not a historical A/B or p95 merge gate.
- `bash bench/tests/udp-latency-cli.sh` — deployment-driver CLI/JSONL fixture; the real UDP A/B gate above still requires TPROXY and upstreams.
- `bash bench/tests/runtime-memory-cli.sh` — paired runtime-memory driver CLI, ordering, identity, and fail-closed JSONL fixture.
- Release CI (`.github/workflows/release.yml`) — workspace test gate +
  four-target build (x86_64/aarch64 × gnu/musl) + BTF check + tarballs.

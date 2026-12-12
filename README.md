# ESP32 Low Resource Cryptography
Team: Alexander Lee, Yvonne Chen, Krishna Inukonda | Track: Industry

## Overview
This project aims to provide a layer of lightweight encryption for a fully embedded server-client architecture. We use Ed25519 for authentication, X25519 for key agreement, HKDF for key derivation, and Ascon-AEAD128 for encryption.

## Repository Structure
```
ESP32-LowRes-Cryptography/
├── bench_app/
│   ├── main/
│   │   ├── bench_app.c
│   │   ├── bench_crypto.c
│   │   └── bench_crypto.h
│   └─── results/
├── main/: contains main project
│   ├── ascon/: cryptographic implementation of ASCON-AEAD128
│   │   ├── LWC_AEAD_KAT_128_128.txt
│   │   ├── aead.c
│   │   ├── aead.o
│   │   ├── api.h
│   │   ├── ascon.h
│   │   ├── constants.h
│   │   ├── crypto_aead.h
│   │   ├── genkat_aead.c
│   │   ├── permutations.h
│   │   ├── printstate.c
│   │   ├── printstate.h
│   │   ├── round.h
│   │   ├── verify_kats.py
│   │   └── word.h
│   ├── bench_measure.c
│   ├── bench_measure.h
│   ├── compact25519/: cryptographic implementation of X25519 and ED25519
│   │   ├── compact25519.c
│   │   ├── compact25519.h
│   │   ├── fetch_wycheproof_kats.py
│   │   └── test_kats.py
│   ├── crypto_main.c
│   ├── crypto_main.h
│   ├── main.c
│   └── main.h
└── tools/: cli python tools to build, flash, and run the project.
```
### Main Application
The main application consists of the custom protocol written in C. `main.h` contains the data structures and necessary includes ways to configure the project. `main.c` integrates our cryptographic solution with espnow. Read more about espnow [here](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/network/esp_now.html).

### Cryptographic Libaries
This project uses two lightweight cryptatographic libraries designed for embedded systems:
* Ascon (AEAD128): Provides authenticated encryption with associated data, preserving confidentiality and integrity with low memory and compute overhead. The implementation used in this project is an adapted version of the reference implementation found in the public NIST specification found [here](https://github.com/ascon/ascon-c), with project local adaptions for this ESP32 workflow.
* compact25519: Provides Curve25519 primitives for key exchange (X25519) and digital signatures (Ed25519), used for secure key establishment and message authentication. This implementation is a heavily modified version of the upstream compact25519 repository found [here](https://github.com/DavyLandman/compact25519).

### Benchmarking and measurement files

All performance numbers in the report come from a separate ESP-IDF project, `bench_app/`, so the measurement code never changes the protocol firmware in `main/`. 

| Path | What it is |
|---|---|
| `bench_app/` | Stand-alone benchmark firmware. Flash the same build to both boards; the lower MAC address becomes the initiator and runs the tests, the other board echoes. A build flag picks the configuration: `BENCH_SECURITY=0` (Baseline 1, no encryption), `1` (Baseline 2, ESP-NOW CCMP), `BENCH_CRYPTO=1` (single-board crypto-primitive timing). `bench_app/README.md` has full build and flash steps. |
| `bench_app/main/bench_app.c` | Two-board tests: 50 connection setups, 1,000 RTT pings at 32 and 250 bytes, 5 s one-way throughput bursts, delivery counts, heap and stack checkpoints. A request with no reply within 100 ms counts as lost. |
| `bench_app/main/bench_crypto.c` | Single-board timing of the protocol's building blocks: Ascon-AEAD128 encrypt/decrypt at 16/64/128/224 bytes (50 runs each), X25519 keygen and shared secret, Ed25519 keygen, sign and verify of a 96-byte transcript (20 runs each), HKDF-SHA256 (50 runs). |
| `main/bench_measure.c`, `main/bench_measure.h` | Shared instrumentation used by `bench_app`: heap, minimum-heap and stack-high-water reporting, setup and RTT timers (`esp_timer_get_time()`, 1 µs resolution). Every measurement is printed as one CSV line on the serial console, e.g. `RTT,rtt_32,17,2451`. |
| `tools/bench_parse.py` | Turns saved serial logs into the markdown results tables (n, mean, median, p95, max per metric, plus throughput and delivery). Python 3 standard library only. |
| `bench_app/results/` | Raw serial logs (`.txt`) and parsed tables (`.md`) for every run reported: `1board_crypto_*`, `2board_baseline1-noenc_*`, `2board_baseline2-ccmp_*`. The `.md` files are regenerated exactly by `tools/bench_parse.py` from the `.txt` files. |
| `crypto_main.c` | Core protocol implementation being tested: HELLO/AUTH handshake, Ed25519 transcript signing and verification, X25519 shared-secret derivation, HKDF-SHA256 key schedule, and Ascon data-packet encrypt/decrypt paths. |
| `crypto_main.h` | Protocol contract used by tests/bench runs: wire-format constants, packet sizes, session state, and function prototypes for handshake/auth/data processing. |
| `main/ascon/verify_kats.py` | Ascon-AEAD test harness: builds the local C implementation, loads it via `ctypes`, and verifies KAT vectors (including rejection of invalid ciphertexts). |
| `main/ascon/ascon128_test.json` | Ascon KAT input vectors used by verify_kats.py for AEAD correctness checks. |
| `main/ascon/ascon_sp800_232_aead128_test.json` | Additional Ascon vector set (SP 800-232 style) for broader AEAD test coverage. |
| `main/ascon/LWC_AEAD_KAT_128_128.txt` | Legacy text-format Ascon KAT vectors supported by the same verifier. |
| `main/ascon/ascon_test_output.txt` | Saved output artifact from Ascon test verification runs. |
| `main/compact25519/test_kats.py` | X25519/Ed25519 correctness harness: compiles compact25519.c, runs bundled KATs and optional Wycheproof vectors, and verifies sign/verify plus shared-secret behavior. |
| `main/compact25519/X25519_KAT.txt` | Bundled known-answer vectors for X25519 tests. |
| `main/compact25519/Ed25519_KAT.txt` | Bundled known-answer vectors for Ed25519 tests. |
| `main/compact25519/Wycheproof_X25519_KAT.txt` | Wycheproof-derived X25519 adversarial/edge-case vectors for robustness validation. |
| `main/compact25519/Wycheproof_Ed25519_KAT.txt` | Wycheproof-derived Ed25519 adversarial/edge-case vectors for signature validation hardening checks. |
| `main/compact25519/fetch_wycheproof_kats.py` | Utility that refreshes/normalizes Wycheproof vectors into the local text format consumed by test_kats.py. |

## Requirements
- VSCode with ESP-IDF v6.1 or newer installed on Windows, MAC, or Linux.
    - Install ESP-IDF extension and follow steps
- 2 x ESP32-S3s
- For the result parser: Python 3.8 or newer, standard library only (no `pip install` needed).
## Setup
1. Clone the repository 
```
git clone https://github.com/AlexLeeVT/ESP32-LowRes-Cryptography.git
```
2. Open the project in VSCode
3. Open the command palette and run
```
>ESP-IDF: Run idf.py reconfigure Task
```
```
>ESP-IDF: Add VS Code Configuration Folder
```
4. In the toolbar at the bottom, instead of `esp32` select `esp32-s3` with the built-in JTAG confugration.
5. In the main.h file, choose the radio role as a `CLIENT` or `SERVER`.
6. Generate two private public key pairs. A script `gen_ed25519_keypair.py` exists in the `main/compact25519` folder, which can by run from the `main` folder with
```
python3 compact/gen_ed25519_keypair.py --format c
```
7. The above command will output arrays, one for the seed, one for the public key, and one for the private key. Place them in the main.h file under `device_private_key` as an array of hexidecimals.
## Data / Testbed
There are no datasets used in this project.
## How to Run
1. Configure one device as the `RADIO_CLIENT`.
2. Select the first device's port then click the build, flash, and monitor button.
3. Repeat with `RADIO_SERVER`
4. To get the best result, have both devices unplugged
5. Then, plug in the server device and monitor it by clicking the monitor button.
6. Plug in the client server and see the results from the server.

>[!tip]Serial Monitor
> Alternatively, use a client like MobaXTERM for monitoring the devices.

## Reproducing Results
**From the saved logs (no hardware needed).** Run from the repository root:

```sh
# Report tables: setup time, steady-state data path, RTT spread, success criteria, memory
python3 tools/bench_parse.py \
  bench_app/results/2board_baseline1-noenc_2026-11-14.txt \
  bench_app/results/2board_baseline2-ccmp_2026-11-14.txt

# Report tables: handshake cost by stage, Ascon cost model
python3 tools/bench_parse.py bench_app/results/1board_crypto_2026-11-14.txt
```

| Report item | Script | Source log |
|---|---|---|
| Success criteria (B1, B2) | `bench_parse.py` | `2board_baseline1-noenc_*.txt`, `2board_baseline2-ccmp_*.txt` |
| Connection setup time (median, p95, max) | `bench_parse.py` | same |
| Steady-state data path (RTT, throughput, delivery) | `bench_parse.py` | same |
| RTT distribution (median, mean, p95, max) | `bench_parse.py` | same |
| Memory (peak heap) | `bench_parse.py`: `HEAP pre_wifi_init` minus `MINHEAP after_tests` | same |
| Handshake cost by stage, Ascon cost model | `bench_parse.py` | `1board_crypto_*.txt` |

The parser prints to standard output.

**From new measurements (two ESP32-S3 boards).** Build, flash and run each configuration as described in `bench_app/README.md`, save each board's serial output to a file, then run the parser above on the new files.

## Expected Output
`bench_parse.py` prints one markdown table per run. For the saved Baseline 1 log:

| System | Metric | Label | n | mean | median | p95 | max |
|---|---|---|---|---|---|---|---|
| 2board_baseline1-noenc_2026-11-14 | HANDSHAKE (us) | setup | 50 | 5744 | 2801 | 12365 | 61833 |
| 2board_baseline1-noenc_2026-11-14 | RTT (us) | rtt_32 | 1000 | 3228 | 2451 | 9502 | 17992 |
| 2board_baseline1-noenc_2026-11-14 | TPUT (msgs/s) | tput_32 | 1 | 521 | 521 | 521 | 521 |
...


### Custom Protocol
First enable `RUN_BENCHMARKS` and flash the ESP32 as a server. When monitoring the device, you should see the below metrics in the serial monitor.
```
I (34835) BENCH: peer added -> first echo: 3459.371 ms
I (36075) BENCH: echoes=100 throughput=79.50 messages/s
I (36075) BENCH: RTT samples=99 min/avg/max=9.205/12.047/41.362 ms
I (36075) BENCH: peak additional heap during encryption=0.027 KiB
I (37325) BENCH: echoes=200 throughput=79.69 messages/s
I (37335) BENCH: RTT samples=199 min/avg/max=9.205/11.990/49.790 ms
I (37335) BENCH: peak additional heap during encryption=0.027 KiB
I (38615) BENCH: echoes=300 throughput=79.14 messages/s
.
.
.
```

## Configuration
In `main.h` configure the embedded device as a `SERVER` or `CLIENT` by defining these macros:
`#define RADIO_CLIENT`
OR
`#define RADIO_SERVER`

Enable the testing metrics by uncommenting `RUN_BENCHMARKS` in `main.h`

Change the packet size by modifying `PLAINTEXT_LEN` in `main.h` up to 250 bytes.
## Known Issues and Acknowledgments
Public key infrastructure (PKI) is out of scope for this project. Instead, keys are provided directly to the device and stored in RAM for use by the cryptographic libraries.

OpenAI used to aid in bugfixing and writing benchmark code in `main.h` and `main.c` files.

Portions of the benchmarking code (`tools/bench_parse.py`) were developed with the assistance of Claude Code. All AI-assisted code was reviewed, tested on hardware, and verified by the authors.

- [ ] TODO: Add references to NIST and library references.

## References
Ascon reference implementation: https://github.com/ascon/ascon-c
Compact25519 implementation: https://github.com/ascon/ascon-c
NIST Ascon specification: https://csrc.nist.gov/pubs/sp/800/232/final

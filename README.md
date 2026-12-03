# ESP32 Low Resource Cryptography
Team: Alexander Lee, Yvonne Chen, Krishna Inukonda | Track: Industry

## Overview
This project aims to provide a layer of lightweight encryption for a fully embedded server-client architecture. We use Ed25519 for authentication, X25519 for key agreement, HKDF for key derivation, and Ascon-AEAD128 for encryption.

## Repository Structure
```
ESP32-LowRes-Cryptography
├── CMakeLists.txt
├── README.md
├── bench_app
│   ├── CMakeLists.txt
│   ├── README.md
│   ├── crypto_results.txt
│   ├── main
│   │   ├── CMakeLists.txt
│   │   ├── bench_app.c
│   │   ├── bench_crypto.c
│   │   └── bench_crypto.h
│   ├── results
│   │   ├── 1board_crypto_2026-11-14.md
│   │   ├── 1board_crypto_2026-11-14.txt
│   │   ├── 2board_baseline1-noenc_2026-11-14.md
│   │   ├── 2board_baseline1-noenc_2026-11-14.txt
│   │   ├── 2board_baseline2-ccmp_2026-11-14.md
│   │   └── 2board_baseline2-ccmp_2026-11-14.txt
│   └── sdkconfig.defaults
├── main: contains main project
│   ├── CMakeLists.txt
│   ├── ascon: cryptographic implementation of ASCON-AEAD128
│   │   ├── LWC_AEAD_KAT_128_128.txt
│   │   ├── aead.c
│   │   ├── aead.o
│   │   ├── api.h
│   │   ├── api.h.gch
│   │   ├── ascon.h
│   │   ├── ascon128_test.json
│   │   ├── ascon_sp800_232_aead128_test.json
│   │   ├── ascon_test_output.txt
│   │   ├── constants.h
│   │   ├── constants.h.gch
│   │   ├── crypto_aead.h
│   │   ├── generated_kat.txt
│   │   ├── genkat.exe
│   │   ├── genkat_aead.c
│   │   ├── goal-constbranch
│   │   ├── goal-constindex
│   │   ├── implementors
│   │   ├── permutations.h
│   │   ├── permutations.h.gch
│   │   ├── printstate.c
│   │   ├── printstate.h
│   │   ├── printstate.h.gch
│   │   ├── printstate.o
│   │   ├── round.h
│   │   ├── round.h.gch
│   │   ├── verify_kats.py
│   │   ├── word.h
│   │   └── word.h.gch
│   ├── bench_measure.c
│   ├── bench_measure.h
│   ├── compact25519: cryptographic implementation of X25519 and ED25519
│   │   ├── Ed25519_KAT.txt
│   │   ├── LICENSE
│   │   ├── README.md
│   │   ├── Wycheproof_Ed25519_KAT.txt
│   │   ├── Wycheproof_X25519_KAT.txt
│   │   ├── X25519_KAT.txt
│   │   ├── compact25519.c
│   │   ├── compact25519.h
│   │   ├── compact25519_test_output.txt
│   │   ├── fetch_wycheproof_kats.py
│   │   ├── test_kats.py
│   │   └── test_output.txt
│   ├── crypto_main.c
│   ├── crypto_main.h
│   ├── main.c
│   └── main.h
├── sdkconfig
└── tools: cli python tools to build, flash, and run the project.
    ├── bench_parse.py
    ├── build.py
    ├── build_flash_monitor.py
    ├── flash.py
    ├── list_ports.py
    └── monitor.py
```
- [ ]TODO: @krishnaink include descriptions of testing file contents
- [ ]TODO: @yvvychen include descriptions of cryptographic contents
## Requirements (OS, language version, GPU, approx. runtime)
- VSCode with ESP-IDF v6.1 or newer installed on Windows, MAC, or Linux.
    - Install ESP-IDF extension and follow steps
- 2 x ESP32-S3s
## Setup
1. Clone the repository 
```
git clone https://github.com/AlexLeeVT/ESP32-LowRes-Cryptography.git
```
2. Open in VSCode
```
cd ESP32-LowRes-Cryptography
```
```
code .
```
3. Generate two private public key pairs. 
- [ ] TODO: Have @yvvychen fill in cryptographic generation of keys
## Data / Testbed

## How to Run
## Reproducing Results
| Report item | Command | Output file |
|-------------|---------|-------------|
| Table II    | python evaluate.py ... | results/table2.csv |
| Fig. 4      | python plot.py ...     | figures/fig4.pdf   |

- [ ] TODO: @krishnaink fill in results
## Expected Output
## Configuration
In `main.h` configure the embedded device as a `SERVER` or `CLIENT` by defining these macros:
`#define RADIO_CLIENT`
OR
`#define RADIO_SERVER`
## Ethics / Legal Statement (if applicable)
## Known Issues and Acknowledgments
Public key infrastructure (PKI) is out of scope for this project. Instead, keys are provided directly to the device and stored in RAM for use by the cryptographic libraries.

- [ ] TODO: Add references to NIST and library references.

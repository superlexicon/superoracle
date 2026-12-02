# SuperOracle (`superoracle`)

**Stateless, Zero-DB Multi-Domain BFT Oracle Daemon for SuperLexicon Non-Validator & Edge Nodes.**

`superoracle` is a standalone, open-source (`MIT OR Apache-2.0`) Rust daemon designed to run alongside any SuperLexicon non-validator repeater or edge gateway node (`ws://` / `http://` JSON-RPC) while keeping consensus validator nodes 100% air-gapped from the public internet.

---

## Architectural Highlights

1. **Zero Local Database (`0` SQLite / Postgres):**
   - All feed specifications, connector parameters, capability bitmasks, and per-reporter block cursors live on-chain inside [`OracleRegistry`](../haltproof-subroutines/examples/oracle-registry/src/main.rs) (`HFS_TYPE_ORACLE_REGISTRY`).
   - On cold start, crash recovery, or host migration, `superoracle` needs only **two inputs**: its **private key** and a **node RPC URL**. A single `eth_call` (`getActiveFeedsForReporter`) recovers every assigned feed and the exact block height last reported.

2. **One Canonical `SuperOracle` HFS (`super_oracle.wasm`) — Truth Separated from Domain Pricing:**
   - Reporters stake PUSD once in [`SuperOracle`](../haltproof-subroutines/examples/super-oracle/src/main.rs) (`HFS_TYPE_SUPER_ORACLE`) rather than fragmenting bonds across per-app oracles.
   - Supports three universal BFT schemas with automatic 50% outlier bond slashing:
     - `SCALAR_I64_STREAM` (`1`): Sorted BFT median, MAD spread, physical 3h/24h covariates, and 32-step chronological ring buffer (Weather, Seismic, River Flood, Marine Surge, FX & Crypto Spot).
     - `DISCRETE_OUTCOME` (`2`): $M$-of-$N$ supermajority agreement on `(outcome_code, score_a, score_b)` (Sports, Flight/Port status, Event resolution).
     - `BYTES32_DIGEST` (`3`): $M$-of-$N$ supermajority agreement on `bytes32` Merkle/payload roots (IoT/SCADA batches, ERP/Banking attestations).
   - Downstream consumer HFS contracts (`WeatherShield` 5-State Markov Engine, `Lexi World Cup` match matrix, `DEX CLOB`, `Accounting` IFRS FX) read verified BFT truth via `getFeedState(feedId)` while evolving their own domain pricing models independently.

3. **Built-In Multi-Agency Diversity (`--slot 0..4`):**
   - **Weather (`CONN_WEATHER_WMO`):** `ECMWF IFS`, `NOAA GFS`, `DWD ICON`, `JMA GSM`, `ECCC GEM` (+ MET Norway failover & 3h pressure tendency).
   - **Seismic (`CONN_SEISMIC_FDSN`):** `USGS ComCat`, `EMSC`, `GFZ Potsdam`, `INGV`, `NRCan`.
   - **River Flood (`CONN_HYDRO_GLOFAS`):** Copernicus `ECMWF GloFAS v4` (`Control`, `Mean`, `Median`, `P25`, `P75`).
   - **Marine Surge (`CONN_MARINE_SURGE`):** `ECMWF WAM`, `NOAA Wave`, `DWD GWAM`, `Météo-France`, `ERA5-Ocean`.
   - **FX & Asset Spot (`CONN_FX_SPOT`):** `ECB Frankfurter`, `Open ER-API`, `Fawazahmed Currency CDN`, `Coinbase Spot`.
   - **Sports (`CONN_SPORTS_EVENTS`):** Public live scoreboard outcomes & scores.
   - **Webhook / IoT (`CONN_WEBHOOK_DIGEST`):** Canonical JSON/sensor `keccak256` payload attestation.

---

## Quick Start

```bash
# 1. Inspect live OracleRegistry & SuperOracle feeds on Subnet 1 (zero keys required)
cargo run --release -- status --rpc https://node1.superlexicon.com/rpc

# 2. Run a single stateless sync + fetch + BFT attestation cycle
SUPERORACLE_PRIVATE_KEY=0x... cargo run --release -- run --rpc http://127.0.0.1:8545 --slot 0 --once

# 3. Run continuously as a non-validator edge SuperOracle with /healthz & /status on :9108
SUPERORACLE_PRIVATE_KEY=0x... cargo run --release -- run --rpc http://127.0.0.1:8545 --slot 0 --status-port 9108
```

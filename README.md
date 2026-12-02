# SuperOracle (`superoracle` v0.3)

**Universal External-Systems Gateway & Stateless 15-Domain BFT Oracle for SuperLexicon Halt-Free Subroutines (HFS).**

`superoracle` is a standalone, open-source (`MIT OR Apache-2.0`) Rust application designed so an entire SuperLexicon deployment requires **only two applications**:
1. **`superlexicon-app`** — Consensus/Repeater Node + Wasmtime VM + JSON-RPC/WS + On-Chain UI Bundle Store + In-Node Sharded Simulator (`slx-sim-worker`).
2. **`superoracle`** — All external Web2 real-world data feeds (`15` public connector domains) **plus** enterprise Commercial Banking & Payment Acquiring (`Airwallex`, `CONNECT2OCBC`, `ISO 20022`, `Stripe` → internal HFSes), with **zero local database (`0` Postgres / `0` SQLite)**.

---

## 1. Two-Tier $M$-out-of-$N$ BFT Truth Architecture

External data security is enforced **without** putting non-deterministic HTTP polling inside the Layer-1 node consensus engine and **without** complex off-chain P2P oracle gossip:

1. **Layer 1 — Per-Instance Source Cross-Check (`ConnectorHub`):**
   - Each `superoracle` instance maps its `--slot 0..4` to a distinct primary upstream agency/exchange and cross-checks market/financial quotes (`Yahoo Finance` vs `CNBC`, `Binance` vs `Coinbase`/`Kraken`, `ECB` vs `Open-ER`/`Yahoo FX`) locally before signing, rejecting single-API flash wicks or corrupted payloads.
2. **Layer 2 — On-Chain Bonded $M$-of-$N$ Consensus (`SuperOracle` HFS):**
   - Because SuperLexicon transactions carry `$0.00` user gas, independent `superoracle` instances submit directly to `SuperOracle` (`super_oracle.wasm`), which deterministically computes:
     - **Sorted BFT Median + MAD Spread** (`SCALAR_I64_STREAM`) across up to `9` bonded slots — so `< M` faulty oracles cannot move the median.
     - **$M$-of-$N$ Supermajority Quorum** (`DISCRETE_OUTCOME` & `BYTES32_DIGEST`).
     - **Automatic 50% PUSD Bond Slashing** (`finalizeFeed`) against outliers exceeding `max_deviation_x100` or contradicting finalized consensus.

---

## 2. 15 Built-In Public Data Connector Domains (`catalog` + `connectors`)

`superoracle seed` (or `superoracle run --auto-seed`) idempotently registers **30 curated representative feeds** (`1–3` per category) into `OracleRegistry`:

1. **`WEATHER_WMO` (`1`):** `Open-Meteo` 5-Agency NWP (`ECMWF`, `NOAA GFS`, `DWD ICON`, `JMA GSM`, `ECCC GEM`), **US NOAA NWS** (`api.weather.gov`), **Singapore NEA** (`data.gov.sg`), & **MET Norway**.
2. **`SEISMIC_FDSN` (`2`):** 5 Global FDSNWS Networks (`USGS ComCat`, `EMSC-EU`, `GFZ Potsdam`, `INGV Rome`, `NRCan Canada`).
3. **`HYDRO_GLOFAS` (`3`):** Copernicus `ECMWF GloFAS v4` river discharge + **USGS NWIS** real-time streamflow (`waterservices.usgs.gov`).
4. **`MARINE_SURGE` (`4`):** 5 Ocean Wave & Surge Models (`ECMWF WAM`, `NOAA WaveWatch III`, `DWD GWAM`, `Météo-France`, `ERA5`).
5. **`FX_SPOT` (`5`):** 5 Spot FX Providers (`ECB Frankfurter`, `Open-ER`, `Currency-CDN`, `Coinbase FX`, `Yahoo Finance FX`).
6. **`SPORTS_EVENTS` (`6`):** ESPN Global Scoreboards (`EPL`, `NBA`, `World Cup` → `DISCRETE_OUTCOME`).
7. **`WEBHOOK_DIGEST` (`7`):** Generic HTTPS JSON-Pointer `keccak256` payload attestation (`BYTES32_DIGEST`).
8. **`EQUITIES_YAHOO` (`8`):** **Yahoo Finance (`query1`/`query2`)** + **CNBC Real-Time Quote** (`^GSPC` S&P 500, `GC=F` Gold, `AAPL`, `BZ=F` Brent Crude).
9. **`AVIATION_FLIGHTS` (`9`):** **Live Flight Arrivals & Departures** across 3 independent ADS-B networks (`adsb.lol`, `opendata.adsb.fi`, `OpenSky Network`) enriched with **ICAO AviationWeather METAR** flight rules (`VFR`/`IFR`) & **FAA NAS Airport Delay** status (`WSSS` Changi, `KJFK`).
10. **`CRYPTO_MARKET` (`10`):** 5 Independent Exchanges (`Binance`, `Coinbase Exchange`, `Kraken`, `CoinGecko`, `OKX` + `Bitstamp` failover) for `BTC/USD`, `ETH/USD`, etc.
11. **`MACRO_RATES` (`11`):** **US Treasury FiscalData API** (`Treasury Bills`), **Yahoo Treasury Yields (`^TNX` 10Y)**, & **World Bank Open Data CPI Inflation**.
12. **`AIR_ENVIRONMENTAL` (`12`):** **Copernicus CAMS Air Quality** (`PM2.5`, `PM10`, `US-AQI`, `UV`) + **Singapore NEA Real-Time PM2.5**.
13. **`ENERGY_GRID_CARBON` (`13`):** **UK National Grid ESO Carbon Intensity (`gCO2/kWh`)** + 5-Model **Solar Irradiance (`GHI`/`DNI` W/m²)**.
14. **`SPACE_WEATHER_RF` (`14`):** **NOAA SWPC** + **GFZ Potsdam** Planetary Geomagnetic $K_p$ Storm Index & L1 Solar Wind Speed (`km/s`).
15. **`SHIPPING_TRANSIT` (`15`):** **Singapore LTA Live Available Taxi Fleet** + **NOAA CO-OPS Maritime Port Water Levels**.

---

## 3. Enterprise Banking, Payment Acquiring & Internal HFS Gateway (`superoracle::banking`)

Bridges **Airwallex Global Accounts & PA**, **CONNECT2OCBC (7 APIs)**, **ISO 20022 (`camt.053`/`camt.054`/`pain.001`)**, and **Stripe** with two-stage bank sweep reconciliation and balanced IFRS double-entry journals (`sum(Dr) == sum(Cr)`) into `AssetLedger`, `AccountingLedger`, `RewardVoucher`, `SuperOracle`, and arbitrary internal HFSes (`InvokeInternalHfs`).

---

## Quick Start (Two-App Stack)

```bash
# 1. Seed the 30 curated feeds across all 15 public domains into OracleRegistry (idempotent)
SUPERORACLE_PRIVATE_KEY=0x... cargo run --release -- seed --rpc http://127.0.0.1:8545

# 2. Inspect live OracleRegistry & SuperOracle feeds on Subnet 1 (zero keys required)
cargo run --release -- status --rpc https://node1.superlexicon.com/rpc

# 3. Distributed Production Mode (run 1 superoracle per node host with --slot 0..4)
SUPERORACLE_PRIVATE_KEY=0x... cargo run --release -- run --rpc http://127.0.0.1:8545 --slot 0 \
  --auto-seed --banking-config deploy/config.example.json --listen 0.0.0.0:9088

# 4. Compact Single-Host 3-Slot BFT Quorum Mode (drives 3 independent agency slots from 1 binary)
cargo run --release -- run --rpc http://127.0.0.1:8545 \
  --seed-tag SLX_TRANSIT_MM_V2:RdrZ0L1 --slot 0 \
  --quorum-slots 1,2 --quorum-seed-tags SLX_TRANSIT_MM_V2:RdrZ0L2,SLX_TRANSIT_MM_V2:RdrZ0L3 \
  --once
```

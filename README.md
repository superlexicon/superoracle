# SuperOracle (`superoracle` v0.2)

**Universal External-Systems Gateway & Stateless Multi-Domain BFT Oracle for SuperLexicon Halt-Free Subroutines (HFS).**

`superoracle` is a standalone, open-source (`MIT OR Apache-2.0`) Rust application designed to run alongside any SuperLexicon non-validator repeater or edge gateway node (`ws://` / `http://` JSON-RPC) while keeping consensus validator nodes 100% air-gapped from external networks.

It unifies **public BFT scientific/financial/event feeds** and **enterprise commercial banking & payment acquiring integrations** into a single binary and library crate (`superoracle`).

---

## 1. Stateless Zero-DB BFT Feed Engine (`chain`, `connectors`, `daemon`)

- **Zero Local Database (`0` SQLite / Postgres):**
  - All feed definitions, connector parameters, capability bitmasks, and per-reporter block cursors live on-chain inside `OracleRegistry` (`HFS_TYPE_ORACLE_REGISTRY`).
  - On cold start or host migration, `superoracle` needs only its **private key** and **node RPC URL** — recovering all active feeds and its last reported block via a single `eth_call` (`getActiveFeedsForReporter`).
- **One Canonical `SuperOracle` HFS (`super_oracle.wasm`):**
  - Unified staked PUSD reporter pool, 3 universal schemas (`SCALAR_I64_STREAM`, `DISCRETE_OUTCOME`, `BYTES32_DIGEST`), 32-step chronological ring buffer, and automatic 50% outlier bond slashing.
- **7 Built-In Multi-Agency Public Connectors (`--slot 0..4`):**
  1. **Weather (`WEATHER_WMO`):** `ECMWF IFS`, `NOAA GFS`, `DWD ICON`, `JMA GSM`, `ECCC GEM` (+ 3h barometric pressure tendency & MET Norway failover).
  2. **Seismic (`SEISMIC_FDSN`):** `USGS ComCat`, `EMSC`, `GFZ Potsdam`, `INGV`, `NRCan`.
  3. **River Flood (`HYDRO_GLOFAS`):** Copernicus `ECMWF GloFAS v4` (`Control`, `Mean`, `Median`, `P25`, `P75`).
  4. **Marine Surge (`MARINE_SURGE`):** `ECMWF WAM`, `NOAA Wave`, `DWD GWAM`, `Météo-France`, `ERA5-Ocean`.
  5. **FX & Asset Spot (`FX_SPOT`):** `ECB Frankfurter`, `Open ER-API`, `Fawazahmed Currency CDN`, `Coinbase Spot`.
  6. **Sports (`SPORTS_EVENTS`):** Public live scoreboard outcomes (`DISCRETE_OUTCOME`).
  7. **Webhook / IoT (`WEBHOOK_DIGEST`):** Canonical HTTPS/IoT JSON `keccak256` payload attestation.

---

## 2. Enterprise Banking, Payment Acquiring & Internal HFS Gateway (`superoracle::banking`)

Integrates corporate commercial banking rails and merchant payment acquirers directly into internal SuperLexicon Halt-Free Subroutines (`AssetLedger`, `AccountingLedger`, `RewardVoucher`, `SuperOracle`, and arbitrary HFS targets via `InvokeInternalHfs`):

- **Airwallex Global Accounts & Payment Acceptance (`airwallex_bank` + `airwallex`):**
  - Shared OAuth Bearer token cache + `x-timestamp` / `x-signature` HMAC-SHA256 webhook verification.
  - Pre-order crowdfunding holds (`auto_capture: false` / `PaymentConsent`) with Board-Resolution capture or `$0` cancellation, plus like-for-like multi-currency settlement (`USD` → `USD`, `SGD` → `SGD`).
  - Domestic `FAST` / `PayNow`, `ACH` / `Fedwire`, `SEPA`, and cross-border `SWIFT` transfers.
- **Official CONNECT2OCBC Corporate & Merchant Suite (7 APIs):**
  - OAuth 2.0 Webview Redirect & Token Vault (`10 calls/min` rate limiter), Corporate Transaction History (`corpTransHistory/1.0`), MEPS Initiation & Status Polling (`corp/payment/meps/1.0`), Corporate PayNow UEN Collections & Enquiry, and OCBC Merchant Card `/authorize`, `/sale`, `/capture`, `/void`, `/query`.
- **ISO 20022 (`camt.053` / `camt.054` / `pain.001`) & Stripe Acquiring:**
  - Two-stage acquirer-to-bank sweep reconciliation (`1140 Acquirer Clearing` → `1010 Cash at Bank`) in **both** arrival orders (batch-before-deposit and deposit-before-batch), strictly balanced double-entry IFRS sub-ledger (`sum(Dr) == sum(Cr)`), and crash-safe transactional HFS outbox relaying (direct or via sovereign `Identity.execute`).

---

## Quick Start

```bash
# 1. Inspect live OracleRegistry & SuperOracle feeds on Subnet 1 (zero keys required)
cargo run --release -- status --rpc https://node1.superlexicon.com/rpc

# 2. Run stateless BFT feed cycle (single tick or continuous)
SUPERORACLE_PRIVATE_KEY=0x... cargo run --release -- run --rpc http://127.0.0.1:8545 --slot 0 --once

# 3. Run unified Full-Stack SuperOracle (BFT Feeds + Banking/Acquiring Webhook & HFS Outbox Gateway)
SUPERORACLE_PRIVATE_KEY=0x... cargo run --release -- run --rpc http://127.0.0.1:8545 --slot 0 \
  --banking-config deploy/config.example.json --listen 0.0.0.0:9088

# 4. Run dedicated Banking & Acquiring Gateway mode (in-memory or snapshot-backed)
cargo run --release -- banking --config=deploy/config.example.json --listen=0.0.0.0:9088 --in-memory
```

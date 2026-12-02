//! `superoracle` — Universal External-Systems Gateway & Stateless Multi-Domain BFT Oracle Daemon
//! for SuperLexicon Halt-Free Subroutines (HFS).
//!
//! Combines:
//! 1. **Stateless 15-Domain Public BFT Feeds** (`catalog`, `chain`, `connectors`, `daemon`, `types`)
//!    backed by on-chain `OracleRegistry` & `SuperOracle` (`0` local DB: WMO/NOAA/NEA Weather,
//!    5-Network FDSN Seismic, GloFAS/USGS Hydrology, Marine Surge, 5-Provider FX, ESPN Sports,
//!    Webhook Digests, Yahoo Finance/CNBC Equities & Commodities, ADS-B/ICAO/FAA Live Flight
//!    Arrivals & Departures, 5-Exchange Crypto, US Treasury/World Bank Macro, CAMS/NEA Air Quality,
//!    UK Grid Carbon & Solar Irradiance, NOAA/GFZ Space Weather, and LTA/CO-OPS Transit & Maritime).
//! 2. **Enterprise Banking, Payment Acquiring & HFS Outbox Gateway** (`banking`) connecting
//!    **Airwallex**, **CONNECT2OCBC** (7 APIs), **ISO 20022**, and **Stripe** with two-stage
//!    acquirer-to-bank sweep reconciliation into internal HFSes (`AssetLedger`, `AccountingLedger`,
//!    `RewardVoucher`, `SuperOracle`, and arbitrary HFS targets).

pub mod banking;
pub mod catalog;
pub mod chain;
pub mod connectors;
pub mod daemon;
pub mod types;

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::catalog::*;
    use super::chain::*;
    use super::types::*;
    use ethereum_types::H160;

    #[test]
    fn test_signer_and_abi_roundtrip() {
        let signer = OracleSigner::from_seed_tag("SUPERORACLE_TEST_SLOT_0", DEFAULT_CHAIN_ID)
            .expect("valid signer");
        assert_ne!(signer.eoa_address(), H160::zero());

        let raw_tx = signer
            .sign_ordered_tx(
                0,
                Some(compute_hps_address(signer.eoa_address(), 0)),
                &[1, 2, 3, 4],
                5_000_000,
                &[],
            )
            .expect("sign tx");
        assert!(raw_tx.starts_with("0x"));

        let rules = pack_feed_rules(FeedSchema::ScalarI64Stream, ConnectorKind::EquitiesYahoo, 3);
        assert_eq!((rules >> 16) & 0xFF, 1);
        assert_eq!((rules >> 8) & 0xFF, 8);
        assert_eq!(rules & 0xFF, 3);

        let cd = encode_call(
            "registerReporter(uint64,uint64,string)",
            &[
                AbiArg::U64(CAP_ALL_PUBLIC),
                AbiArg::U64(2),
                AbiArg::Str("DWD-ICON-Node"),
            ],
        );
        assert_eq!(&cd[0..4], &selector("registerReporter(uint64,uint64,string)"));
    }

    #[test]
    fn test_all_15_connectors_and_curated_catalog_invariants() {
        assert_eq!(CAP_ALL_PUBLIC, 0x7FFF);
        let mut seen_ids = HashSet::new();
        let mut seen_connectors = HashSet::new();

        for spec in DEFAULT_CURATED_FEEDS {
            let fid = spec.feed_id();
            assert!(seen_ids.insert(fid), "duplicate curated feed_id: {}", spec.key);
            seen_connectors.insert(spec.connector);
            assert!(
                (CAP_ALL_PUBLIC & spec.connector.capability_bit()) != 0,
                "connector {:?} missing from CAP_ALL_PUBLIC",
                spec.connector
            );
            assert!(
                spec.label.len() <= 96 && spec.params_json.len() <= 384,
                "feed {} exceeds OracleRegistry bounds",
                spec.key
            );
            let _: serde_json::Value = serde_json::from_str(spec.params_json)
                .expect("curated params_json must be valid JSON");
        }

        // Verify all 15 connector categories (1..=15) have curated representative feeds!
        for raw in 1u8..=15u8 {
            let kind = ConnectorKind::from_u8(raw).expect("connector 1..=15");
            assert!(
                seen_connectors.contains(&kind),
                "missing curated feed for connector {:?}",
                kind
            );
        }
    }

    #[test]
    fn test_ws_to_http_rpc_url_normalization() {
        assert_eq!(
            normalize_rpc_url("wss://node1.superlexicon.com/rpc"),
            "https://node1.superlexicon.com/rpc"
        );
        assert_eq!(
            normalize_rpc_url("ws://192.168.50.91:8545"),
            "http://192.168.50.91:8545"
        );
    }
}

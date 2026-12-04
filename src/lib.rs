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
pub mod bootstrap;
pub mod catalog;
pub mod chain;
pub mod connectors;
pub mod daemon;
pub mod downstream;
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
    fn test_all_21_connectors_and_curated_catalog_invariants() {
        assert_eq!(CAP_ALL_PUBLIC, 0x001F_FFFF);
        assert_eq!(DEFAULT_CURATED_FEEDS.len(), 42);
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

        // Verify all 21 connector categories (1..=21) have curated representative feeds!
        for raw in 1u8..=21u8 {
            let kind = ConnectorKind::from_u8(raw).expect("connector 1..=21");
            assert!(
                seen_connectors.contains(&kind),
                "missing curated feed for connector {:?}",
                kind
            );
        }
    }

    #[test]
    fn test_html_rss_scraping_and_drand_hex_helpers() {
        use super::connectors::{count_aws_rss_disruptions, decode_hex32, scrape_aaa_fuel_html};

        let sample_aaa = r#"<tr><td>Current Avg.</td><td>$3.4961</td><td>$4.0363</td><td>$4.4244</td><td>$5.5961</td><td>$2.5712</td></tr>"#;
        let parsed = scrape_aaa_fuel_html(sample_aaa).expect("parse AAA fuel table row");
        assert!((parsed[0] - 3.4961).abs() < 1e-4);
        assert!((parsed[3] - 5.5961).abs() < 1e-4);
        assert!((parsed[4] - 2.5712).abs() < 1e-4);

        let sample_rss = r#"<rss><channel>
            <item><title>Service disruption: Amazon EC2 (US-EAST-1)</title><pubDate>Thu, 03 Dec 2026 01:00:00 GMT</pubDate></item>
            <item><title>[RESOLVED] Service disruption: S3</title><pubDate>Thu, 03 Dec 2026 00:10:00 GMT</pubDate></item>
        </channel></rss>"#;
        assert_eq!(count_aws_rss_disruptions(sample_rss, "03 Dec 2026"), 1);

        let hex = "7885a267d16dca09242674d19fa1a5950b482b7653f48ffabdc71c7a36a1bf4f";
        let raw = decode_hex32(hex).expect("valid 32B drand randomness hex");
        assert_eq!(raw[0], 0x78);
        assert_eq!(raw[31], 0x4f);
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

    #[test]
    fn test_sharded_downstream_oracle_signers_and_epa_aqi() {
        let wx0 = OracleSigner::from_sharded_seed_4(
            "SLX_WEATHER_ORACLE_REP_V1",
            0,
            0,
            DEFAULT_CHAIN_ID,
        )
        .expect("wx0");
        let ev0 = OracleSigner::from_sharded_seed_4(
            "SLX_EVENT_ORACLE_REP_V1",
            0,
            0,
            DEFAULT_CHAIN_ID,
        )
        .expect("ev0");
        assert_eq!(
            format!("0x{}", hex::encode(wx0.eoa_address().as_bytes())),
            "0xe6c0272e5d41d66244eca69920dfc0f7f34411b8"
        );
        assert_eq!(
            format!("0x{}", hex::encode(ev0.eoa_address().as_bytes())),
            "0xae2ed8217bdfcbd79bf9b0a434c9f43cf65b01e4"
        );

        let aqi_clean = super::connectors::pm25_to_us_epa_aqi(4.5);
        assert!((24.0..=26.0).contains(&aqi_clean));
        let aqi_mod = super::connectors::pm25_to_us_epa_aqi(22.2);
        assert!((70.0..=80.0).contains(&aqi_mod));
    }
}

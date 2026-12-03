//! Downstream Multi-Oracle HFS Synchronizer (`WeatherOracle` & `EventOracle`).
//!
//! Ensures the unified `superoracle` daemon not only updates the canonical 15-domain `SuperOracle`
//! HFS (`HFS_TYPE_SUPER_ORACLE`), but also automatically discovers and pushes live real-world
//! telemetry into specialized vertical Oracle HFSes registered in `HfsRegistry`:
//! - **`WeatherOracle` (`HFS_TYPE_WEATHER_ORACLE`)**: Refreshes any active parametric peril slot
//!   (`METEO_SYNOPTIC`, `SEISMIC_FAULT`, `RIVER_FLOOD`, `WILDFIRE_FWI`, `COASTAL_SURGE`) whose
//!   agency telemetry is `>= STALE_PERIL_BLOCKS` old using live `ConnectorHub` observations.
//! - **`EventOracle` (`HFS_TYPE_EVENT_ORACLE`)**: Refreshes active real-world macro, commodity,
//!   semiconductor/tech, and aviation markets (`category != "WORLD CUP"`) whose agency probability
//!   reading is `>= STALE_EVENT_BLOCKS` old, derived from live US Treasury, Yahoo/CNBC Brent/Tech,
//!   and Changi ADS-B feeds (plus optional `BettingExchange.syncOracleProbability`).

use std::collections::HashSet;
use std::time::Duration;

use anyhow::Result;
use chrono::{Datelike, Utc};
use ethereum_types::H160;
use tracing::{info, warn};

use crate::chain::{
    compute_hps_address, decode_address_word, decode_u64_word, encode_call, read_u64_be,
    unwrap_abi_bytes, AbiArg, OracleRpcClient, OracleSigner, DEFAULT_CHAIN_ID,
};
use crate::connectors::ConnectorHub;
use crate::types::{ConnectorKind, ObservationValue};

pub const HFS_TYPE_WEATHER_ORACLE: &str = "WEATHER_ORACLE";
pub const HFS_TYPE_WEATHER_INSURANCE: &str = "WEATHER_INSURANCE";
pub const HFS_TYPE_EVENT_ORACLE: &str = "EVENT_ORACLE";

const WEATHER_SEED_PREFIX: &str = "SLX_WEATHER_ORACLE_REP_V1";
const EVENT_SEED_PREFIX: &str = "SLX_SO_EVENT_ORACLE_REP_V2";

/// Only refresh a `WeatherOracle` or `EventOracle` slot once its last on-chain block is at least
/// 75 blocks (~5 minutes) behind head, avoiding any redundant transactions or nonce contention.
const STALE_PERIL_BLOCKS: u64 = 75;
const STALE_EVENT_BLOCKS: u64 = 75;

#[derive(Debug, Clone, Default)]
pub struct DownstreamSyncStats {
    pub weather_oracle: Option<H160>,
    pub event_oracle: Option<H160>,
    pub weather_updates: usize,
    pub event_updates: usize,
}

fn read_u16_be(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

fn unpack_coords(coords_packed: u64) -> (f64, f64) {
    let lat_micro = ((coords_packed >> 32) as u32) as i32;
    let lon_micro = (coords_packed as u32) as i32;
    (lat_micro as f64 / 1_000_000.0, lon_micro as f64 / 1_000_000.0)
}

/// Converts `ConnectorHub`'s `WeatherWmo` packed covariates (`c0 = (temp+100)*10`) into
/// `WeatherOracle`'s expected `[temp_x10: i16, precip_x10: u16, gust_x10: u16, press_x10: u16]`.
fn convert_to_weather_oracle_synop(metric_kind: u8, cov: u64) -> u64 {
    if matches!(metric_kind, 7 | 8 | 10) {
        return cov;
    }
    let c0 = ((cov >> 48) & 0xFFFF) as i32;
    let c1 = (cov >> 32) & 0xFFFF;
    let c2 = (cov >> 16) & 0xFFFF;
    let temp_x10_signed = (c0 - 1_000).clamp(-3_000, 3_000) as i16 as u16 as u64;
    let press_x10 = 10_125u64;
    (temp_x10_signed << 48) | (c1 << 32) | (c2 << 16) | press_x10
}

pub async fn sync_downstream_oracle_hfses(
    rpc: &OracleRpcClient,
    hfs_registry: H160,
    cur_blk: u64,
    slot: usize,
    hub: &ConnectorHub,
) -> DownstreamSyncStats {
    let mut out = DownstreamSyncStats::default();
    let norm_slot = slot % 5;

    if let Ok(Some(wx_oracle)) = rpc
        .discover_hfs_by_type(hfs_registry, HFS_TYPE_WEATHER_ORACLE)
        .await
    {
        out.weather_oracle = Some(wx_oracle);
        let wx_ins = rpc
            .discover_hfs_by_type(hfs_registry, HFS_TYPE_WEATHER_INSURANCE)
            .await
            .ok()
            .flatten();
        match sync_weather_oracle_slot(rpc, wx_oracle, wx_ins, cur_blk, norm_slot, hub).await {
            Ok(n) => out.weather_updates = n,
            Err(e) => warn!("⚠ [Slot {norm_slot}] WeatherOracle sync warning: {e}"),
        }
    }

    if let Ok(Some(ev_oracle)) = rpc
        .discover_hfs_by_type(hfs_registry, HFS_TYPE_EVENT_ORACLE)
        .await
    {
        out.event_oracle = Some(ev_oracle);
        match sync_event_oracle_slot(rpc, ev_oracle, cur_blk, norm_slot, hub).await {
            Ok(n) => out.event_updates = n,
            Err(e) => warn!("⚠ [Slot {norm_slot}] EventOracle sync warning: {e}"),
        }
    }

    out
}

async fn sync_weather_oracle_slot(
    rpc: &OracleRpcClient,
    wx_oracle: H160,
    wx_ins: Option<H160>,
    cur_blk: u64,
    slot: usize,
    hub: &ConnectorHub,
) -> Result<usize> {
    let rep_signer = OracleSigner::from_sharded_seed_4(
        WEATHER_SEED_PREFIX,
        slot,
        slot % 4,
        DEFAULT_CHAIN_ID,
    )?;
    let rep_identity = compute_hps_address(rep_signer.eoa_address(), 0);
    let id_reg = decode_address_word(
        &rpc.eth_call(wx_oracle, &encode_call("identityRegistry()", &[]))
            .await?,
    );
    if id_reg == H160::zero() {
        return Ok(0);
    }

    let mut seen_perils: HashSet<[u8; 32]> = HashSet::new();
    let mut peril_ids: Vec<[u8; 32]> = Vec::new();

    // 1. Prioritize all active WeatherInsurance policy perils (`getPoliciesOverview()`)
    if let Some(ins_addr) = wx_ins {
        if let Ok(ov_hex) = rpc
            .eth_call(ins_addr, &encode_call("getPoliciesOverview()", &[]))
            .await
        {
            if let Ok(ov) = unwrap_abi_bytes(&ov_hex) {
                let mut p = 32usize;
                while p + 192 <= ov.len() {
                    let pol_status = ov[p + 2];
                    let ora_status = ov[p + 6];
                    let ora_addr = H160::from_slice(&ov[p + 40..p + 60]);
                    if pol_status == 1 && ora_status == 1 && ora_addr == wx_oracle {
                        let mut pid = [0u8; 32];
                        pid.copy_from_slice(&ov[p + 8..p + 40]);
                        if seen_perils.insert(pid) {
                            peril_ids.push(pid);
                        }
                    }
                    p += 192;
                }
            }
        }
    }

    // 2. Also include head & tail perils directly on WeatherOracle
    let total_perils = decode_u64_word(
        &rpc.eth_call(wx_oracle, &encode_call("perilCount()", &[]))
            .await?,
    );
    let mut offsets = vec![0u64];
    if total_perils > 16 {
        offsets.push(total_perils.saturating_sub(16));
    }
    for off in offsets {
        let slice_cd = encode_call(
            "getPerilsSlice(uint64,uint64)",
            &[AbiArg::U64(off), AbiArg::U64(16)],
        );
        let Ok(slice_hex) = rpc.eth_call(wx_oracle, &slice_cd).await else {
            continue;
        };
        let Ok(raw) = unwrap_abi_bytes(&slice_hex) else {
            continue;
        };
        if raw.len() < 16 {
            continue;
        }
        let returned = read_u64_be(&raw, 8) as usize;
        let mut pos = 16usize;
        for _ in 0..returned {
            if pos + 32 + 128 + 4 > raw.len() {
                break;
            }
            let mut peril_id = [0u8; 32];
            peril_id.copy_from_slice(&raw[pos..pos + 32]);
            let ver = &raw[pos + 32..pos + 160];
            let status = ver[1];
            let coverage_end_block = read_u64_be(ver, 32);
            let t_len = read_u16_be(&raw, pos + 160) as usize;
            let r_len = read_u16_be(&raw, pos + 162) as usize;
            if pos + 164 + t_len + r_len > raw.len() {
                break;
            }
            pos += 164 + t_len + r_len;
            if status == 1 && cur_blk < coverage_end_block && seen_perils.insert(peril_id) {
                peril_ids.push(peril_id);
            }
        }
    }

    let mut updated = 0usize;
    let doy = Utc::now().ordinal() as u64;

    for peril_id in peril_ids {
        // Inspect peril metadata & our reporter slot inside `getPerilDetails(perilId)`
        let det_cd = encode_call("getPerilDetails(bytes32)", &[AbiArg::Bytes32(peril_id)]);
        let Ok(det_hex) = rpc.eth_call(wx_oracle, &det_cd).await else {
            continue;
        };
        let Ok(det) = unwrap_abi_bytes(&det_hex) else {
            continue;
        };
        if det.len() < 156 {
            continue;
        }
        let status = det[1];
        let rep_cnt = det[2] as usize;
        let metric_kind = det[4];
        let coverage_end_block = read_u64_be(&det, 32);
        let coords_packed = read_u64_be(&det, 104);
        if status != 1 || cur_blk >= coverage_end_block {
            continue;
        }
        let dt_len = read_u16_be(&det, 150) as usize;
        let dr_len = read_u16_be(&det, 152) as usize;
        let ds_len = read_u16_be(&det, 154) as usize;
        if 156 + dt_len > det.len() {
            continue;
        }
        let title = String::from_utf8_lossy(&det[156..156 + dt_len]).to_string();
        let slots_off = 156 + dt_len + dr_len + ds_len;

        let mut my_slot_stale = false;
        for i in 0..rep_cnt {
            let so = slots_off + i * 104;
            if so + 104 > det.len() {
                break;
            }
            let slot_id = H160::from_slice(&det[so..so + 20]);
            if slot_id == rep_identity {
                let tel_blk = read_u64_be(&det, so + 48);
                let has_tel = det[so + 59];
                if has_tel == 0 || cur_blk >= tel_blk.saturating_add(STALE_PERIL_BLOCKS) {
                    my_slot_stale = true;
                }
                break;
            }
        }
        if !my_slot_stale {
            continue;
        }

        let (lat, lon) = unpack_coords(coords_packed);
        let (conn, params_json) = match metric_kind {
            7 => (
                ConnectorKind::SeismicFdsn,
                format!(r#"{{"lat":{lat:.4},"lon":{lon:.4},"radius_km":450}}"#),
            ),
            8 => (
                ConnectorKind::HydroGlofas,
                format!(r#"{{"lat":{lat:.4},"lon":{lon:.4}}}"#),
            ),
            10 => (
                ConnectorKind::MarineSurge,
                format!(r#"{{"lat":{lat:.4},"lon":{lon:.4}}}"#),
            ),
            _ => (
                ConnectorKind::WeatherWmo,
                format!(r#"{{"lat":{lat:.4},"lon":{lon:.4},"metric_kind":{metric_kind}}}"#),
            ),
        };

        let obs = match hub.fetch_connector(conn, &params_json).await {
            Ok(o) => o,
            Err(e) => {
                warn!("⚠ [Slot {slot}] WeatherOracle connector fetch failed for '{title}': {e}");
                continue;
            }
        };
        let ObservationValue::Scalar {
            value_x100,
            covariates_packed,
        } = obs.value
        else {
            continue;
        };
        let synop_packed = convert_to_weather_oracle_synop(metric_kind, covariates_packed);
        let submit_cd = encode_call(
            "submitPhysicalTelemetry(bytes32,uint64,uint64,uint64,uint64,bytes32)",
            &[
                AbiArg::Bytes32(peril_id),
                AbiArg::U64(0),
                AbiArg::U64(value_x100 as u64),
                AbiArg::U64(synop_packed),
                AbiArg::U64(doy),
                AbiArg::Bytes32(obs.raw_digest),
            ],
        );

        if let Ok(tx_hash) = rpc
            .execute_via_identity_fast(
                &rep_signer,
                rep_identity,
                wx_oracle,
                &submit_cd,
                &[id_reg],
                Duration::from_secs(10),
            )
            .await
        {
            updated += 1;
            info!(
                "✓ [Slot {slot} | {}] Synced WeatherOracle peril '{title}' (val_x100={value_x100}) -> tx {tx_hash}",
                obs.source_name
            );
            if updated >= 3 {
                break;
            }
        }
    }

    Ok(updated)
}

async fn derive_live_event_prob_bps(
    hub: &ConnectorHub,
    category: &str,
    title: &str,
    source_spec: &str,
) -> Result<(String, u64, [u8; 32])> {
    if let Some(json_part) = source_spec.trim().strip_prefix("SO_JSON:") {
        let parsed_opt = serde_json::from_str::<serde_json::Value>(json_part).ok().or_else(|| {
            // Gracefully handle 160-byte EventOracle `sourceSpec` cap by matching `"d"` + `"key"` in catalog
            let extract_str = |tag: &str| -> Option<String> {
                let idx = json_part.find(tag)?;
                let rest = &json_part[idx + tag.len()..];
                let q1 = rest.find('"')?;
                let after = &rest[q1 + 1..];
                let q2 = after.find('"')?;
                Some(after[..q2].to_string())
            };
            let extract_num = |tag: &str| -> Option<i64> {
                let idx = json_part.find(tag)?;
                let rest = json_part[idx + tag.len()..].trim_start();
                let end = rest
                    .find(|c: char| !c.is_ascii_digit() && c != '-')
                    .unwrap_or(rest.len());
                rest[..end].parse::<i64>().ok()
            };
            let d = extract_str("\"d\":")?;
            let k = extract_str("\"key\":")?;
            let cat_spec = crate::catalog::DEFAULT_CURATED_FEEDS
                .iter()
                .find(|f| f.domain_code == d && f.key == k)?;
            let p_val = serde_json::from_str::<serde_json::Value>(cat_spec.params_json)
                .unwrap_or_else(|_| serde_json::json!({}));
            Some(serde_json::json!({
                "c": cat_spec.connector as u8,
                "d": d,
                "key": k,
                "p": p_val,
                "op": extract_str("\"op\":").unwrap_or_else(|| ">=".to_string()),
                "k": extract_num("\"k\":").unwrap_or(1000),
                "s": extract_num("\"s\":").unwrap_or(500),
            }))
        });
        if let Some(v) = parsed_opt {
            let conn_u8 = v.get("c").and_then(|x| x.as_u64()).unwrap_or(0) as u8;
            if let Some(conn) = ConnectorKind::from_u8(conn_u8) {
                let p_str = v
                    .get("p")
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "{}".to_string());
                let op = v.get("op").and_then(|x| x.as_str()).unwrap_or(">=");
                let strike_x100 = v.get("k").and_then(|x| x.as_i64()).unwrap_or(0);
                let scale = v.get("s").and_then(|x| x.as_i64()).unwrap_or(100).max(1);
                let obs = hub.fetch_connector(conn, &p_str).await?;
                let prob_bps = match obs.value {
                    ObservationValue::Scalar { value_x100, .. } => {
                        let signed_diff = if op == "<=" {
                            strike_x100.saturating_sub(value_x100)
                        } else {
                            value_x100.saturating_sub(strike_x100)
                        };
                        let delta_bps = (signed_diff.saturating_mul(2_200)) / scale;
                        (5_000i64.saturating_add(delta_bps)).clamp(700, 9_300) as u64
                    }
                    ObservationValue::Discrete { outcome_code, .. } => {
                        if outcome_code as i64 == strike_x100.max(1) {
                            7_800
                        } else {
                            3_400
                        }
                    }
                    ObservationValue::Digest { attested_root } => {
                        // Even/odd LSB parity market for drand / webhook roots (~50% prior, nudged by digest byte)
                        let parity_nudge = ((attested_root[31] as i64) - 128) * 6;
                        (5_000i64 + parity_nudge).clamp(3_800, 6_200) as u64
                    }
                };
                return Ok((obs.source_name, prob_bps, obs.raw_digest));
            }
        }
    }

    let cat_up = category.trim().to_uppercase();
    let title_up = title.to_uppercase();

    if cat_up == "MACRO" || title_up.contains("FOMC") || title_up.contains("TREASURY") {
        let obs = hub
            .fetch_connector(ConnectorKind::MacroRates, r#"{"kind":"us_tbill"}"#)
            .await?;
        if let ObservationValue::Scalar { value_x100, .. } = obs.value {
            // `value_x100` is US T-Bill rate in bps (e.g., 401 bps = 4.01% vs 4.00% FOMC threshold)
            let diff_bps = 400i64 - value_x100; // positive when rate <= 4.00%
            let prob = (5_200i64 + diff_bps * 38).clamp(800, 9_200) as u64;
            return Ok((obs.source_name, prob, obs.raw_digest));
        }
    }

    if cat_up == "COMMODITIES" || title_up.contains("BRENT") || title_up.contains("CRUDE") {
        let obs = hub
            .fetch_connector(
                ConnectorKind::EquitiesYahoo,
                r#"{"symbol":"BZ=F","cnbc_symbol":"@LCO.1","decimals":2}"#,
            )
            .await?;
        if let ObservationValue::Scalar { value_x100, .. } = obs.value {
            // `value_x100` is Brent USD/bbl * 100 vs $85.00/bbl (8500) threshold
            let diff_cents = value_x100 - 8_500;
            let prob = (5_000i64 + (diff_cents * 16) / 10).clamp(600, 9_400) as u64;
            return Ok((obs.source_name, prob, obs.raw_digest));
        }
    }

    if cat_up == "AVIATION" || title_up.contains("CHANGI") {
        let obs = hub
            .fetch_connector(
                ConnectorKind::AviationFlights,
                r#"{"icao":"WSSS","lat":1.3644,"lon":103.9915,"radius_nm":30,"metric":"movements"}"#,
            )
            .await?;
        if let ObservationValue::Scalar { value_x100, .. } = obs.value {
            let movements = value_x100 / 100;
            let prob = (4_200i64 + movements * 65).clamp(1_200, 8_900) as u64;
            return Ok((obs.source_name, prob, obs.raw_digest));
        }
    }

    // Default (`TECH` / `SEMICONDUCTOR` / Equities): live NASDAQ / S&P 500 momentum
    let obs = hub
        .fetch_connector(
            ConnectorKind::EquitiesYahoo,
            r#"{"symbol":"^GSPC","cnbc_symbol":".SPX","decimals":2}"#,
        )
        .await?;
    if let ObservationValue::Scalar {
        covariates_packed, ..
    } = obs.value
    {
        let chg_bps_signed = (((covariates_packed >> 48) & 0xFFFF) as i64) - 32_768;
        let prob = (5_400i64 + chg_bps_signed * 8).clamp(1_000, 9_000) as u64;
        return Ok((obs.source_name, prob, obs.raw_digest));
    }
    anyhow::bail!("unsupported event observation")
}

async fn sync_event_oracle_slot(
    rpc: &OracleRpcClient,
    ev_oracle: H160,
    cur_blk: u64,
    slot: usize,
    hub: &ConnectorHub,
) -> Result<usize> {
    let rep_signer = OracleSigner::from_sharded_seed_4(
        EVENT_SEED_PREFIX,
        slot,
        slot % 4,
        DEFAULT_CHAIN_ID,
    )?;
    let rep_identity = compute_hps_address(rep_signer.eoa_address(), 0);
    let id_reg = decode_address_word(
        &rpc.eth_call(ev_oracle, &encode_call("identityRegistry()", &[]))
            .await?,
    );
    if id_reg == H160::zero() {
        return Ok(0);
    }

    let mut updated = 0usize;
    for off in [0u64, 20u64] {
        let slice_cd = encode_call(
            "getEventsSlice(uint64,uint64)",
            &[AbiArg::U64(off), AbiArg::U64(20)],
        );
        let Ok(slice_hex) = rpc.eth_call(ev_oracle, &slice_cd).await else {
            break;
        };
        let Ok(raw) = unwrap_abi_bytes(&slice_hex) else {
            break;
        };
        if raw.len() < 16 {
            break;
        }
        let returned = read_u64_be(&raw, 8) as usize;
        if returned == 0 {
            break;
        }
        let mut pos = 16usize;

        for _ in 0..returned {
            if pos + 32 + 96 + 4 > raw.len() {
                break;
            }
            let mut event_id = [0u8; 32];
            event_id.copy_from_slice(&raw[pos..pos + 32]);
            let ver = &raw[pos + 32..pos + 128];
            let status = ver[1];
            let earliest_resolve_block = read_u64_be(ver, 48);

            let t_len = read_u16_be(&raw, pos + 128) as usize;
            let c_len = read_u16_be(&raw, pos + 130) as usize;
            if pos + 132 + t_len + c_len > raw.len() {
                break;
            }
            let title = String::from_utf8_lossy(&raw[pos + 132..pos + 132 + t_len]).to_string();
            let category =
                String::from_utf8_lossy(&raw[pos + 132 + t_len..pos + 132 + t_len + c_len]).to_string();
            pos += 132 + t_len + c_len;

            if status != 1
                || cur_blk >= earliest_resolve_block
                || category.eq_ignore_ascii_case("WORLD CUP")
            {
                continue;
            }

            // Check our specific reporter slot inside `getEventDetails(eventId)`
            let det_cd = encode_call("getEventDetails(bytes32)", &[AbiArg::Bytes32(event_id)]);
            let Ok(det_hex) = rpc.eth_call(ev_oracle, &det_cd).await else {
                continue;
            };
            let Ok(det) = unwrap_abi_bytes(&det_hex) else {
                continue;
            };
            if det.len() < 124 {
                continue;
            }
            let rep_cnt = det[2] as usize;
            let dt_len = read_u16_be(&det, 118) as usize;
            let dc_len = read_u16_be(&det, 120) as usize;
            let ds_len = read_u16_be(&det, 122) as usize;
            let slots_off = 124 + dt_len + dc_len + ds_len;
            if slots_off > det.len() {
                continue;
            }
            let source_spec =
                String::from_utf8_lossy(&det[124 + dt_len + dc_len..slots_off]).to_string();

            let mut my_slot_stale = false;
            for i in 0..rep_cnt {
                let so = slots_off + i * 108;
                if so + 108 > det.len() {
                    break;
                }
                let slot_id = H160::from_slice(&det[so..so + 20]);
                if slot_id == rep_identity {
                    let prob_blk = read_u64_be(&det, so + 28);
                    if cur_blk >= prob_blk.saturating_add(STALE_EVENT_BLOCKS) {
                        my_slot_stale = true;
                    }
                    break;
                }
            }
            if !my_slot_stale {
                continue;
            }

            let (src_name, prob_bps, digest) =
                match derive_live_event_prob_bps(hub, &category, &title, &source_spec).await {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("⚠ [Slot {slot}] EventOracle connector fetch failed for '{title}': {e}");
                        continue;
                    }
                };

            let submit_cd = encode_call(
                "submitProbability(bytes32,uint64,bytes32)",
                &[
                    AbiArg::Bytes32(event_id),
                    AbiArg::U64(prob_bps),
                    AbiArg::Bytes32(digest),
                ],
            );

            if let Ok(tx_hash) = rpc
                .execute_via_identity_fast(
                    &rep_signer,
                    rep_identity,
                    ev_oracle,
                    &submit_cd,
                    &[id_reg],
                    Duration::from_secs(10),
                )
                .await
            {
                updated += 1;
                info!(
                    "✓ [Slot {slot} | {src_name}] Synced EventOracle [{category}] '{title}' -> {prob_bps} bps (tx {tx_hash})"
                );
                if updated >= 6 {
                    return Ok(updated);
                }
            }
        }
    }

    Ok(updated)
}

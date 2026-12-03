//! Stateless `SuperOracleDaemon` — recovers 100% of feed assignments & cursors from `OracleRegistry`
//! on-chain (`Zero Local DB`) and streams 15-domain BFT reports to `SuperOracle`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use axum::{routing::get, Json, Router};
use ethereum_types::{H160, H256};
use serde::Serialize;
use serde_json::json;
use tracing::{info, warn};

use crate::catalog::{CuratedFeedSpec, DEFAULT_CURATED_FEEDS};
use crate::chain::{
    compute_hps_address, decode_address_word, decode_assigned_feeds_page_hex,
    decode_feed_state_hex, decode_u64_word, encode_call, parse_h160, read_u64_be, unwrap_abi_bytes,
    AbiArg, OracleRpcClient, OracleSigner, SUBNET1_HFS_REGISTRY_HEX,
};
use crate::connectors::ConnectorHub;
use crate::downstream::{
    sync_downstream_oracle_hfses, DownstreamSyncStats, HFS_TYPE_EVENT_ORACLE,
    HFS_TYPE_WEATHER_ORACLE,
};
use crate::types::{
    pack_feed_rules, AssignedFeed, ConnectorKind, FeedSchema, ObservationValue, CAP_ALL_PUBLIC,
};

#[derive(Clone)]
pub struct ExtraSlotWorker {
    pub agency_slot: usize,
    pub signer: OracleSigner,
    pub identity_override: Option<H160>,
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub rpc_url: String,
    pub hfs_registry: H160,
    pub oracle_registry_override: Option<H160>,
    pub super_oracle_override: Option<H160>,
    pub identity_override: Option<H160>,
    pub agency_slot: usize,
    pub capabilities_mask: u64,
    pub endpoint_label: String,
    pub poll_interval: Duration,
    pub http_cache_ttl: Duration,
    pub crosscheck: bool,
    pub auto_seed_catalog: bool,
    pub max_feeds_per_tick: usize,
    pub status_port: Option<u16>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            rpc_url: crate::chain::DEFAULT_PUBLIC_RPC_URL.to_string(),
            hfs_registry: parse_h160(SUBNET1_HFS_REGISTRY_HEX).expect("valid default registry"),
            oracle_registry_override: None,
            super_oracle_override: None,
            identity_override: None,
            agency_slot: 0,
            capabilities_mask: CAP_ALL_PUBLIC,
            endpoint_label: "SuperOracle-Public-Node".to_string(),
            poll_interval: Duration::from_secs(6),
            http_cache_ttl: Duration::from_secs(180),
            crosscheck: true,
            auto_seed_catalog: false,
            max_feeds_per_tick: 0,
            status_port: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DaemonRuntimeSnapshot {
    pub rpc_url: String,
    pub last_chain_block: u64,
    pub oracle_registry: String,
    pub super_oracle: String,
    pub weather_oracle: String,
    pub event_oracle: String,
    pub reporter_identity: String,
    pub agency_slot: usize,
    pub active_quorum_slots: Vec<usize>,
    pub crosscheck_enabled: bool,
    pub staked_bond_units: u64,
    pub active_feeds_count: usize,
    pub total_submissions_session: u64,
    pub downstream_weather_submissions: u64,
    pub downstream_event_submissions: u64,
}

pub struct SuperOracleDaemon {
    pub cfg: DaemonConfig,
    pub rpc: OracleRpcClient,
    pub signer: Option<OracleSigner>,
    pub hub: ConnectorHub,
    pub extra_workers: Vec<(usize, OracleSigner, Option<H160>, ConnectorHub)>,
    pub snapshot: Arc<Mutex<DaemonRuntimeSnapshot>>,
    backoff: Arc<Mutex<HashMap<H256, (u32, Instant)>>>,
    last_downstream_block: Arc<Mutex<u64>>,
    seeded_catalog: bool,
}

impl SuperOracleDaemon {
    pub fn new(cfg: DaemonConfig, signer: Option<OracleSigner>) -> Self {
        let rpc = OracleRpcClient::new(&cfg.rpc_url);
        let hub = ConnectorHub::with_crosscheck(cfg.agency_slot, cfg.http_cache_ttl, cfg.crosscheck);
        let snapshot = Arc::new(Mutex::new(DaemonRuntimeSnapshot {
            rpc_url: rpc.rpc_url().to_string(),
            agency_slot: cfg.agency_slot,
            active_quorum_slots: vec![cfg.agency_slot],
            crosscheck_enabled: cfg.crosscheck,
            ..Default::default()
        }));
        Self {
            cfg,
            rpc,
            signer,
            hub,
            extra_workers: Vec::new(),
            snapshot,
            backoff: Arc::new(Mutex::new(HashMap::new())),
            last_downstream_block: Arc::new(Mutex::new(0)),
            seeded_catalog: false,
        }
    }

    pub fn add_extra_slot_workers(&mut self, workers: Vec<ExtraSlotWorker>) {
        let mut slots = vec![self.cfg.agency_slot];
        for w in workers {
            let slot = w.agency_slot % 5;
            if !slots.contains(&slot) {
                slots.push(slot);
            }
            let hub = ConnectorHub::with_crosscheck(slot, self.cfg.http_cache_ttl, self.cfg.crosscheck);
            self.extra_workers
                .push((slot, w.signer, w.identity_override, hub));
        }
        if let Ok(mut snap) = self.snapshot.lock() {
            snap.active_quorum_slots = slots;
        }
    }

    pub async fn resolve_contracts(&self) -> Result<(H160, H160)> {
        if let (Some(or), Some(so)) = (
            self.cfg.oracle_registry_override,
            self.cfg.super_oracle_override,
        ) {
            return Ok((or, so));
        }
        let (disc_or, disc_so) = self
            .rpc
            .discover_oracle_contracts(self.cfg.hfs_registry)
            .await?;
        let or_addr = self
            .cfg
            .oracle_registry_override
            .or(disc_or)
            .ok_or_else(|| anyhow!("ORACLE_REGISTRY not found in HfsRegistry"))?;
        let so_addr = self
            .cfg
            .super_oracle_override
            .or(disc_so)
            .ok_or_else(|| anyhow!("SUPER_ORACLE not found in HfsRegistry"))?;
        Ok((or_addr, so_addr))
    }

    pub async fn resolve_identity_for_signer(
        &self,
        oracle_registry: H160,
        signer: &OracleSigner,
        id_override: Option<H160>,
    ) -> Result<H160> {
        if let Some(id) = id_override {
            return Ok(id);
        }
        let derived = compute_hps_address(signer.eoa_address(), 0);
        let id_reg_cd = encode_call("identityRegistry()", &[]);
        let id_reg = decode_address_word(&self.rpc.eth_call(oracle_registry, &id_reg_cd).await?);
        if id_reg != H160::zero() {
            let valid_cd = encode_call("isValidIdentity(address)", &[AbiArg::Address(derived)]);
            let valid = decode_u64_word(&self.rpc.eth_call(id_reg, &valid_cd).await?) == 1;
            if !valid {
                anyhow::bail!(
                    "derived Identity 0x{} is not registered in IdentityRegistry 0x{} (pass --identity 0x... or deploy Identity first)",
                    hex::encode(derived.as_bytes()),
                    hex::encode(id_reg.as_bytes())
                );
            }
        }
        Ok(derived)
    }

    pub async fn resolve_reporter_identity(&self, oracle_registry: H160) -> Result<H160> {
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| anyhow!("missing reporter private key"))?;
        self.resolve_identity_for_signer(oracle_registry, signer, self.cfg.identity_override)
            .await
    }

    /// Paginates through `OracleRegistry.getActiveFeedsForReporter` in 20-item pages so `VIEW_BUF`
    /// never overflows even when `>32` feeds are active across all 15 domains.
    pub async fn fetch_all_active_feeds(
        &self,
        oracle_registry: H160,
        reporter: H160,
    ) -> Result<(u64, Vec<AssignedFeed>)> {
        const PAGE_SIZE: u64 = 20;
        let mut offset = 0u64;
        let cur_blk;
        let mut all = Vec::new();

        loop {
            let feeds_cd = encode_call(
                "getActiveFeedsForReporter(address,uint64,uint64)",
                &[
                    AbiArg::Address(reporter),
                    AbiArg::U64(offset),
                    AbiArg::U64(PAGE_SIZE),
                ],
            );
            let feeds_hex = self.rpc.eth_call(oracle_registry, &feeds_cd).await?;
            let (blk, total_matched, page) = decode_assigned_feeds_page_hex(&feeds_hex)?;
            let page_len = page.len() as u64;
            all.extend(page);
            offset += page_len;
            if page_len == 0 || offset >= total_matched {
                cur_blk = blk;
                break;
            }
        }
        Ok((cur_blk, all))
    }

    /// Idempotently registers any missing curated feeds from `DEFAULT_CURATED_FEEDS` (`30` feeds
    /// across all `15` public data domains) into `OracleRegistry`.
    pub async fn seed_curated_feeds(&self, specs: &[CuratedFeedSpec]) -> Result<usize> {
        let (oracle_registry, super_oracle) = self.resolve_contracts().await?;
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| anyhow!("missing signer for seeding"))?;
        let my_identity = self.resolve_reporter_identity(oracle_registry).await?;
        let id_reg = decode_address_word(
            &self
                .rpc
                .eth_call(oracle_registry, &encode_call("identityRegistry()", &[]))
                .await?,
        );

        let mut pending_batch: Vec<(&CuratedFeedSpec, [u8; 32], Vec<u8>)> = Vec::new();
        for spec in specs {
            let fid = spec.feed_id();
            let check_cd = encode_call("getFeedSpec(bytes32)", &[AbiArg::Bytes32(fid)]);
            let existing_bytes =
                unwrap_abi_bytes(&self.rpc.eth_call(oracle_registry, &check_cd).await?)?;
            if existing_bytes.len() >= 128 && existing_bytes[32] != 0 {
                continue;
            }

            let rules = pack_feed_rules(spec.schema, spec.connector, spec.quorum_m);
            let reg_cd = encode_call(
                "registerFeed(bytes32,uint64,uint64,uint64,uint64,address,string,bytes)",
                &[
                    AbiArg::Bytes32(fid),
                    AbiArg::U64(rules),
                    AbiArg::U64(spec.cadence_blocks),
                    AbiArg::U64(0),
                    AbiArg::U64(spec.max_deviation_x100),
                    AbiArg::Address(super_oracle),
                    AbiArg::Str(spec.label),
                    AbiArg::Bytes(spec.params_json.as_bytes()),
                ],
            );
            pending_batch.push((spec, fid, reg_cd));
        }

        let mut newly_registered = 0usize;
        for chunk in pending_batch.chunks(10) {
            let calls: Vec<(H160, Vec<u8>, Vec<H160>)> = chunk
                .iter()
                .map(|(_spec, _fid, cd)| (oracle_registry, cd.clone(), vec![id_reg, super_oracle]))
                .collect();
            let txs = self
                .rpc
                .execute_batch_via_identity(signer, my_identity, &calls)
                .await?;
            for ((spec, fid, _), tx) in chunk.iter().zip(txs.iter()) {
                newly_registered += 1;
                info!(
                    "Registered [{}] '{}' (0x{}…) -> tx {}",
                    spec.domain_code,
                    spec.label,
                    &hex::encode(fid)[..12],
                    tx
                );
            }
        }
        Ok(newly_registered)
    }

    async fn ensure_worker_ready(
        &self,
        oracle_registry: H160,
        super_oracle: H160,
        id_reg: H160,
        signer: &OracleSigner,
        my_identity: H160,
        slot: usize,
    ) -> Result<u64> {
        // 1. Check / auto-upgrade reporter capabilities & slot in OracleRegistry
        let prof_cd = encode_call("getReporterProfile(address)", &[AbiArg::Address(my_identity)]);
        let prof_bytes = unwrap_abi_bytes(&self.rpc.eth_call(oracle_registry, &prof_cd).await?)?;
        let existing_active = prof_bytes.first().copied().unwrap_or(0) == 1;
        let existing_slot = prof_bytes.get(1).copied().unwrap_or(255) as usize;
        let existing_caps = if prof_bytes.len() >= 16 {
            read_u64_be(&prof_bytes, 8)
        } else {
            0
        };

        if !existing_active
            || (existing_caps & self.cfg.capabilities_mask) != self.cfg.capabilities_mask
            || existing_slot != (slot % 5)
        {
            let merged_caps = existing_caps | self.cfg.capabilities_mask;
            let label = format!("SuperOracle-Slot{}", slot % 5);
            info!(
                "Upserting reporter 0x{} in OracleRegistry (slot={}, caps=0x{:x})…",
                hex::encode(my_identity.as_bytes()),
                slot % 5,
                merged_caps
            );
            let reg_cd = encode_call(
                "registerReporter(uint64,uint64,string)",
                &[
                    AbiArg::U64(merged_caps),
                    AbiArg::U64((slot % 5) as u64),
                    AbiArg::Str(&label),
                ],
            );
            self.rpc
                .execute_via_identity(signer, my_identity, oracle_registry, &reg_cd, &[id_reg])
                .await?;
        }

        // 2. Check staked PUSD bond on SuperOracle
        let stake_cd = encode_call("getReporterStake(address)", &[AbiArg::Address(my_identity)]);
        let stake_b = unwrap_abi_bytes(&self.rpc.eth_call(super_oracle, &stake_cd).await?)?;
        let mut staked = if stake_b.len() >= 8 {
            u64::from_be_bytes(stake_b[0..8].try_into().unwrap())
        } else {
            0
        };

        if staked < 1_000_000 {
            let led_cd = encode_call("bondLedger()", &[]);
            let esc_cd = encode_call("bondEscrow()", &[]);
            let bond_ledger =
                decode_address_word(&self.rpc.eth_call(super_oracle, &led_cd).await?);
            let bond_escrow =
                decode_address_word(&self.rpc.eth_call(super_oracle, &esc_cd).await?);

            info!(
                "Claiming initial reporter bond on SuperOracle for 0x{}…",
                hex::encode(my_identity.as_bytes())
            );
            let claim_cd = encode_call("claimAndStakeDemoBond()", &[]);
            if self
                .rpc
                .execute_via_identity(
                    signer,
                    my_identity,
                    super_oracle,
                    &claim_cd,
                    &[id_reg, bond_ledger, bond_escrow],
                )
                .await
                .is_ok()
            {
                let sb2 = unwrap_abi_bytes(&self.rpc.eth_call(super_oracle, &stake_cd).await?)?;
                if sb2.len() >= 8 {
                    staked = u64::from_be_bytes(sb2[0..8].try_into().unwrap());
                }
            }
        }
        Ok(staked)
    }

    fn build_feed_calldata(cur_blk: u64, feed: &AssignedFeed, obs: &crate::types::ObservationReport) -> Vec<u8> {
        let fid_bytes: [u8; 32] = feed.feed_id.into();
        match obs.value {
            ObservationValue::Scalar {
                value_x100,
                covariates_packed,
            } => {
                if feed.expiry_block > 0 && cur_blk >= feed.expiry_block {
                    encode_call(
                        "submitFinalScalar(bytes32,uint64,bytes32)",
                        &[
                            AbiArg::Bytes32(fid_bytes),
                            AbiArg::U64(value_x100 as u64),
                            AbiArg::Bytes32(obs.raw_digest),
                        ],
                    )
                } else {
                    encode_call(
                        "submitScalarStream(bytes32,uint64,uint64,bytes32)",
                        &[
                            AbiArg::Bytes32(fid_bytes),
                            AbiArg::U64(value_x100 as u64),
                            AbiArg::U64(covariates_packed),
                            AbiArg::Bytes32(obs.raw_digest),
                        ],
                    )
                }
            }
            ObservationValue::Discrete {
                outcome_code,
                score_a,
                score_b,
            } => encode_call(
                "submitDiscreteOutcome(bytes32,uint64,uint64,uint64,bytes32)",
                &[
                    AbiArg::Bytes32(fid_bytes),
                    AbiArg::U64(outcome_code as u64),
                    AbiArg::U64(score_a as u64),
                    AbiArg::U64(score_b as u64),
                    AbiArg::Bytes32(obs.raw_digest),
                ],
            ),
            ObservationValue::Digest { attested_root } => encode_call(
                "submitDigestAttestation(bytes32,bytes32,bytes32)",
                &[
                    AbiArg::Bytes32(fid_bytes),
                    AbiArg::Bytes32(attested_root),
                    AbiArg::Bytes32(obs.raw_digest),
                ],
            ),
        }
    }

    async fn tick_single_worker(
        &self,
        oracle_registry: H160,
        super_oracle: H160,
        id_reg: H160,
        slot: usize,
        signer: &OracleSigner,
        my_identity: H160,
        hub: &ConnectorHub,
    ) -> Result<(u64, u64, usize, usize, DownstreamSyncStats)> {
        let staked = self
            .ensure_worker_ready(oracle_registry, super_oracle, id_reg, signer, my_identity, slot)
            .await?;
        let (cur_blk, feeds) = self
            .fetch_all_active_feeds(oracle_registry, my_identity)
            .await?;

        let now = Instant::now();
        let mut due_feeds: Vec<AssignedFeed> = feeds
            .iter()
            .filter(|f| {
                // Stream live 24/5 FX, 24/7 Crypto, and Equities/Futures every 3 blocks (~12s)
                let eff_cadence = match f.connector {
                    ConnectorKind::FxSpot
                    | ConnectorKind::CryptoMarket
                    | ConnectorKind::EquitiesYahoo => f.cadence_blocks.min(3),
                    _ => f.cadence_blocks,
                };
                let continuous_due = f.expiry_block == 0
                    && eff_cadence > 0
                    && (f.last_reported_block == 0
                        || cur_blk >= f.last_reported_block.saturating_add(eff_cadence));
                if !(f.due_now || continuous_due) {
                    return false;
                }
                if let Ok(bg) = self.backoff.lock() {
                    if let Some((_fails, until)) = bg.get(&f.feed_id) {
                        if *until > now {
                            return false;
                        }
                    }
                }
                true
            })
            .cloned()
            .collect();
        due_feeds.sort_by_key(|f| f.last_reported_block);

        let target_cap = if self.cfg.max_feeds_per_tick > 0 {
            self.cfg.max_feeds_per_tick
        } else {
            due_feeds.len().max(1)
        };
        let mut submitted_now = 0usize;

        // Fetch external HTTP APIs concurrently in chunks of 4 WITHOUT pre-truncating `due_feeds`,
        // eliminating Head-of-Line blocking if any single upstream API rate-limits or times out!
        for chunk in due_feeds.chunks(4) {
            if submitted_now >= target_cap {
                break;
            }
            let remaining_budget = target_cap - submitted_now;
            let slice = &chunk[..chunk.len().min(remaining_budget.max(1))];

            let mut join_handles = Vec::with_capacity(slice.len());
            for f in slice {
                let h = hub.clone();
                let fc = f.clone();
                join_handles.push(tokio::spawn(async move {
                    let res = h.fetch_for_feed(&fc).await;
                    (fc, res)
                }));
            }

            let mut prepared: Vec<(AssignedFeed, String, Vec<u8>)> = Vec::new();
            for jh in join_handles {
                if let Ok((f, res)) = jh.await {
                    match res {
                        Ok(obs) => {
                            if let Ok(mut bg) = self.backoff.lock() {
                                bg.remove(&f.feed_id);
                            }
                            let cd = Self::build_feed_calldata(cur_blk, &f, &obs);
                            prepared.push((f, obs.source_name, cd));
                        }
                        Err(e) => {
                            let wait_secs = if let Ok(mut bg) = self.backoff.lock() {
                                let entry = bg.entry(f.feed_id).or_insert((0, Instant::now()));
                                entry.0 = entry.0.saturating_add(1);
                                let secs = (45u64 * (1u64 << entry.0.saturating_sub(1).min(3))).min(300);
                                entry.1 = Instant::now() + Duration::from_secs(secs);
                                secs
                            } else {
                                60
                            };
                            warn!(
                                "⚠ [Slot {}] Skipped feed '{}' ({}, backoff={}s): {e}",
                                slot % 5,
                                f.label,
                                f.connector.code_str(),
                                wait_secs
                            );
                        }
                    }
                }
            }

            if prepared.is_empty() {
                continue;
            }

            let batch_calls: Vec<(H160, Vec<u8>, Vec<H160>)> = prepared
                .iter()
                .map(|(f, _src, cd)| (f.target_oracle, cd.clone(), vec![id_reg, f.target_oracle]))
                .collect();

            match self
                .rpc
                .execute_batch_via_identity(signer, my_identity, &batch_calls)
                .await
            {
                Ok(hashes) => {
                    for ((f, src, _cd), tx_hash) in prepared.iter().zip(hashes.iter()) {
                        submitted_now += 1;
                        info!(
                            "✓ [Slot {} | {}] Sealed [{}] '{}' -> tx {}",
                            slot % 5,
                            src,
                            f.connector.code_str(),
                            f.label,
                            tx_hash
                        );
                    }
                }
                Err(_) => {
                    // Fallback to individual submission if batch window contended
                    for (f, src, cd) in &prepared {
                        if let Ok(tx_hash) = self
                            .rpc
                            .execute_via_identity(
                                signer,
                                my_identity,
                                f.target_oracle,
                                cd,
                                &[id_reg, f.target_oracle],
                            )
                            .await
                        {
                            submitted_now += 1;
                            info!(
                                "✓ [Slot {} | {}] Sealed [{}] '{}' -> tx {}",
                                slot % 5,
                                src,
                                f.connector.code_str(),
                                f.label,
                                tx_hash
                            );
                        }
                    }
                }
            }
        }

        // Synchronize downstream vertical Oracle HFSes (`WeatherOracle` & `EventOracle`) every ~20 blocks
        // so fast 12s FX/Crypto/Equity ticks on `SuperOracle` never wait on downstream checks.
        let run_downstream = if let Ok(mut lg) = self.last_downstream_block.lock() {
            if *lg == 0 || cur_blk >= lg.saturating_add(20) {
                *lg = cur_blk;
                true
            } else {
                false
            }
        } else {
            true
        };
        let downstream = if run_downstream {
            sync_downstream_oracle_hfses(&self.rpc, self.cfg.hfs_registry, cur_blk, slot, hub).await
        } else {
            DownstreamSyncStats::default()
        };

        Ok((cur_blk, staked, feeds.len(), submitted_now, downstream))
    }

    /// Executes a single stateless sync + fetch + attest cycle (`--once` or per-interval tick).
    pub async fn tick_once(&mut self) -> Result<usize> {
        if self.cfg.auto_seed_catalog && !self.seeded_catalog {
            let n = self.seed_curated_feeds(DEFAULT_CURATED_FEEDS).await?;
            if n > 0 {
                info!("Auto-seeded {n} curated multi-domain feeds into OracleRegistry.");
            }
            self.seeded_catalog = true;
        }

        let (oracle_registry, super_oracle) = self.resolve_contracts().await?;
        let id_reg = decode_address_word(
            &self
                .rpc
                .eth_call(oracle_registry, &encode_call("identityRegistry()", &[]))
                .await?,
        );

        let primary_signer = self
            .signer
            .as_ref()
            .ok_or_else(|| anyhow!("missing signer"))?
            .clone();
        let primary_id = self
            .resolve_identity_for_signer(oracle_registry, &primary_signer, self.cfg.identity_override)
            .await?;

        // Run primary + optional extra quorum slot workers concurrently across distinct EOAs!
        let mut extra_tasks = Vec::new();
        for (slot, w_signer, w_id_ovr, w_hub) in self.extra_workers.clone() {
            let wid = self
                .resolve_identity_for_signer(oracle_registry, &w_signer, w_id_ovr)
                .await?;
            let sub_daemon = SuperOracleDaemon {
                cfg: self.cfg.clone(),
                rpc: self.rpc.clone(),
                signer: Some(w_signer.clone()),
                hub: w_hub.clone(),
                extra_workers: Vec::new(),
                snapshot: self.snapshot.clone(),
                backoff: self.backoff.clone(),
                last_downstream_block: self.last_downstream_block.clone(),
                seeded_catalog: true,
            };
            extra_tasks.push(tokio::spawn(async move {
                sub_daemon
                    .tick_single_worker(
                        oracle_registry,
                        super_oracle,
                        id_reg,
                        slot,
                        &w_signer,
                        wid,
                        &w_hub,
                    )
                    .await
            }));
        }

        let (cur_blk, staked, feed_cnt, mut total_submitted, mut ds_stats) = self
            .tick_single_worker(
                oracle_registry,
                super_oracle,
                id_reg,
                self.cfg.agency_slot,
                &primary_signer,
                primary_id,
                &self.hub,
            )
            .await?;

        for task in extra_tasks {
            if let Ok(Ok((_blk, _st, _fc, sub_n, sub_ds))) = task.await {
                total_submitted += sub_n;
                ds_stats.weather_updates += sub_ds.weather_updates;
                ds_stats.event_updates += sub_ds.event_updates;
            }
        }

        if let Ok(mut snap) = self.snapshot.lock() {
            snap.last_chain_block = cur_blk;
            snap.oracle_registry = format!("0x{}", hex::encode(oracle_registry.as_bytes()));
            snap.super_oracle = format!("0x{}", hex::encode(super_oracle.as_bytes()));
            if let Some(wa) = ds_stats.weather_oracle {
                snap.weather_oracle = format!("0x{}", hex::encode(wa.as_bytes()));
            }
            if let Some(ea) = ds_stats.event_oracle {
                snap.event_oracle = format!("0x{}", hex::encode(ea.as_bytes()));
            }
            snap.reporter_identity = format!("0x{}", hex::encode(primary_id.as_bytes()));
            snap.staked_bond_units = staked;
            snap.active_feeds_count = feed_cnt;
            snap.total_submissions_session += total_submitted as u64;
            snap.downstream_weather_submissions += ds_stats.weather_updates as u64;
            snap.downstream_event_submissions += ds_stats.event_updates as u64;
        }
        Ok(total_submitted + ds_stats.weather_updates + ds_stats.event_updates)
    }

    pub async fn print_onchain_status(&self) -> Result<()> {
        let (oracle_registry, super_oracle) = self.resolve_contracts().await?;
        let (cur_blk, feeds) = self
            .fetch_all_active_feeds(oracle_registry, H160::zero())
            .await?;
        let wx_oracle = self
            .rpc
            .discover_hfs_by_type(self.cfg.hfs_registry, HFS_TYPE_WEATHER_ORACLE)
            .await
            .ok()
            .flatten();
        let ev_oracle = self
            .rpc
            .discover_hfs_by_type(self.cfg.hfs_registry, HFS_TYPE_EVENT_ORACLE)
            .await
            .ok()
            .flatten();

        println!("=== SuperLexicon Stateless SuperOracle Status (15 Domains + Downstream HFSes) ===");
        println!("  RPC Endpoint    : {}", self.rpc.rpc_url());
        println!("  Chain Height    : #{cur_blk}");
        println!(
            "  OracleRegistry  : 0x{}",
            hex::encode(oracle_registry.as_bytes())
        );
        println!(
            "  SuperOracle HFS : 0x{}",
            hex::encode(super_oracle.as_bytes())
        );
        if let Some(wa) = wx_oracle {
            let pcnt = decode_u64_word(
                &self
                    .rpc
                    .eth_call(wa, &encode_call("perilCount()", &[]))
                    .await
                    .unwrap_or_default(),
            );
            println!(
                "  WeatherOracle   : 0x{} ({pcnt} perils)",
                hex::encode(wa.as_bytes())
            );
        }
        if let Some(ea) = ev_oracle {
            let ecnt = decode_u64_word(
                &self
                    .rpc
                    .eth_call(ea, &encode_call("eventCount()", &[]))
                    .await
                    .unwrap_or_default(),
            );
            println!(
                "  EventOracle     : 0x{} ({ecnt} events)",
                hex::encode(ea.as_bytes())
            );
        }
        println!("  Active Feeds    : {}", feeds.len());

        for f in &feeds {
            let st_cd = encode_call(
                "getFeedState(bytes32)",
                &[AbiArg::Bytes32(f.feed_id.into())],
            );
            let st = decode_feed_state_hex(&self.rpc.eth_call(f.target_oracle, &st_cd).await?)?;
            match f.schema {
                FeedSchema::ScalarI64Stream => {
                    println!(
                        "  • [{:<18}] {} (quorum={}, cad={}b) -> reps={}/{} seq=#{} median_x100={} spread_x100={}",
                        f.connector.code_str(),
                        f.label,
                        f.quorum_m,
                        f.cadence_blocks,
                        st.active_count,
                        st.slot_count,
                        st.seq,
                        st.median_scalar_x100,
                        st.spread_x100
                    );
                }
                FeedSchema::DiscreteOutcome => {
                    println!(
                        "  • [{:<18}] {} (quorum={}, cad={}b) -> reps={}/{} seq=#{} outcome={} score={}:{}",
                        f.connector.code_str(),
                        f.label,
                        f.quorum_m,
                        f.cadence_blocks,
                        st.active_count,
                        st.slot_count,
                        st.seq,
                        st.consensus_outcome,
                        st.consensus_score_a,
                        st.consensus_score_b
                    );
                }
                FeedSchema::Bytes32Digest => {
                    println!(
                        "  • [{:<18}] {} (quorum={}, cad={}b) -> reps={}/{} seq=#{} root=0x{}…",
                        f.connector.code_str(),
                        f.label,
                        f.quorum_m,
                        f.cadence_blocks,
                        st.active_count,
                        st.slot_count,
                        st.seq,
                        &hex::encode(st.consensus_digest.as_bytes())[..16]
                    );
                }
            }
        }
        Ok(())
    }

    pub async fn run_forever_with_extra_router(
        &mut self,
        extra_router: Option<Router>,
        listen_override: Option<SocketAddr>,
    ) -> Result<()> {
        let bind_addr = listen_override.or_else(|| {
            self.cfg
                .status_port
                .map(|port| SocketAddr::from(([0, 0, 0, 0], port)))
        });

        if let Some(addr) = bind_addr {
            let snap_ref = self.snapshot.clone();
            let snap_ref2 = self.snapshot.clone();
            let bft_routes = Router::new()
                .route("/healthz", get(|| async { Json(json!({ "ok": true })) }))
                .route(
                    "/status",
                    get(move || {
                        let s = snap_ref.lock().unwrap().clone();
                        async move { Json(s) }
                    }),
                )
                .route(
                    "/v1/bft/status",
                    get(move || {
                        let s = snap_ref2.lock().unwrap().clone();
                        async move { Json(s) }
                    }),
                );

            let app = match extra_router {
                Some(r) => r.merge(bft_routes),
                None => bft_routes,
            };

            tokio::spawn(async move {
                info!("SuperOracle unified HTTP gateway listening on http://{addr}");
                let _ = axum::Server::bind(&addr)
                    .serve(app.into_make_service())
                    .await;
            });
        }

        loop {
            if let Err(e) = self.tick_once().await {
                warn!("SuperOracle tick warning: {e}");
            }
            tokio::time::sleep(self.cfg.poll_interval).await;
        }
    }

    pub async fn run_forever(&mut self) -> Result<()> {
        self.run_forever_with_extra_router(None, None).await
    }
}

//! Stateless `SuperOracleDaemon` — recovers 100% of feed assignments & cursors from `OracleRegistry`
//! on-chain (`Zero Local DB`) and streams multi-domain BFT reports to `SuperOracle`.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Result};
use axum::{routing::get, Json, Router};
use ethereum_types::H160;
use serde::Serialize;
use serde_json::json;
use tracing::{info, warn};

use crate::chain::{
    compute_hps_address, decode_address_word, decode_assigned_feeds_hex, decode_feed_state_hex,
    decode_u64_word, encode_call, parse_h160, unwrap_abi_bytes, AbiArg, OracleRpcClient,
    OracleSigner, SUBNET1_HFS_REGISTRY_HEX,
};
use crate::connectors::ConnectorHub;
use crate::types::{AssignedFeed, ObservationValue, CAP_ALL_PUBLIC};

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
            http_cache_ttl: Duration::from_secs(90),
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
    pub reporter_identity: String,
    pub agency_slot: usize,
    pub staked_bond_units: u64,
    pub active_feeds_count: usize,
    pub total_submissions_session: u64,
}

pub struct SuperOracleDaemon {
    pub cfg: DaemonConfig,
    pub rpc: OracleRpcClient,
    pub signer: Option<OracleSigner>,
    pub hub: ConnectorHub,
    pub snapshot: Arc<Mutex<DaemonRuntimeSnapshot>>,
    bootstrapped_reporter: bool,
}

impl SuperOracleDaemon {
    pub fn new(cfg: DaemonConfig, signer: Option<OracleSigner>) -> Self {
        let rpc = OracleRpcClient::new(&cfg.rpc_url);
        let hub = ConnectorHub::new(cfg.agency_slot, cfg.http_cache_ttl);
        let snapshot = Arc::new(Mutex::new(DaemonRuntimeSnapshot {
            rpc_url: rpc.rpc_url().to_string(),
            agency_slot: cfg.agency_slot,
            ..Default::default()
        }));
        Self {
            cfg,
            rpc,
            signer,
            hub,
            snapshot,
            bootstrapped_reporter: false,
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

    pub async fn resolve_reporter_identity(&self, oracle_registry: H160) -> Result<H160> {
        if let Some(id) = self.cfg.identity_override {
            return Ok(id);
        }
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| anyhow!("missing reporter private key"))?;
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

    async fn ensure_reporter_ready(
        &mut self,
        oracle_registry: H160,
        super_oracle: H160,
        my_identity: H160,
    ) -> Result<u64> {
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| anyhow!("missing signer"))?;

        let id_reg_cd = encode_call("identityRegistry()", &[]);
        let id_reg = decode_address_word(&self.rpc.eth_call(oracle_registry, &id_reg_cd).await?);

        if !self.bootstrapped_reporter {
            // 1. Check if already registered in OracleRegistry
            let prof_cd =
                encode_call("getReporterProfile(address)", &[AbiArg::Address(my_identity)]);
            let prof_bytes =
                unwrap_abi_bytes(&self.rpc.eth_call(oracle_registry, &prof_cd).await?)?;
            if prof_bytes.is_empty() || prof_bytes[0] != 1 {
                info!(
                    "Registering reporter 0x{} in OracleRegistry (slot={}, caps=0x{:x})…",
                    hex::encode(my_identity.as_bytes()),
                    self.cfg.agency_slot,
                    self.cfg.capabilities_mask
                );
                let reg_cd = encode_call(
                    "registerReporter(uint64,uint64,string)",
                    &[
                        AbiArg::U64(self.cfg.capabilities_mask),
                        AbiArg::U64(self.cfg.agency_slot as u64),
                        AbiArg::Str(&self.cfg.endpoint_label),
                    ],
                );
                self.rpc
                    .execute_via_identity(signer, my_identity, oracle_registry, &reg_cd, &[id_reg])
                    .await?;
            }
            self.bootstrapped_reporter = true;
        }

        // 2. Check staked bond on SuperOracle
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

            info!("Claiming initial reporter bond on SuperOracle…");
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

    /// Executes a single stateless sync + fetch + attest cycle (`--once` or per-interval tick).
    pub async fn tick_once(&mut self) -> Result<usize> {
        let (oracle_registry, super_oracle) = self.resolve_contracts().await?;
        let my_identity = self.resolve_reporter_identity(oracle_registry).await?;
        let staked = self
            .ensure_reporter_ready(oracle_registry, super_oracle, my_identity)
            .await?;

        let id_reg = decode_address_word(
            &self
                .rpc
                .eth_call(oracle_registry, &encode_call("identityRegistry()", &[]))
                .await?,
        );

        let feeds_cd = encode_call(
            "getActiveFeedsForReporter(address,uint64,uint64)",
            &[
                AbiArg::Address(my_identity),
                AbiArg::U64(0),
                AbiArg::U64(32),
            ],
        );
        let feeds_hex = self.rpc.eth_call(oracle_registry, &feeds_cd).await?;
        let (cur_blk, feeds) = decode_assigned_feeds_hex(&feeds_hex)?;

        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| anyhow!("missing signer"))?
            .clone();

        let mut submitted_now = 0usize;
        for feed in &feeds {
            if !feed.due_now {
                continue;
            }
            match self.submit_single_feed(&signer, my_identity, id_reg, cur_blk, feed).await {
                Ok(tx_hash) => {
                    submitted_now += 1;
                    info!(
                        "✓ Sealed [{}] '{}' -> tx {}",
                        feed.connector.code_str(),
                        feed.label,
                        tx_hash
                    );
                }
                Err(e) => {
                    warn!(
                        "⚠ Skipped feed '{}' ({}): {e}",
                        feed.label,
                        feed.connector.code_str()
                    );
                }
            }
        }

        if let Ok(mut snap) = self.snapshot.lock() {
            snap.last_chain_block = cur_blk;
            snap.oracle_registry = format!("0x{}", hex::encode(oracle_registry.as_bytes()));
            snap.super_oracle = format!("0x{}", hex::encode(super_oracle.as_bytes()));
            snap.reporter_identity = format!("0x{}", hex::encode(my_identity.as_bytes()));
            snap.staked_bond_units = staked;
            snap.active_feeds_count = feeds.len();
            snap.total_submissions_session += submitted_now as u64;
        }
        Ok(submitted_now)
    }

    async fn submit_single_feed(
        &self,
        signer: &OracleSigner,
        my_identity: H160,
        id_reg: H160,
        cur_blk: u64,
        feed: &AssignedFeed,
    ) -> Result<String> {
        let obs = self.hub.fetch_for_feed(feed).await?;
        let fid_bytes: [u8; 32] = feed.feed_id.into();

        let inner_cd = match obs.value {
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
        };

        self.rpc
            .execute_via_identity(
                signer,
                my_identity,
                feed.target_oracle,
                &inner_cd,
                &[id_reg, feed.target_oracle],
            )
            .await
    }

    pub async fn print_onchain_status(&self) -> Result<()> {
        let (oracle_registry, super_oracle) = self.resolve_contracts().await?;
        let feeds_cd = encode_call(
            "getActiveFeedsForReporter(address,uint64,uint64)",
            &[
                AbiArg::Address(H160::zero()),
                AbiArg::U64(0),
                AbiArg::U64(32),
            ],
        );
        let feeds_hex = self.rpc.eth_call(oracle_registry, &feeds_cd).await?;
        let (cur_blk, feeds) = decode_assigned_feeds_hex(&feeds_hex)?;

        println!("=== SuperLexicon Stateless SuperOracle Status ===");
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
        println!("  Active Feeds    : {}", feeds.len());

        for f in &feeds {
            let st_cd = encode_call(
                "getFeedState(bytes32)",
                &[AbiArg::Bytes32(f.feed_id.into())],
            );
            let st = decode_feed_state_hex(&self.rpc.eth_call(f.target_oracle, &st_cd).await?)?;
            println!(
                "  • [{}] {} (quorum={}, cadence={}b) -> active_reps={} seq=#{} median_x100={} spread_x100={}",
                f.connector.code_str(),
                f.label,
                f.quorum_m,
                f.cadence_blocks,
                st.active_count,
                st.seq,
                st.median_scalar_x100,
                st.spread_x100
            );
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

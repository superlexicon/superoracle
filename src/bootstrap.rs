//! Idempotent on-chain bootstrapper for `OracleRegistry` (`oracle_registry.wasm`),
//! `SuperOracle` (`super_oracle.wasm`), BFT reporter `Identity` contracts, and the
//! 42 curated multi-domain feeds.

use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use ethereum_types::H160;
use serde_json::json;
use tracing::info;

use crate::catalog::DEFAULT_CURATED_FEEDS;
use crate::chain::{
    compute_hps_address, decode_address_word, decode_u64_word, encode_call, keccak256, parse_h160,
    AbiArg, OracleRpcClient, OracleSigner, DEFAULT_CHAIN_ID, SUBNET1_HFS_REGISTRY_HEX,
};
use crate::daemon::{DaemonConfig, SuperOracleDaemon};
use crate::types::{HFS_TYPE_ORACLE_REGISTRY, HFS_TYPE_SUPER_ORACLE};

const BYTECODE_STORE_HEX: &str = "0x0000000000000000000000000000000000000100";
const APP_STORE_OPERATOR_PRIV: &str =
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

const DEFAULT_REPORTER_SEEDS: &[(&str, &str, &str)] = &[
    ("SLX_TRANSIT_MM_V2:RdrZ0L1", "@superoracle_slot0", "SuperOracle Slot #0 [BFT]"),
    ("SLX_TRANSIT_MM_V2:RdrZ0L2", "@superoracle_slot1", "SuperOracle Slot #1 [BFT]"),
    ("SLX_TRANSIT_MM_V2:RdrZ0L3", "@superoracle_slot2", "SuperOracle Slot #2 [BFT]"),
    ("SLX_TRANSIT_MM_V2:RdrZ0L4", "@superoracle_slot3", "SuperOracle Slot #3 [BFT]"),
    ("SLX_TRANSIT_MM_V2:RdrZ0L5", "@superoracle_slot4", "SuperOracle Slot #4 [BFT]"),
];

fn encode_type_id(type_name: &str) -> [u8; 32] {
    let mut b = [0u8; 32];
    let raw = type_name.as_bytes();
    let n = raw.len().min(32);
    b[..n].copy_from_slice(&raw[..n]);
    b
}

async fn send_batch_raw_and_wait(
    rpc: &OracleRpcClient,
    txs: Vec<String>,
    label: &str,
) -> Result<()> {
    if txs.is_empty() {
        return Ok(());
    }
    info!("🚀 [SuperOracle Bootstrap] Submitting '{}' ({} tx(s))…", label, txs.len());
    let mut hashes = Vec::with_capacity(txs.len());
    for raw in &txs {
        let v = rpc.rpc("eth_sendRawTransaction", json!([raw])).await?;
        let h = v
            .as_str()
            .ok_or_else(|| anyhow!("missing tx hash for {label}"))?
            .to_string();
        hashes.push(h);
    }
    for h in &hashes {
        rpc.wait_for_receipt(h, Duration::from_secs(60))
            .await
            .with_context(|| format!("wave '{label}' failed on tx {h}"))?;
    }
    Ok(())
}

pub async fn bootstrap_superoracle_on_subnet(
    rpc_url: &str,
    wasm_dir: &Path,
    manifest_path: &Path,
) -> Result<(H160, H160)> {
    let rpc = OracleRpcClient::new(rpc_url);
    let mf_raw = fs::read_to_string(manifest_path)
        .with_context(|| format!("failed reading manifest {}", manifest_path.display()))?;
    let mf: serde_json::Value = serde_json::from_str(&mf_raw)?;

    let chain_id = rpc
        .rpc("eth_chainId", json!([]))
        .await
        .ok()
        .and_then(|v| v.as_str().map(decode_u64_word))
        .filter(|&c| c > 0)
        .or_else(|| mf["chainId"].as_u64())
        .unwrap_or(DEFAULT_CHAIN_ID);

    let hfs_reg = mf["hfsRegistry"]
        .as_str()
        .map(parse_h160)
        .transpose()?
        .unwrap_or_else(|| parse_h160(SUBNET1_HFS_REGISTRY_HEX).unwrap());
    let inst_reg = parse_h160(
        mf["institutional"]["registry"]
            .as_str()
            .ok_or_else(|| anyhow!("missing institutional.registry in manifest"))?,
    )?;
    let founder_id = parse_h160(
        mf["institutional"]["keeperIdentity"]
            .as_str()
            .ok_or_else(|| anyhow!("missing institutional.keeperIdentity in manifest"))?,
    )?;
    let dex_escrow_id = parse_h160(
        mf["institutional"]["dexEscrowIdentity"]
            .as_str()
            .ok_or_else(|| anyhow!("missing institutional.dexEscrowIdentity in manifest"))?,
    )?;
    let pusd = parse_h160(
        mf["canonicalPusdLedger"]
            .as_str()
            .or_else(|| mf["institutional"]["fiatLedger"].as_str())
            .ok_or_else(|| anyhow!("missing canonicalPusdLedger in manifest"))?,
    )?;
    let app_store = mf["appStore"].as_str().map(parse_h160).transpose()?;

    let id_ch_hex = mf["codeHashes"]["identity"]
        .as_str()
        .ok_or_else(|| anyhow!("missing codeHashes.identity in manifest"))?;
    let auth_ch_hex = mf["codeHashes"]["authorization"]
        .as_str()
        .ok_or_else(|| anyhow!("missing codeHashes.authorization in manifest"))?;
    let ch_identity: [u8; 32] = hex::decode(id_ch_hex.trim_start_matches("0x"))?
        .try_into()
        .map_err(|_| anyhow!("invalid identity codeHash"))?;
    let ch_auth: [u8; 32] = hex::decode(auth_ch_hex.trim_start_matches("0x"))?
        .try_into()
        .map_err(|_| anyhow!("invalid authorization codeHash"))?;

    let oreg_bytes = fs::read(wasm_dir.join("oracle_registry.wasm"))
        .with_context(|| format!("missing oracle_registry.wasm in {}", wasm_dir.display()))?;
    let sora_bytes = fs::read(wasm_dir.join("super_oracle.wasm"))
        .with_context(|| format!("missing super_oracle.wasm in {}", wasm_dir.display()))?;
    if oreg_bytes.len() > 36_000 || sora_bytes.len() > 36_000 {
        bail!("expected single-chunk oracle WASMs <= 36KB");
    }
    let ch_oreg = keccak256(&oreg_bytes);
    let ch_sora = keccak256(&sora_bytes);

    let keeper = OracleSigner::from_seed_tag("SLX_INST_LIVE_V4:actor_founder", chain_id)?;
    let bc_store = parse_h160(BYTECODE_STORE_HEX)?;

    // 1. Upload oracle_registry.wasm & super_oracle.wasm to 0x0100 (idempotent)
    let mut upload_txs = Vec::new();
    for (idx, (ch, bytes)) in [(ch_oreg, &oreg_bytes), (ch_sora, &sora_bytes)]
        .into_iter()
        .enumerate()
    {
        let up_signer = OracleSigner::from_seed_tag(&format!("SLX_SO_BC_UPLOAD_V1:{idx}"), chain_id)?;
        let n = rpc.fetch_confirmed_nonce(up_signer.eoa_address()).await?;
        if n == 0 {
            let mut payload = Vec::with_capacity(32 + bytes.len());
            payload.extend_from_slice(&ch);
            payload.extend_from_slice(bytes);
            upload_txs.push(up_signer.sign_ordered_tx(
                0,
                Some(bc_store),
                &payload,
                9_000_000,
                &[bc_store],
            )?);
        }
    }
    send_batch_raw_and_wait(&rpc, upload_txs, "upload-superoracle-wasms").await?;

    // 2. Allowlist ORACLE_REGISTRY & SUPER_ORACLE on HfsRegistry
    let mut allow_txs = Vec::new();
    for (t_name, ch) in [
        (HFS_TYPE_ORACLE_REGISTRY, ch_oreg),
        (HFS_TYPE_SUPER_ORACLE, ch_sora),
    ] {
        let chk_cd = encode_call(
            "allowedAbiVersion(bytes32,bytes32)",
            &[AbiArg::Bytes32(encode_type_id(t_name)), AbiArg::Bytes32(ch)],
        );
        let cur = rpc
            .eth_call(hfs_reg, &chk_cd)
            .await
            .map(|s| decode_u64_word(&s))
            .unwrap_or(0);
        if cur == 0 {
            let n = rpc.alloc_nonces(keeper.eoa_address(), 1).await?;
            let set_cd = encode_call(
                "setTypeCodeHash(bytes32,bytes32,uint64,bool)",
                &[
                    AbiArg::Bytes32(encode_type_id(t_name)),
                    AbiArg::Bytes32(ch),
                    AbiArg::U64(1),
                    AbiArg::U64(1),
                ],
            );
            allow_txs.push(keeper.sign_ordered_tx(
                n,
                Some(hfs_reg),
                &set_cd,
                2_000_000,
                &[hfs_reg],
            )?);
        }
    }
    send_batch_raw_and_wait(&rpc, allow_txs, "allowlist-superoracle-hfs-types").await?;

    // 3. Deterministically CREATE OracleRegistry & SuperOracle
    let oreg_creator = OracleSigner::from_seed_tag("SLX_CREATE_ORACLE_REGISTRY_V1", chain_id)?;
    let sora_creator = OracleSigner::from_seed_tag("SLX_CREATE_SUPER_ORACLE_V1", chain_id)?;
    let oreg_addr = compute_hps_address(oreg_creator.eoa_address(), 0);
    let sora_addr = compute_hps_address(sora_creator.eoa_address(), 0);

    let mut create_txs = Vec::new();
    if rpc.fetch_confirmed_nonce(oreg_creator.eoa_address()).await? == 0 {
        create_txs.push(oreg_creator.sign_ordered_tx(0, None, &ch_oreg, 5_000_000, &[])?);
    }
    if rpc.fetch_confirmed_nonce(sora_creator.eoa_address()).await? == 0 {
        create_txs.push(sora_creator.sign_ordered_tx(0, None, &ch_sora, 5_000_000, &[])?);
    }
    send_batch_raw_and_wait(&rpc, create_txs, "create-oracle-registry-and-superoracle").await?;

    // 4. Initialize OracleRegistry & SuperOracle + authorize PUSD clearer + register in HfsRegistry
    let (disc_or, disc_so) = rpc.discover_oracle_contracts(hfs_reg).await?;
    if disc_or.is_none() || disc_so.is_none() {
        let init_oreg = encode_call(
            "initialize(address,address)",
            &[AbiArg::Address(inst_reg), AbiArg::Address(sora_addr)],
        );
        let init_sora = encode_call(
            "initialize(address,address,address,address)",
            &[
                AbiArg::Address(inst_reg),
                AbiArg::Address(oreg_addr),
                AbiArg::Address(pusd),
                AbiArg::Address(dex_escrow_id),
            ],
        );
        let auth_clr = encode_call(
            "setAuthorizedClearer(address,bool,address)",
            &[
                AbiArg::Address(sora_addr),
                AbiArg::U64(1),
                AbiArg::Address(H160::zero()),
            ],
        );
        let reg_oreg = encode_call(
            "registerInstance(bytes32,address,address,string,bytes)",
            &[
                AbiArg::Bytes32(encode_type_id(HFS_TYPE_ORACLE_REGISTRY)),
                AbiArg::Address(oreg_addr),
                AbiArg::Address(founder_id),
                AbiArg::Str("Subnet 1 Stateless 21-Domain Oracle Registry"),
                AbiArg::Bytes(
                    serde_json::to_vec(&json!({
                        "canonicalSuperOracle": format!("0x{}", hex::encode(sora_addr.as_bytes())),
                    }))?
                    .as_slice(),
                ),
            ],
        );
        let reg_sora = encode_call(
            "registerInstance(bytes32,address,address,string,bytes)",
            &[
                AbiArg::Bytes32(encode_type_id(HFS_TYPE_SUPER_ORACLE)),
                AbiArg::Address(sora_addr),
                AbiArg::Address(founder_id),
                AbiArg::Str("SuperOracle v1.0 — 21-Domain Bonded BFT Truth Engine"),
                AbiArg::Bytes(
                    serde_json::to_vec(&json!({
                        "oracleRegistry": format!("0x{}", hex::encode(oreg_addr.as_bytes())),
                        "bondLedger": format!("0x{}", hex::encode(pusd.as_bytes())),
                        "bondSymbol": "PUSD",
                    }))?
                    .as_slice(),
                ),
            ],
        );

        let mut init_calls: Vec<(H160, Vec<u8>, Vec<H160>)> = Vec::new();
        let oreg_id_reg = rpc
            .eth_call(oreg_addr, &encode_call("identityRegistry()", &[]))
            .await
            .map(|s| decode_address_word(&s))
            .unwrap_or(H160::zero());
        if oreg_id_reg == H160::zero() {
            init_calls.push((oreg_addr, init_oreg, vec![inst_reg, sora_addr]));
        }
        let sora_bled = rpc
            .eth_call(sora_addr, &encode_call("bondLedger()", &[]))
            .await
            .map(|s| decode_address_word(&s))
            .unwrap_or(H160::zero());
        if sora_bled == H160::zero() {
            init_calls.push((
                sora_addr,
                init_sora,
                vec![inst_reg, oreg_addr, pusd, dex_escrow_id],
            ));
        }
        init_calls.push((pusd, auth_clr, vec![sora_addr]));
        if !init_calls.is_empty() {
            rpc.execute_batch_via_identity(&keeper, founder_id, &init_calls)
                .await?;
        }

        let mut hfs_txs = Vec::new();
        if disc_or.is_none() {
            let n = rpc.alloc_nonces(keeper.eoa_address(), 1).await?;
            hfs_txs.push(keeper.sign_ordered_tx(
                n,
                Some(hfs_reg),
                &reg_oreg,
                2_500_000,
                &[hfs_reg, oreg_addr, founder_id],
            )?);
        }
        if disc_so.is_none() {
            let n = rpc.alloc_nonces(keeper.eoa_address(), 1).await?;
            hfs_txs.push(keeper.sign_ordered_tx(
                n,
                Some(hfs_reg),
                &reg_sora,
                2_500_000,
                &[hfs_reg, sora_addr, founder_id],
            )?);
        }
        send_batch_raw_and_wait(&rpc, hfs_txs, "register-superoracle-in-hfs-registry").await?;
    }

    // Bind AppStore 'super-oracle' entry to live SuperOracle address if AppStore is present
    if let Some(as_addr) = app_store {
        let slug_id = keccak256(b"super-oracle");
        let get_cd = encode_call("getAppBySlug(bytes32)", &[AbiArg::Bytes32(slug_id)]);
        if let Ok(app_hex) = rpc.eth_call(as_addr, &get_cd).await {
            let raw = hex::decode(app_hex.trim_start_matches("0x")).unwrap_or_default();
            // AppStore raw record layout: [96..116] = default_hfs_addr, [116..148] = ui_hash
            if raw.len() >= 180 && &raw[96..116] != sora_addr.as_bytes() {
                let mut ui_hash = [0u8; 32];
                ui_hash.copy_from_slice(&raw[116..148]);
                if ui_hash != [0u8; 32] {
                    let op = OracleSigner::from_hex(APP_STORE_OPERATOR_PRIV, chain_id)?;
                    let n = rpc.fetch_chain_nonce(op.eoa_address()).await?;
                    let pub_cd = encode_call(
                        "publishApp(bytes32,address,bytes32,address,bytes32,uint64,uint64,string,string,string,string)",
                        &[
                            AbiArg::Bytes32(slug_id),
                            AbiArg::Address(H160::zero()),
                            AbiArg::Bytes32(ch_sora),
                            AbiArg::Address(sora_addr),
                            AbiArg::Bytes32(ui_hash),
                            AbiArg::U64(2),
                            AbiArg::U64(1),
                            AbiArg::Str("SuperOracle — 21-Domain BFT Truth Hub"),
                            AbiArg::Str("Bond-slashed M-of-N BFT truth engine across 21 public data domains & 42 live feeds."),
                            AbiArg::Str("🛰️"),
                            AbiArg::Str("1.0.0"),
                        ],
                    );
                    let raw_tx =
                        op.sign_ordered_tx(n, Some(as_addr), &pub_cd, 3_000_000, &[as_addr, sora_addr])?;
                    let _ = send_batch_raw_and_wait(&rpc, vec![raw_tx], "bind-superoracle-in-appstore").await;
                }
            }
        }
    }

    // 5. Deploy & register the 5 BFT reporter Identities (`SLX_TRANSIT_MM_V2:RdrZ0L1..5`) in IdentityRegistry
    let mut create_rep_txs = Vec::new();
    let mut init_rep_txs = Vec::new();
    let mut to_register: Vec<(usize, H160)> = Vec::new();

    for (idx, &(seed_tag, handle, nick)) in DEFAULT_REPORTER_SEEDS.iter().enumerate() {
        let rep_signer = OracleSigner::from_seed_tag(seed_tag, chain_id)?;
        let rep_id = compute_hps_address(rep_signer.eoa_address(), 0);
        let valid_cd = encode_call("isValidIdentity(address)", &[AbiArg::Address(rep_id)]);
        let is_valid = rpc
            .eth_call(inst_reg, &valid_cd)
            .await
            .map(|s| decode_u64_word(&s) == 1)
            .unwrap_or(false);
        if is_valid {
            continue;
        }
        let n = rpc.fetch_confirmed_nonce(rep_signer.eoa_address()).await?;
        if n == 0 {
            create_rep_txs.push(rep_signer.sign_ordered_tx(
                0,
                None,
                &ch_identity,
                4_000_000,
                &[],
            )?);
            let init_cd = encode_call(
                "initializeWithNickname(address,string,string)",
                &[
                    AbiArg::Address(rep_signer.eoa_address()),
                    AbiArg::Str(handle),
                    AbiArg::Str(nick),
                ],
            );
            init_rep_txs.push(rep_signer.sign_ordered_tx(
                1,
                Some(rep_id),
                &init_cd,
                3_000_000,
                &[rep_id],
            )?);
        }
        to_register.push((idx, rep_id));
    }

    send_batch_raw_and_wait(&rpc, create_rep_txs, "create-reporter-identities").await?;
    send_batch_raw_and_wait(&rpc, init_rep_txs, "init-reporter-identities").await?;

    if !to_register.is_empty() {
        let mut auth_creates = Vec::new();
        let mut auth_addrs = Vec::new();
        for &(idx, rep_id) in &to_register {
            let auth_creator =
                OracleSigner::from_seed_tag(&format!("SLX_SO_REG_AUTH_V1:{idx}:{rep_id:?}"), chain_id)?;
            let auth_addr = compute_hps_address(auth_creator.eoa_address(), 0);
            if rpc.fetch_confirmed_nonce(auth_creator.eoa_address()).await? == 0 {
                auth_creates.push(auth_creator.sign_ordered_tx(
                    0,
                    None,
                    &ch_auth,
                    4_000_000,
                    &[],
                )?);
            }
            auth_addrs.push((rep_id, auth_addr));
        }
        send_batch_raw_and_wait(&rpc, auth_creates, "create-identity-registry-auth-hps").await?;

        let mut wave_init_oracle = Vec::new();
        let mut wave_approve = Vec::new();
        let mut wave_reg_id = Vec::new();

        for (rep_id, auth_addr) in auth_addrs {
            let st = rpc
                .eth_call(auth_addr, &encode_call("status()", &[]))
                .await
                .map(|s| decode_u64_word(&s))
                .unwrap_or(0);

            if st == 0 {
                let hash_hex = rpc
                    .eth_call(
                        inst_reg,
                        &encode_call("hashRegisterIdentity(address)", &[AbiArg::Address(rep_id)]),
                    )
                    .await?;
                let act_hash_raw = hex::decode(hash_hex.trim_start_matches("0x"))?;
                if act_hash_raw.len() < 32 {
                    bail!("unexpected hashRegisterIdentity return len {}", act_hash_raw.len());
                }
                let mut act_hash = [0u8; 32];
                act_hash.copy_from_slice(&act_hash_raw[..32]);

                let init_oracle_cd = encode_call(
                    "initializeOracle(address,address,address,bytes32,uint64)",
                    &[
                        AbiArg::Address(inst_reg),
                        AbiArg::Address(founder_id),
                        AbiArg::Address(inst_reg),
                        AbiArg::Bytes32(act_hash),
                        AbiArg::U64(5_000),
                    ],
                );
                wave_init_oracle.push((auth_addr, init_oracle_cd, vec![inst_reg]));
            }
            if st <= 1 {
                wave_approve.push((auth_addr, encode_call("approveAndFinalize()", &[]), vec![inst_reg]));
            }
            let reg_id_cd = encode_call(
                "registerIdentity(address,address)",
                &[AbiArg::Address(rep_id), AbiArg::Address(auth_addr)],
            );
            wave_reg_id.push((inst_reg, reg_id_cd, vec![rep_id, auth_addr]));
        }

        if !wave_init_oracle.is_empty() {
            info!("🚀 [SuperOracle Bootstrap] Submitting 'init-oracle-auths' ({} tx(s))…", wave_init_oracle.len());
            rpc.execute_batch_via_identity(&keeper, founder_id, &wave_init_oracle)
                .await?;
        }
        if !wave_approve.is_empty() {
            info!("🚀 [SuperOracle Bootstrap] Submitting 'approve-oracle-auths' ({} tx(s))…", wave_approve.len());
            rpc.execute_batch_via_identity(&keeper, founder_id, &wave_approve)
                .await?;
        }
        if !wave_reg_id.is_empty() {
            info!("🚀 [SuperOracle Bootstrap] Submitting 'register-reporter-identities' ({} tx(s))…", wave_reg_id.len());
            rpc.execute_batch_via_identity(&keeper, founder_id, &wave_reg_id)
                .await?;
        }
    }

    // 6. Seed all 42 curated feeds across all 21 public domains via Slot 0 reporter
    let mut dcfg = DaemonConfig::default();
    dcfg.rpc_url = rpc_url.to_string();
    dcfg.hfs_registry = hfs_reg;
    dcfg.oracle_registry_override = Some(oreg_addr);
    dcfg.super_oracle_override = Some(sora_addr);
    let slot0_signer = OracleSigner::from_seed_tag(DEFAULT_REPORTER_SEEDS[0].0, chain_id)?;
    let daemon = SuperOracleDaemon::new(dcfg, Some(slot0_signer));
    let seeded = daemon.seed_curated_feeds(DEFAULT_CURATED_FEEDS).await?;
    info!(
        "🎉 [SuperOracle Bootstrap] Complete! OracleRegistry=0x{}, SuperOracle=0x{}, newly_seeded_feeds={}/{}",
        hex::encode(oreg_addr.as_bytes()),
        hex::encode(sora_addr.as_bytes()),
        seeded,
        DEFAULT_CURATED_FEEDS.len()
    );

    Ok((oreg_addr, sora_addr))
}

use std::env;
use std::fs;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{bail, Result};
use tokio::sync::watch;

use superoracle::banking::{init_banking_gateway, BankingDaemonConfig};
use superoracle::catalog::DEFAULT_CURATED_FEEDS;
use superoracle::chain::{parse_h160, OracleSigner, DEFAULT_CHAIN_ID};
use superoracle::daemon::{DaemonConfig, ExtraSlotWorker, SuperOracleDaemon};
use superoracle::types::{CAP_ALL_PUBLIC, CAP_BANKING_ACQUIRING};

fn print_usage() {
    println!(
        "\
SuperOracle — Universal External-Systems Gateway & Stateless 15-Domain BFT Oracle

USAGE:
  superoracle status  [--rpc <URL>] [--oracle-registry <0x...>]
  superoracle seed    [--rpc <URL>] [--key <HEX> | --seed-tag <TAG>] [--identity <0x...>]
  superoracle run     [--rpc <URL>] [--key <HEX> | --seed-tag <TAG>] [--identity <0x...>]
                      [--slot <0..4>] [--quorum-slots <s1,s2,...>] [--quorum-seed-tags <t1,t2,...>]
                      [--auto-seed] [--no-crosscheck] [--caps <MASK>] [--once]
                      [--enable-banking | --banking-config <JSON_PATH>] [--listen <IP:PORT>]
  superoracle banking [--config <JSON_PATH>] [--listen <IP:PORT>] [--rpc <URL>] [--in-memory]

MODES:
  status   Query live OracleRegistry & SuperOracle BFT feeds across all 15 public data domains
  seed     Idempotently bootstrap the 30 curated multi-domain feeds into OracleRegistry
  run      Run stateless BFT feed connectors (Weather, Seismic, Flood, Marine, FX, Sports,
           Webhook, Yahoo/CNBC Equities & Commodities, Live ADS-B/ICAO/FAA Flights, Crypto,
           US Treasury/Macro, Air Quality, Grid Carbon/Solar, Space Weather, Transit/Maritime)
           and optionally co-host the Banking & Payment Acquiring gateway in one binary
  banking  Run only the Multi-Entity Commercial Banking & Payment Acquiring Gateway
"
    );
}

async fn run_banking_only(args: &[String]) -> Result<()> {
    let mut bcfg = BankingDaemonConfig::default();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if let Some(p) = a.strip_prefix("--config=") {
            bcfg = serde_json::from_str(&fs::read_to_string(p)?)?;
        } else if a == "--config" {
            i += 1;
            if let Some(p) = args.get(i) {
                bcfg = serde_json::from_str(&fs::read_to_string(p)?)?;
            }
        } else if let Some(l) = a.strip_prefix("--listen=") {
            bcfg.listen_addr = l.to_string();
        } else if a == "--listen" {
            i += 1;
            if let Some(l) = args.get(i) {
                bcfg.listen_addr = l.clone();
            }
        } else if let Some(r) = a.strip_prefix("--rpc=") {
            bcfg.l1_rpc_url = r.to_string();
        } else if a == "--rpc" {
            i += 1;
            if let Some(r) = args.get(i) {
                bcfg.l1_rpc_url = r.clone();
            }
        } else if let Some(s) = a.strip_prefix("--state=") {
            bcfg.state_file_path = s.to_string();
        } else if a == "--state" {
            i += 1;
            if let Some(s) = args.get(i) {
                bcfg.state_file_path = s.clone();
            }
        } else if a == "--in-memory" {
            bcfg.state_file_path.clear();
        } else {
            bail!("unknown `banking` CLI argument: {a}");
        }
        i += 1;
    }

    let sock: SocketAddr = bcfg.listen_addr.parse()?;
    let rpc_log = bcfg.l1_rpc_url.clone();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handles = init_banking_gateway(bcfg, shutdown_rx)?;

    tracing::info!(
        listen = %sock,
        rpc = %rpc_log,
        "SuperOracle Banking & Payment Acquiring Gateway listening"
    );

    axum::Server::bind(&sock)
        .serve(handles.router.into_make_service())
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = shutdown_tx.send(true);
        })
        .await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return Ok(());
    }

    let mut mode = "run";
    let mut idx = 0usize;
    if let Some(first) = args.first() {
        if !first.starts_with('-') {
            mode = first.as_str();
            idx = 1;
        }
    }

    if mode == "banking" {
        return run_banking_only(&args[idx..]).await;
    }
    if mode == "bootstrap" {
        let mut rpc_url = "http://127.0.0.1:8545".to_string();
        let mut wasm_dir = "/home/mano/Projects/lexicon-client-web/public/contracts".to_string();
        let mut manifest_path =
            "/home/mano/Projects/lexicon-client-web/public/contracts/subnet1-deployments.json"
                .to_string();
        while idx < args.len() {
            match args[idx].as_str() {
                "--rpc" => {
                    idx += 1;
                    if let Some(v) = args.get(idx) {
                        rpc_url = v.clone();
                    }
                }
                "--wasm-dir" => {
                    idx += 1;
                    if let Some(v) = args.get(idx) {
                        wasm_dir = v.clone();
                    }
                }
                "--manifest" => {
                    idx += 1;
                    if let Some(v) = args.get(idx) {
                        manifest_path = v.clone();
                    }
                }
                other => bail!("unknown `bootstrap` CLI argument: {other}"),
            }
            idx += 1;
        }
        let (oreg, sora) = superoracle::bootstrap::bootstrap_superoracle_on_subnet(
            &rpc_url,
            std::path::Path::new(&wasm_dir),
            std::path::Path::new(&manifest_path),
        )
        .await?;
        println!(
            "{{\"oracleRegistry\":\"0x{}\",\"superOracle\":\"0x{}\"}}",
            hex::encode(oreg.as_bytes()),
            hex::encode(sora.as_bytes())
        );
        return Ok(());
    }

    let mut cfg = DaemonConfig::default();
    let mut priv_key = env::var("SUPERORACLE_PRIVATE_KEY").ok();
    let mut seed_tag: Option<String> = None;
    let mut quorum_slots_csv: Option<String> = None;
    let mut quorum_seed_tags_csv: Option<String> = None;
    let mut quorum_keys_csv: Option<String> = None;
    let mut run_once = false;
    let mut enable_banking = false;
    let mut banking_cfg_path: Option<String> = None;
    let mut listen_override: Option<SocketAddr> = None;

    while idx < args.len() {
        match args[idx].as_str() {
            "--rpc" => {
                idx += 1;
                cfg.rpc_url = args.get(idx).cloned().unwrap_or(cfg.rpc_url);
            }
            "--key" => {
                idx += 1;
                priv_key = args.get(idx).cloned();
            }
            "--seed-tag" => {
                idx += 1;
                seed_tag = args.get(idx).cloned();
            }
            "--identity" => {
                idx += 1;
                if let Some(v) = args.get(idx) {
                    cfg.identity_override = Some(parse_h160(v)?);
                }
            }
            "--slot" => {
                idx += 1;
                if let Some(v) = args.get(idx) {
                    cfg.agency_slot = v.parse::<usize>()? % 5;
                }
            }
            "--quorum-slots" => {
                idx += 1;
                quorum_slots_csv = args.get(idx).cloned();
            }
            "--quorum-seed-tags" => {
                idx += 1;
                quorum_seed_tags_csv = args.get(idx).cloned();
            }
            "--quorum-keys" => {
                idx += 1;
                quorum_keys_csv = args.get(idx).cloned();
            }
            "--auto-seed" => {
                cfg.auto_seed_catalog = true;
            }
            "--no-crosscheck" => {
                cfg.crosscheck = false;
            }
            "--caps" => {
                idx += 1;
                if let Some(v) = args.get(idx) {
                    let s = v.trim();
                    cfg.capabilities_mask = if let Some(hx) = s.strip_prefix("0x") {
                        u64::from_str_radix(hx, 16)?
                    } else {
                        s.parse::<u64>()?
                    };
                }
            }
            "--oracle-registry" => {
                idx += 1;
                if let Some(v) = args.get(idx) {
                    cfg.oracle_registry_override = Some(parse_h160(v)?);
                }
            }
            "--super-oracle" => {
                idx += 1;
                if let Some(v) = args.get(idx) {
                    cfg.super_oracle_override = Some(parse_h160(v)?);
                }
            }
            "--interval-secs" => {
                idx += 1;
                if let Some(v) = args.get(idx) {
                    cfg.poll_interval = Duration::from_secs(v.parse::<u64>()?.max(2));
                }
            }
            "--max-feeds-per-tick" => {
                idx += 1;
                if let Some(v) = args.get(idx) {
                    cfg.max_feeds_per_tick = v.parse::<usize>()?;
                }
            }
            "--status-port" => {
                idx += 1;
                if let Some(v) = args.get(idx) {
                    cfg.status_port = Some(v.parse::<u16>()?);
                }
            }
            "--listen" => {
                idx += 1;
                if let Some(v) = args.get(idx) {
                    listen_override = Some(v.parse()?);
                }
            }
            "--enable-banking" => {
                enable_banking = true;
            }
            "--banking-config" => {
                idx += 1;
                enable_banking = true;
                banking_cfg_path = args.get(idx).cloned();
            }
            "--once" => {
                run_once = true;
            }
            other => {
                bail!("unknown CLI argument: {other}");
            }
        }
        idx += 1;
    }

    cfg.endpoint_label = format!("SuperOracle-Slot{}", cfg.agency_slot);
    if cfg.capabilities_mask == 0 {
        cfg.capabilities_mask = CAP_ALL_PUBLIC;
    }
    if enable_banking {
        cfg.capabilities_mask |= CAP_BANKING_ACQUIRING;
    }

    if mode == "status" {
        let daemon = SuperOracleDaemon::new(cfg, None);
        return daemon.print_onchain_status().await;
    }

    let signer = if let Some(k) = priv_key {
        OracleSigner::from_hex(&k, DEFAULT_CHAIN_ID)?
    } else if let Some(tag) = seed_tag {
        OracleSigner::from_seed_tag(&tag, DEFAULT_CHAIN_ID)?
    } else {
        bail!("missing reporter key (provide --key <HEX>, SUPERORACLE_PRIVATE_KEY, or --seed-tag <TAG>)");
    };

    let mut daemon = SuperOracleDaemon::new(cfg.clone(), Some(signer));

    if mode == "seed" {
        let n = daemon.seed_curated_feeds(DEFAULT_CURATED_FEEDS).await?;
        println!(
            "SuperOracle catalog seed complete ({n} new feed(s) registered out of {} curated feeds).",
            DEFAULT_CURATED_FEEDS.len()
        );
        return Ok(());
    }

    // Optional multi-slot quorum workers inside the single `superoracle` binary
    if let Some(slots_str) = quorum_slots_csv {
        let slots: Vec<usize> = slots_str
            .split(',')
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().parse::<usize>().map(|v| v % 5))
            .collect::<std::result::Result<Vec<_>, _>>()?;

        let mut extra_signers = Vec::new();
        if let Some(keys_str) = quorum_keys_csv {
            for k in keys_str.split(',').filter(|s| !s.trim().is_empty()) {
                extra_signers.push(OracleSigner::from_hex(k.trim(), DEFAULT_CHAIN_ID)?);
            }
        } else if let Some(tags_str) = quorum_seed_tags_csv {
            for t in tags_str.split(',').filter(|s| !s.trim().is_empty()) {
                extra_signers.push(OracleSigner::from_seed_tag(t.trim(), DEFAULT_CHAIN_ID)?);
            }
        }

        if extra_signers.len() != slots.len() {
            bail!(
                "--quorum-slots count ({}) must match --quorum-keys or --quorum-seed-tags count ({})",
                slots.len(),
                extra_signers.len()
            );
        }

        let workers: Vec<ExtraSlotWorker> = slots
            .into_iter()
            .zip(extra_signers.into_iter())
            .map(|(agency_slot, signer)| ExtraSlotWorker {
                agency_slot,
                signer,
                identity_override: None,
            })
            .collect();
        daemon.add_extra_slot_workers(workers);
    }

    if run_once {
        let n = daemon.tick_once().await?;
        println!("SuperOracle single-cycle complete ({n} feed report(s) sealed on-chain).");
        return Ok(());
    }

    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let extra_router = if enable_banking {
        let mut bcfg = if let Some(path) = banking_cfg_path {
            serde_json::from_str(&fs::read_to_string(path)?)?
        } else {
            BankingDaemonConfig::default()
        };
        bcfg.l1_rpc_url = cfg.rpc_url.clone();
        if listen_override.is_none() {
            listen_override = Some(bcfg.listen_addr.parse()?);
        }
        Some(init_banking_gateway(bcfg, shutdown_rx)?.router)
    } else {
        None
    };

    daemon
        .run_forever_with_extra_router(extra_router, listen_override)
        .await
}

use std::env;
use std::fs;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{bail, Result};
use tokio::sync::watch;

use superoracle::banking::{init_banking_gateway, BankingDaemonConfig};
use superoracle::chain::{parse_h160, OracleSigner, DEFAULT_CHAIN_ID};
use superoracle::daemon::{DaemonConfig, SuperOracleDaemon};
use superoracle::types::{CAP_ALL_PUBLIC, CAP_BANKING_ACQUIRING};

fn print_usage() {
    println!(
        "\
SuperOracle — Universal External-Systems Gateway & Stateless Multi-Domain BFT Oracle

USAGE:
  superoracle status  [--rpc <URL>] [--oracle-registry <0x...>]
  superoracle run     [--rpc <URL>] [--key <HEX> | --seed-tag <TAG>] [--identity <0x...>]
                      [--slot <0..4>] [--caps <MASK>] [--once] [--status-port <PORT>]
                      [--enable-banking | --banking-config <JSON_PATH>] [--listen <IP:PORT>]
  superoracle banking [--config <JSON_PATH>] [--listen <IP:PORT>] [--rpc <URL>] [--state <SNAP_PATH>]

MODES:
  status   Query live OracleRegistry & SuperOracle BFT feeds on-chain (zero keys or DB required)
  run      Run stateless BFT feed connectors (Weather, Seismic, Flood, Marine, FX, Sports, Webhook)
           and optionally co-host the Banking & Payment Acquiring reconciliation gateway
  banking  Run the Multi-Entity Commercial Banking & Payment Acquiring Gateway (Airwallex,
           CONNECT2OCBC 7 APIs, ISO 20022, Stripe) bridging into AssetLedger, AccountingLedger,
           RewardVoucher, SuperOracle, and internal HFS subroutines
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

    let mut cfg = DaemonConfig::default();
    let mut priv_key = env::var("SUPERORACLE_PRIVATE_KEY").ok();
    let mut seed_tag: Option<String> = None;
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
        bail!("missing reporter key for `run` mode (provide --key <HEX>, SUPERORACLE_PRIVATE_KEY, or --seed-tag <TAG>)");
    };

    let mut daemon = SuperOracleDaemon::new(cfg.clone(), Some(signer));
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

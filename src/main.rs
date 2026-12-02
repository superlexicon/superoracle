use std::env;
use std::time::Duration;

use anyhow::{bail, Result};
use superoracle::chain::{parse_h160, OracleSigner, DEFAULT_CHAIN_ID};
use superoracle::daemon::{DaemonConfig, SuperOracleDaemon};
use superoracle::types::CAP_ALL_PUBLIC;

fn print_usage() {
    println!(
        "\
SuperOracle — Stateless Zero-DB Multi-Domain BFT Oracle for SuperLexicon

USAGE:
  superoracle status [--rpc <URL>] [--oracle-registry <0x...>]
  superoracle run    [--rpc <URL>] [--key <HEX> | --seed-tag <TAG>] [--identity <0x...>]
                     [--slot <0..4>] [--caps <HEX_OR_INT>] [--once] [--status-port <PORT>]

OPTIONS:
  --rpc <URL>              Node JSON-RPC URL (default: https://node1.superlexicon.com/rpc)
  --key <HEX>              Reporter EOA secp256k1 private key (or env SUPERORACLE_PRIVATE_KEY)
  --seed-tag <TAG>         Deterministic dev/testnet key derivation tag
  --identity <0x...>       Explicit sovereign Identity HFS address (auto-derived at nonce 0 if omitted)
  --slot <0..4>            Multi-agency diversity slot (0=ECMWF/USGS/ECB, 1=NOAA/EMSC, 2=DWD/GFZ, 3=JMA/INGV, 4=ECCC/NRCan)
  --caps <MASK>            Capability bitmask (default: 0x7f = Weather+Seismic+Flood+Marine+FX+Sports+Webhook)
  --oracle-registry <0x..> Override OracleRegistry HFS address (otherwise discovered via HfsRegistry)
  --super-oracle <0x...>   Override SuperOracle HFS address (otherwise discovered via HfsRegistry)
  --once                   Execute one stateless discovery + fetch + attest cycle and exit
  --status-port <PORT>     Serve /healthz & /status JSON metrics on <PORT>
"
    );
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

    let mut cfg = DaemonConfig::default();
    let mut priv_key = env::var("SUPERORACLE_PRIVATE_KEY").ok();
    let mut seed_tag: Option<String> = None;
    let mut run_once = false;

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

    let mut daemon = SuperOracleDaemon::new(cfg, Some(signer));
    if run_once {
        let n = daemon.tick_once().await?;
        println!("SuperOracle single-cycle complete ({n} feed report(s) sealed on-chain).");
        return Ok(());
    }

    daemon.run_forever().await
}

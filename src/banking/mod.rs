//! Multi-Entity, Multi-Bank, Multi-Currency Banking, Payment Acquiring & Enterprise HFS Settlement
//! Gateway (`superoracle::banking`).
//!
//! Bridges commercial banking rails (**Airwallex Global Accounts**, **CONNECT2OCBC** 7 APIs,
//! **ISO 20022** `camt.053`/`camt.054`/`pain.001`) and merchant payment acquirers (**Airwallex PA**,
//! **OCBC Merchant Card**, **Stripe**) into internal SuperLexicon Halt-Free Subroutines
//! (`AssetLedger`, `AccountingLedger`, `RewardVoucher`, `SuperOracle`, and arbitrary HFS targets).

pub mod adapters;
pub mod api;
pub mod crypto;
pub mod domain;
pub mod engine;
pub mod ports;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use axum::Router;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::banking::adapters::acquirers::{
    AirwallexAcquirerAdapter, AirwallexAcquirerConfig, OcbcMerchantCardAdapter,
    OcbcMerchantCardConfig, StripeAcquirerAdapter, StripeAcquirerConfig,
};
use crate::banking::adapters::airwallex_auth::AirwallexTokenManager;
use crate::banking::adapters::banks::{
    AirwallexBankAdapter, AirwallexBankConfig, Iso20022BankAdapter, Iso20022BankConfig,
    OcbcCorporateBankAdapter, OcbcCorporateConfig,
};
use crate::banking::adapters::ocbc_auth::{OcbcRateLimiter, OcbcTokenVault};
use crate::banking::api::{build_oracle_router, OracleApiState};
use crate::banking::domain::entities::{
    AccountOwner, BankAccount, Counterparty, MerchantProfile,
};
use crate::banking::engine::{ChainOutboxRelayer, PollingSupervisor, ReconciliationEngine};
use crate::banking::ports::acquirer_adapter::PaymentAcquirerAdapter;
use crate::banking::ports::bank_adapter::BankTechnicalAdapter;
use crate::banking::ports::http_transport::ReqwestHttpTransport;
use crate::banking::ports::store::OracleStore;
use crate::chain::normalize_rpc_url;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BankingDaemonConfig {
    pub listen_addr: String,
    /// Optional snapshot path for OAuth tokens & multi-day T+1 card sweeps; empty = pure in-memory!
    #[serde(default)]
    pub state_file_path: String,
    pub l1_rpc_url: String,
    pub domain_salt: String,
    pub admin_bearer_token: String,
    pub poll_interval_secs: u64,
    pub outbox_flush_interval_secs: u64,
    #[serde(default)]
    pub ocbc_corporate: OcbcCorporateConfig,
    #[serde(default)]
    pub airwallex_bank: AirwallexBankConfig,
    #[serde(default)]
    pub iso20022_banks: Vec<Iso20022BankConfig>,
    #[serde(default)]
    pub ocbc_merchant_card: OcbcMerchantCardConfig,
    #[serde(default)]
    pub airwallex: AirwallexAcquirerConfig,
    #[serde(default)]
    pub stripe: StripeAcquirerConfig,
    #[serde(default)]
    pub bootstrap_entities: Vec<AccountOwner>,
    #[serde(default)]
    pub bootstrap_bank_accounts: Vec<BankAccount>,
    #[serde(default)]
    pub bootstrap_merchant_profiles: Vec<MerchantProfile>,
    #[serde(default)]
    pub bootstrap_counterparties: Vec<Counterparty>,
}

impl Default for BankingDaemonConfig {
    fn default() -> Self {
        Self {
            listen_addr: std::env::var("ORACLE_LISTEN").unwrap_or_else(|_| "0.0.0.0:9088".into()),
            state_file_path: std::env::var("ORACLE_STATE_FILE").unwrap_or_default(),
            l1_rpc_url: std::env::var("SLX_RPC_URL")
                .unwrap_or_else(|_| crate::chain::DEFAULT_PUBLIC_RPC_URL.into()),
            domain_salt: std::env::var("ORACLE_DOMAIN_SALT")
                .unwrap_or_else(|_| "superlexicon-superoracle-banking-salt-v2".into()),
            admin_bearer_token: std::env::var("ORACLE_ADMIN_TOKEN")
                .unwrap_or_else(|_| "dev_admin_token_change_me".into()),
            poll_interval_secs: 30,
            outbox_flush_interval_secs: 5,
            ocbc_corporate: OcbcCorporateConfig::default(),
            airwallex_bank: AirwallexBankConfig::default(),
            iso20022_banks: vec![],
            ocbc_merchant_card: OcbcMerchantCardConfig::default(),
            airwallex: AirwallexAcquirerConfig::default(),
            stripe: StripeAcquirerConfig::default(),
            bootstrap_entities: vec![],
            bootstrap_bank_accounts: vec![],
            bootstrap_merchant_profiles: vec![],
            bootstrap_counterparties: vec![],
        }
    }
}

pub struct BankingGatewayHandles {
    pub router: Router,
    pub store: Arc<OracleStore>,
    pub api_state: Arc<OracleApiState>,
}

/// Initializes the Multi-Bank & Payment Acquirer Reconciliation Engine, spawns background bank/PSP
/// polling and HFS outbox relayer tasks, and returns the authenticated `axum::Router`.
pub fn init_banking_gateway(
    cfg: BankingDaemonConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<BankingGatewayHandles> {
    let transport = Arc::new(ReqwestHttpTransport::new(20)?);
    let store = if cfg.state_file_path.trim().is_empty() {
        Arc::new(OracleStore::in_memory())
    } else {
        Arc::new(OracleStore::open_persistent(PathBuf::from(
            &cfg.state_file_path,
        ))?)
    };

    for ent in cfg.bootstrap_entities {
        store.upsert_entity(ent)?;
    }
    for acct in cfg.bootstrap_bank_accounts {
        store.upsert_bank_account(acct)?;
    }
    for mch in cfg.bootstrap_merchant_profiles {
        store.upsert_merchant_profile(mch)?;
    }
    for cp in cfg.bootstrap_counterparties {
        store.upsert_counterparty(cp)?;
    }

    let ocbc_token_vault = Arc::new(OcbcTokenVault::new(
        store.clone(),
        cfg.ocbc_corporate
            .default_access_token
            .clone()
            .or_else(|| std::env::var("OCBC_ACCESS_TOKEN").ok()),
    ));
    let ocbc_rate_limiter = Arc::new(OcbcRateLimiter::new(
        cfg.ocbc_corporate.max_calls_per_minute,
    ));

    let mut awx_bank_cfg = cfg.airwallex_bank.clone();
    let mut awx_acq_cfg = cfg.airwallex.clone();
    if let Ok(cid) = std::env::var("AIRWALLEX_CLIENT_ID") {
        awx_bank_cfg.auth.client_id = cid.clone();
        awx_acq_cfg.auth.client_id = cid;
    }
    if let Ok(key) = std::env::var("AIRWALLEX_API_KEY") {
        awx_bank_cfg.auth.api_key = key.clone();
        awx_acq_cfg.auth.api_key = key;
    }
    if let Ok(whs) = std::env::var("AIRWALLEX_WEBHOOK_SECRET") {
        awx_bank_cfg.auth.webhook_secret = whs.clone();
        awx_acq_cfg.auth.webhook_secret = whs;
    }
    if let Ok(base) = std::env::var("AIRWALLEX_BASE_URL") {
        awx_bank_cfg.auth.base_url = base.clone();
        awx_acq_cfg.auth.base_url = base;
    }

    let awx_bank_token_mgr = Arc::new(AirwallexTokenManager::new(
        awx_bank_cfg.auth.clone(),
        transport.clone(),
    ));
    let awx_acq_token_mgr = if awx_acq_cfg.auth.client_id == awx_bank_cfg.auth.client_id
        && awx_acq_cfg.auth.api_key == awx_bank_cfg.auth.api_key
        && awx_acq_cfg.auth.base_url == awx_bank_cfg.auth.base_url
    {
        awx_bank_token_mgr.clone()
    } else {
        Arc::new(AirwallexTokenManager::new(
            awx_acq_cfg.auth.clone(),
            transport.clone(),
        ))
    };

    let mut bank_map: HashMap<String, Arc<dyn BankTechnicalAdapter>> = HashMap::new();
    let ocbc_corp = Arc::new(OcbcCorporateBankAdapter::new(
        cfg.ocbc_corporate.clone(),
        transport.clone(),
        ocbc_token_vault.clone(),
        ocbc_rate_limiter.clone(),
    ));
    bank_map.insert(ocbc_corp.adapter_id().to_string(), ocbc_corp);

    let awx_bank = Arc::new(AirwallexBankAdapter::new(
        awx_bank_cfg,
        awx_bank_token_mgr,
        transport.clone(),
    ));
    bank_map.insert(awx_bank.adapter_id().to_string(), awx_bank);

    for iso_cfg in cfg.iso20022_banks {
        let iso_adapter = Arc::new(Iso20022BankAdapter::new(iso_cfg, transport.clone()));
        bank_map.insert(iso_adapter.adapter_id().to_string(), iso_adapter);
    }

    let mut acq_map: HashMap<String, Arc<dyn PaymentAcquirerAdapter>> = HashMap::new();
    let ocbc_card = Arc::new(OcbcMerchantCardAdapter::new(
        cfg.ocbc_merchant_card.clone(),
        transport.clone(),
        ocbc_token_vault.clone(),
        ocbc_rate_limiter.clone(),
    ));
    acq_map.insert(ocbc_card.acquirer_id().to_string(), ocbc_card);

    let awx_acq = Arc::new(AirwallexAcquirerAdapter::new(
        awx_acq_cfg,
        awx_acq_token_mgr,
        transport.clone(),
    ));
    acq_map.insert(awx_acq.acquirer_id().to_string(), awx_acq);

    let stripe = Arc::new(StripeAcquirerAdapter::new(
        cfg.stripe,
        transport.clone(),
    ));
    acq_map.insert(stripe.acquirer_id().to_string(), stripe);

    let bank_adapters = Arc::new(bank_map);
    let acquirer_adapters = Arc::new(acq_map);

    let engine = Arc::new(ReconciliationEngine::new(
        store.clone(),
        cfg.domain_salt.into_bytes(),
    ));
    let poller = Arc::new(PollingSupervisor::new(
        engine.clone(),
        bank_adapters.clone(),
        acquirer_adapters.clone(),
    ));
    let relayer = Arc::new(ChainOutboxRelayer::new(
        store.clone(),
        transport,
        normalize_rpc_url(&cfg.l1_rpc_url),
    ));

    let _poll_handle = poller
        .clone()
        .spawn_background_loop(cfg.poll_interval_secs, shutdown_rx.clone());
    let _relay_handle = relayer
        .clone()
        .spawn_background_loop(cfg.outbox_flush_interval_secs, shutdown_rx);

    let api_state = Arc::new(OracleApiState {
        engine,
        poller,
        relayer,
        bank_adapters,
        acquirer_adapters,
        ocbc_token_vault,
        ocbc_base_url: cfg.ocbc_corporate.base_url,
        ocbc_client_id: cfg.ocbc_corporate.client_id,
        ocbc_redirect_uri: cfg.ocbc_corporate.redirect_uri,
        admin_bearer_token: cfg.admin_bearer_token,
    });

    let router = build_oracle_router(api_state.clone());
    Ok(BankingGatewayHandles {
        router,
        store,
        api_state,
    })
}

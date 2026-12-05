//! Self-contained Lexicon 10-field EIP-155 signer, ABI codec, JSON-RPC client, and `OracleRegistry`
//! / `SuperOracle` wire decoders (`0` private repo dependencies).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use ethereum_types::{H160, H256, U256};
use reqwest::Client;
use rlp::RlpStream;
use secp256k1::{Message, Secp256k1, SecretKey};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use tokio::sync::Mutex as AsyncMutex;

use crate::types::{
    AssignedFeed, ConnectorKind, FeedSchema, OnChainFeedState, HFS_TYPE_ORACLE_REGISTRY,
    HFS_TYPE_SUPER_ORACLE,
};

pub const DEFAULT_CHAIN_ID: u64 = 1337;
pub const DEFAULT_PUBLIC_RPC_URL: &str = "https://node1.superlexicon.com/rpc";
pub const SUBNET1_HFS_REGISTRY_HEX: &str = "0xb0e0bd39e3c168e9650e0212a5eeac7220b921f4";

pub fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(bytes);
    h.finalize().into()
}

pub fn selector(sig: &str) -> [u8; 4] {
    let d = keccak256(sig.as_bytes());
    [d[0], d[1], d[2], d[3]]
}

pub fn compute_hps_address(sender: H160, nonce: u64) -> H160 {
    let mut s = RlpStream::new();
    s.begin_list(2);
    s.append(&sender);
    s.append(&nonce);
    let d = keccak256(&s.out());
    H160::from_slice(&d[12..])
}

pub fn parse_h160(s: &str) -> Result<H160> {
    let clean = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    let b = hex::decode(clean).with_context(|| format!("invalid hex address: {s}"))?;
    if b.len() != 20 {
        bail!("expected 20-byte address, got {} bytes", b.len());
    }
    Ok(H160::from_slice(&b))
}

pub fn normalize_rpc_url(url: &str) -> String {
    let trimmed = url.trim();
    if let Some(rest) = trimmed.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("ws://") {
        format!("http://{rest}")
    } else {
        trimmed.to_string()
    }
}

#[derive(Clone)]
pub struct OracleSigner {
    secret_key: SecretKey,
    address: H160,
    pub chain_id: u64,
}

impl OracleSigner {
    pub fn from_hex(priv_hex: &str, chain_id: u64) -> Result<Self> {
        let clean = priv_hex.trim().strip_prefix("0x").unwrap_or(priv_hex.trim());
        let bytes = hex::decode(clean).context("invalid private key hex")?;
        if bytes.len() != 32 {
            bail!("private key must be 32 bytes");
        }
        let secret_key = SecretKey::from_slice(&bytes).context("invalid secp256k1 key")?;
        let secp = Secp256k1::new();
        let pubkey = secret_key.public_key(&secp).serialize_uncompressed();
        let d = keccak256(&pubkey[1..]);
        let address = H160::from_slice(&d[12..]);
        Ok(Self {
            secret_key,
            address,
            chain_id,
        })
    }

    pub fn from_seed_tag(tag: &str, chain_id: u64) -> Result<Self> {
        let raw = keccak256(tag.as_bytes());
        Self::from_hex(&hex::encode(raw), chain_id)
    }

    /// Derives the deterministic validator-sharded EOA key (`keccak256("{prefix}:{slot}:{salt}")`
    /// where `tail_u64(eoa) % 4 == target_rank`) used by `WeatherOracle` & `EventOracle` panels.
    pub fn from_sharded_seed_4(
        prefix: &str,
        slot: usize,
        target_rank: usize,
        chain_id: u64,
    ) -> Result<Self> {
        let secp = Secp256k1::new();
        for salt in 0..10_000usize {
            let seed_str = format!("{prefix}:{slot}:{salt}");
            let raw = keccak256(seed_str.as_bytes());
            if let Ok(secret_key) = SecretKey::from_slice(&raw) {
                let pubkey = secret_key.public_key(&secp).serialize_uncompressed();
                let d = keccak256(&pubkey[1..]);
                let address = H160::from_slice(&d[12..]);
                let b = address.as_bytes();
                let tail = u64::from_be_bytes([b[12], b[13], b[14], b[15], b[16], b[17], b[18], b[19]]);
                if (tail as usize) % 4 == (target_rank % 4) {
                    return Ok(Self {
                        secret_key,
                        address,
                        chain_id,
                    });
                }
            }
        }
        Self::from_seed_tag(&format!("{prefix}:{slot}:fallback"), chain_id)
    }

    pub fn eoa_address(&self) -> H160 {
        self.address
    }

    pub fn sign_ordered_tx(
        &self,
        nonce: u64,
        to: Option<H160>,
        data: &[u8],
        gas_limit: u64,
        extra_targets: &[H160],
    ) -> Result<String> {
        let gas_price = U256::from(1_000_000_000u64);
        let gas_lim = U256::from(gas_limit);
        let val = U256::zero();

        let mut targets: Vec<H160> = to.into_iter().collect();
        for a in extra_targets {
            if *a != H160::zero() && !targets.contains(a) {
                targets.push(*a);
            }
        }

        let mut sig_rlp = RlpStream::new();
        sig_rlp.begin_list(10);
        sig_rlp.append(&nonce);
        sig_rlp.append(&gas_price);
        sig_rlp.append(&gas_lim);
        match &to {
            Some(a) => sig_rlp.append(a),
            None => sig_rlp.append_empty_data(),
        };
        sig_rlp.append(&val);
        sig_rlp.append(&data);
        sig_rlp.append_list(&targets);
        sig_rlp.append(&self.chain_id);
        sig_rlp.append(&0u8);
        sig_rlp.append(&0u8);

        let sighash = keccak256(&sig_rlp.out());
        let secp = Secp256k1::new();
        let msg = Message::from_digest_slice(&sighash).map_err(|e| anyhow!("sighash: {e}"))?;
        let rec_sig = secp.sign_ecdsa_recoverable(&msg, &self.secret_key);
        let (rec_id, compact) = rec_sig.serialize_compact();

        let r = U256::from_big_endian(&compact[0..32]);
        let s = U256::from_big_endian(&compact[32..64]);
        let v = (rec_id.to_i32() as u64) + self.chain_id * 2 + 35;

        let mut wire = RlpStream::new();
        wire.begin_list(10);
        wire.append(&nonce);
        wire.append(&gas_price);
        wire.append(&gas_lim);
        match &to {
            Some(a) => wire.append(a),
            None => wire.append_empty_data(),
        };
        wire.append(&val);
        wire.append(&data);
        wire.append(&v);
        wire.append(&r);
        wire.append(&s);
        wire.append_list(&targets);

        Ok(format!("0x{}", hex::encode(wire.out())))
    }
}

// ============================================================================
// ABI ENCODERS & WIRE DECODERS
// ============================================================================

pub enum AbiArg<'a> {
    Address(H160),
    Bytes32([u8; 32]),
    U64(u64),
    Bytes(&'a [u8]),
    Str(&'a str),
}

pub fn encode_call(sig: &str, args: &[AbiArg<'_>]) -> Vec<u8> {
    let mut head = Vec::with_capacity(args.len() * 32);
    let mut tail = Vec::new();
    let head_total = args.len() * 32;

    for arg in args {
        match arg {
            AbiArg::Address(a) => {
                let mut w = [0u8; 32];
                w[12..32].copy_from_slice(a.as_bytes());
                head.extend_from_slice(&w);
            }
            AbiArg::Bytes32(b) => {
                head.extend_from_slice(b);
            }
            AbiArg::U64(v) => {
                let mut w = [0u8; 32];
                w[24..32].copy_from_slice(&v.to_be_bytes());
                head.extend_from_slice(&w);
            }
            AbiArg::Bytes(b) => {
                let off = head_total + tail.len();
                let mut w = [0u8; 32];
                w[24..32].copy_from_slice(&(off as u64).to_be_bytes());
                head.extend_from_slice(&w);

                let mut lw = [0u8; 32];
                lw[24..32].copy_from_slice(&(b.len() as u64).to_be_bytes());
                tail.extend_from_slice(&lw);
                tail.extend_from_slice(b);
                let pad = (32 - (b.len() % 32)) % 32;
                tail.resize(tail.len() + pad, 0);
            }
            AbiArg::Str(s) => {
                let b = s.as_bytes();
                let off = head_total + tail.len();
                let mut w = [0u8; 32];
                w[24..32].copy_from_slice(&(off as u64).to_be_bytes());
                head.extend_from_slice(&w);

                let mut lw = [0u8; 32];
                lw[24..32].copy_from_slice(&(b.len() as u64).to_be_bytes());
                tail.extend_from_slice(&lw);
                tail.extend_from_slice(b);
                let pad = (32 - (b.len() % 32)) % 32;
                tail.resize(tail.len() + pad, 0);
            }
        }
    }

    let mut out = Vec::with_capacity(4 + head.len() + tail.len());
    out.extend_from_slice(&selector(sig));
    out.extend_from_slice(&head);
    out.extend_from_slice(&tail);
    out
}

pub fn encode_identity_execute(target: H160, inner_calldata: &[u8]) -> Vec<u8> {
    encode_call(
        "execute(address,bytes)",
        &[AbiArg::Address(target), AbiArg::Bytes(inner_calldata)],
    )
}

pub fn unwrap_abi_bytes(hex_str: &str) -> Result<Vec<u8>> {
    let clean = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    let raw = hex::decode(clean).context("invalid ABI hex")?;
    if raw.len() >= 64 && raw[0..24] == [0u8; 24] {
        let off = read_u64_be(&raw, 24) as usize;
        if off == 32 {
            let len = read_u64_be(&raw, 56) as usize;
            if 64 + len <= raw.len() {
                return Ok(raw[64..64 + len].to_vec());
            }
        }
    }
    Ok(raw)
}

pub fn decode_address_word(hex_str: &str) -> H160 {
    let clean = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
    let Ok(raw) = hex::decode(clean) else {
        return H160::zero();
    };
    if raw.len() >= 32 {
        H160::from_slice(&raw[12..32])
    } else {
        H160::zero()
    }
}

pub fn decode_u64_word(hex_str: &str) -> u64 {
    let clean = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
    if clean.is_empty() {
        return 0;
    }
    if clean.len() <= 16 {
        return u64::from_str_radix(clean, 16).unwrap_or(0);
    }
    let tail = &clean[clean.len() - 16..];
    u64::from_str_radix(tail, 16).unwrap_or(0)
}

#[inline]
pub fn read_u64_be(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_be_bytes(a)
}

#[inline]
pub fn read_i64_be(b: &[u8], off: usize) -> i64 {
    read_u64_be(b, off) as i64
}

#[inline]
pub fn read_u16_be(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

#[inline]
pub fn read_i32_be(b: &[u8], off: usize) -> i32 {
    let mut a = [0u8; 4];
    a.copy_from_slice(&b[off..off + 4]);
    i32::from_be_bytes(a)
}

/// Decodes `OracleRegistry.getActiveFeedsForReporter(address,uint64,uint64)` response,
/// returning `(current_block, total_matched, page_feeds)`.
pub fn decode_assigned_feeds_page_hex(hex_str: &str) -> Result<(u64, u64, Vec<AssignedFeed>)> {
    let b = unwrap_abi_bytes(hex_str)?;
    if b.len() < 24 {
        return Ok((0, 0, Vec::new()));
    }
    let cur_blk = read_u64_be(&b, 0);
    let total_matched = read_u64_be(&b, 8);
    let returned = read_u64_be(&b, 16) as usize;
    let mut pos = 24usize;
    let mut feeds = Vec::with_capacity(returned);

    for _ in 0..returned {
        if pos + 128 > b.len() {
            break;
        }
        let feed_id = H256::from_slice(&b[pos..pos + 32]);
        let status = b[pos + 32];
        let schema_raw = b[pos + 33];
        let conn_raw = b[pos + 34];
        let quorum_m = b[pos + 35];
        let has_final = b[pos + 36] == 1;
        let due_now = b[pos + 37] == 1;
        let target_oracle = H160::from_slice(&b[pos + 40..pos + 60]);
        let creator = H160::from_slice(&b[pos + 60..pos + 80]);
        let cadence_blocks = read_u64_be(&b, pos + 80);
        let expiry_block = read_u64_be(&b, pos + 88);
        let max_deviation_x100 = read_u64_be(&b, pos + 96);
        let last_reported_block = read_u64_be(&b, pos + 104);
        let min_bond = read_u64_be(&b, pos + 112);
        let l_len = read_u16_be(&b, pos + 124) as usize;
        let p_len = read_u16_be(&b, pos + 126) as usize;
        let end = pos + 128 + l_len + p_len;
        if end > b.len() {
            break;
        }
        let label = String::from_utf8_lossy(&b[pos + 128..pos + 128 + l_len]).to_string();
        let params_json =
            String::from_utf8_lossy(&b[pos + 128 + l_len..end]).to_string();
        pos = end;

        if let (Some(schema), Some(connector)) =
            (FeedSchema::from_u8(schema_raw), ConnectorKind::from_u8(conn_raw))
        {
            feeds.push(AssignedFeed {
                feed_id,
                status,
                schema,
                connector,
                quorum_m,
                has_final,
                due_now,
                target_oracle,
                creator,
                cadence_blocks,
                expiry_block,
                max_deviation_x100,
                last_reported_block,
                min_bond,
                label,
                params_json,
            });
        }
    }
    Ok((cur_blk, total_matched, feeds))
}

/// Decodes a single `OracleRegistry.getActiveFeedsForReporter` slice `(current_block, feeds)`.
pub fn decode_assigned_feeds_hex(hex_str: &str) -> Result<(u64, Vec<AssignedFeed>)> {
    let (cur_blk, _total, feeds) = decode_assigned_feeds_page_hex(hex_str)?;
    Ok((cur_blk, feeds))
}

/// Decodes `SuperOracle.getFeedState(bytes32)` 160-byte header.
pub fn decode_feed_state_hex(hex_str: &str) -> Result<OnChainFeedState> {
    let b = unwrap_abi_bytes(hex_str)?;
    if b.len() < 160 || b[0] != 1 {
        return Ok(OnChainFeedState {
            exists: false,
            status: 0,
            schema_kind: 0,
            connector_kind: 0,
            quorum_m: 0,
            slot_count: 0,
            active_count: 0,
            seq: 0,
            expiry_block: 0,
            finalized_block: 0,
            median_scalar_x100: 0,
            spread_x100: 0,
            bft_covariates: 0,
            consensus_outcome: 0,
            consensus_score_a: 0,
            consensus_score_b: 0,
            consensus_digest: H256::zero(),
            history_total: 0,
        });
    }
    Ok(OnChainFeedState {
        exists: true,
        status: b[1],
        schema_kind: b[2],
        connector_kind: b[3],
        quorum_m: b[4],
        slot_count: b[5],
        active_count: b[6],
        consensus_outcome: read_u16_be(&b, 8),
        consensus_score_a: read_i32_be(&b, 12),
        consensus_score_b: read_i32_be(&b, 16),
        seq: read_u64_be(&b, 24),
        expiry_block: read_u64_be(&b, 32),
        finalized_block: read_u64_be(&b, 48),
        median_scalar_x100: read_i64_be(&b, 56),
        spread_x100: read_u64_be(&b, 64),
        bft_covariates: read_u64_be(&b, 72),
        consensus_digest: H256::from_slice(&b[96..128]),
        history_total: read_u64_be(&b, 128),
    })
}

/// Decodes `HfsRegistry.getInstancesByType` raw slice and returns the latest active `primary` H160.
pub fn decode_latest_active_hfs_instance(hex_str: &str) -> Option<H160> {
    let clean = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
    let raw = hex::decode(clean).ok()?;
    if raw.len() < 16 {
        return None;
    }
    let returned = read_u64_be(&raw, 8) as usize;
    let mut pos = 16usize;
    let mut best: Option<H160> = None;
    for _ in 0..returned {
        if pos + 117 > raw.len() {
            break;
        }
        let rec = &raw[pos + 8..];
        let status = rec[4];
        let primary = H160::from_slice(&rec[5..25]);
        let l_len = read_u16_be(rec, 105) as usize;
        let m_len = read_u16_be(rec, 107) as usize;
        let step = 8 + 109 + l_len + m_len;
        if status == 1 && primary != H160::zero() {
            best = Some(primary);
        }
        pos += step;
    }
    best
}

// ============================================================================
// JSON-RPC CLIENT
// ============================================================================

#[derive(Clone)]
pub struct OracleRpcClient {
    http: Client,
    rpc_url: String,
    rpc_urls: Vec<String>,
    /// Local in-memory per-EOA nonce tracker: bootstrapped once from chain on cold start,
    /// incremented atomically in RAM per tx/batch (`0` RPC round-trips), and self-healed
    /// from chain only if a send or receipt error occurs.
    nonces: Arc<AsyncMutex<HashMap<H160, u64>>>,
}

impl OracleRpcClient {
    pub fn new(rpc_url: &str) -> Self {
        let http = Client::builder()
            .timeout(Duration::from_secs(18))
            .build()
            .expect("build reqwest client");
        let mut rpc_urls: Vec<String> = rpc_url
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_rpc_url)
            .collect();
        if rpc_urls.is_empty() {
            rpc_urls.push(normalize_rpc_url(DEFAULT_PUBLIC_RPC_URL));
        }
        let primary = rpc_urls[0].clone();
        Self {
            http,
            rpc_url: primary,
            rpc_urls,
            nonces: Arc::new(AsyncMutex::new(HashMap::new())),
        }
    }

    pub fn rpc_url(&self) -> &str {
        &self.rpc_url
    }

    pub async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        if method == "eth_sendRawTransaction" && self.rpc_urls.len() > 1 {
            let mut first_ok: Option<Value> = None;
            let mut last_err: Option<anyhow::Error> = None;
            for url in &self.rpc_urls {
                match self.http.post(url).json(&body).send().await {
                    Ok(r) => match r.json::<Value>().await {
                        Ok(resp) => {
                            if let Some(err) = resp.get("error") {
                                last_err = Some(anyhow!("RPC {method} @ {url} error: {err}"));
                            } else if first_ok.is_none() {
                                first_ok = Some(resp.get("result").cloned().unwrap_or(Value::Null));
                            }
                        }
                        Err(e) => last_err = Some(anyhow!("invalid JSON-RPC @ {url}: {e}")),
                    },
                    Err(e) => last_err = Some(anyhow!("RPC {method} to {url} failed: {e}")),
                }
            }
            if let Some(res) = first_ok {
                return Ok(res);
            }
            if let Some(err) = last_err {
                return Err(err);
            }
        }
        let resp: Value = self
            .http
            .post(&self.rpc_url)
            .json(&body)
            .send()
            .await
            .with_context(|| format!("RPC request {method} to {} failed", self.rpc_url))?
            .json()
            .await
            .context("invalid JSON-RPC response")?;

        if let Some(err) = resp.get("error") {
            bail!("RPC {method} error: {err}");
        }
        Ok(resp.get("result").cloned().unwrap_or(Value::Null))
    }

    pub async fn block_number(&self) -> Result<u64> {
        let v = self.rpc("eth_blockNumber", json!([])).await?;
        Ok(decode_u64_word(v.as_str().unwrap_or("0x0")))
    }

    /// Queries the subnet's live EIP-155 `eth_chainId` (`u53` derived from the subnet's 128-bit ShortUUID `chain_id`).
    pub async fn fetch_chain_id(&self, fallback: u64) -> u64 {
        if let Ok(v) = self.rpc("eth_chainId", json!([])).await {
            if let Some(s) = v.as_str() {
                let cid = decode_u64_word(s);
                if cid > 0 {
                    return cid;
                }
            }
        }
        fallback
    }

    /// Queries the authoritative confirmed (`latest`) nonce from the node.
    pub async fn fetch_confirmed_nonce(&self, eoa: H160) -> Result<u64> {
        let addr_hex = format!("0x{}", hex::encode(eoa.as_bytes()));
        let v = self
            .rpc("eth_getTransactionCount", json!([addr_hex, "latest"]))
            .await?;
        Ok(decode_u64_word(v.as_str().unwrap_or("0x0")))
    }

    /// Queries the authoritative next nonce from the node (`pending`, falling back to `latest`).
    pub async fn fetch_chain_nonce(&self, eoa: H160) -> Result<u64> {
        let addr_hex = format!("0x{}", hex::encode(eoa.as_bytes()));
        if let Ok(vp) = self
            .rpc("eth_getTransactionCount", json!([&addr_hex, "pending"]))
            .await
        {
            if let Some(s) = vp.as_str() {
                let np = decode_u64_word(s);
                if np > 0 {
                    return Ok(np);
                }
            }
        }
        let v = self
            .rpc("eth_getTransactionCount", json!([addr_hex, "latest"]))
            .await?;
        Ok(decode_u64_word(v.as_str().unwrap_or("0x0")))
    }

    /// Allocates `count` consecutive nonces for `eoa` locally in memory (bootstrapping from chain
    /// only on the first call after process startup).
    pub async fn alloc_nonces(&self, eoa: H160, count: usize) -> Result<u64> {
        let mut guard = self.nonces.lock().await;
        if let Some(next) = guard.get_mut(&eoa) {
            let base = *next;
            *next = next.saturating_add(count as u64);
            return Ok(base);
        }
        let chain_nonce = self.fetch_chain_nonce(eoa).await?;
        guard.insert(eoa, chain_nonce.saturating_add(count as u64));
        Ok(chain_nonce)
    }

    /// Resynchronizes the local in-memory nonce cursor for `eoa` from the node after a send/receipt error.
    pub async fn resync_nonce(&self, eoa: H160) -> Result<u64> {
        let mut guard = self.nonces.lock().await;
        let chain_nonce = self.fetch_chain_nonce(eoa).await?;
        guard.insert(eoa, chain_nonce);
        Ok(chain_nonce)
    }

    pub async fn get_nonce(&self, eoa: H160) -> Result<u64> {
        self.alloc_nonces(eoa, 1).await
    }

    pub async fn eth_call(&self, to: H160, calldata: &[u8]) -> Result<String> {
        let v = self
            .rpc(
                "eth_call",
                json!([
                    {
                        "to": format!("0x{}", hex::encode(to.as_bytes())),
                        "data": format!("0x{}", hex::encode(calldata)),
                    },
                    "latest"
                ]),
            )
            .await?;
        Ok(v.as_str().unwrap_or("0x").to_string())
    }

    pub async fn wait_for_receipt(&self, tx_hash: &str, timeout: Duration) -> Result<()> {
        let t0 = Instant::now();
        while t0.elapsed() < timeout {
            let rcpt = self
                .rpc("eth_getTransactionReceipt", json!([tx_hash]))
                .await?;
            if !rcpt.is_null() {
                let status = rcpt.get("status").and_then(|s| s.as_str()).unwrap_or("0x0");
                if status == "0x1" {
                    return Ok(());
                }
                bail!("transaction {tx_hash} reverted on-chain (status={status})");
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        bail!("timed out waiting for receipt of {tx_hash}");
    }

    pub async fn send_and_wait(&self, raw_tx_hex: &str, timeout: Duration) -> Result<String> {
        let v = self.rpc("eth_sendRawTransaction", json!([raw_tx_hex])).await?;
        let tx_hash = v
            .as_str()
            .ok_or_else(|| anyhow!("missing tx hash"))?
            .to_string();
        self.wait_for_receipt(&tx_hash, timeout).await?;
        Ok(tx_hash)
    }

    pub async fn execute_via_identity_fast(
        &self,
        signer: &OracleSigner,
        identity_addr: H160,
        target_hfs: H160,
        inner_calldata: &[u8],
        extra_targets: &[H160],
        receipt_timeout: Duration,
    ) -> Result<String> {
        let live_cid = if signer.chain_id == 0 {
            self.fetch_chain_id(DEFAULT_CHAIN_ID).await
        } else {
            signer.chain_id
        };
        let mut live_signer = signer.clone();
        live_signer.chain_id = live_cid;
        let eoa = live_signer.eoa_address();
        let outer = encode_identity_execute(target_hfs, inner_calldata);
        let mut all_targets = vec![identity_addr, target_hfs];
        all_targets.extend_from_slice(extra_targets);

        let mut last_err = None;
        for attempt in 0..2usize {
            if attempt > 0 {
                let _ = self.resync_nonce(eoa).await;
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            let nonce = self.alloc_nonces(eoa, 1).await?;
            let raw = live_signer.sign_ordered_tx(
                nonce,
                Some(identity_addr),
                &outer,
                7_500_000,
                &all_targets,
            )?;
            match self.send_and_wait(&raw, receipt_timeout).await {
                Ok(txh) => return Ok(txh),
                Err(e) => {
                    let _ = self.resync_nonce(eoa).await;
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("execute_via_identity_fast failed")))
    }

    pub async fn execute_via_identity(
        &self,
        signer: &OracleSigner,
        identity_addr: H160,
        target_hfs: H160,
        inner_calldata: &[u8],
        extra_targets: &[H160],
    ) -> Result<String> {
        self.execute_via_identity_fast(
            signer,
            identity_addr,
            target_hfs,
            inner_calldata,
            extra_targets,
            Duration::from_secs(25),
        )
        .await
    }

    /// Broadcasts a consecutive-nonce batch of `Identity.execute` transactions in a single block
    /// window (`0` NonceGap) using local in-memory nonces and awaits all receipts.
    pub async fn execute_batch_via_identity(
        &self,
        signer: &OracleSigner,
        identity_addr: H160,
        calls: &[(H160, Vec<u8>, Vec<H160>)],
    ) -> Result<Vec<String>> {
        if calls.is_empty() {
            return Ok(Vec::new());
        }
        let eoa = signer.eoa_address();
        let base_nonce = self.alloc_nonces(eoa, calls.len()).await?;
        let mut tx_hashes = Vec::with_capacity(calls.len());
        for (i, (target_hfs, inner_cd, extra_targets)) in calls.iter().enumerate() {
            let outer = encode_identity_execute(*target_hfs, inner_cd);
            let mut all_targets = vec![identity_addr, *target_hfs];
            all_targets.extend_from_slice(extra_targets);
            let raw = signer.sign_ordered_tx(
                base_nonce + i as u64,
                Some(identity_addr),
                &outer,
                1_800_000,
                &all_targets,
            )?;
            match self.rpc("eth_sendRawTransaction", json!([raw])).await {
                Ok(v) => {
                    let tx_hash = v
                        .as_str()
                        .ok_or_else(|| anyhow!("missing tx hash"))?
                        .to_string();
                    tx_hashes.push(tx_hash);
                }
                Err(e) => {
                    let _ = self.resync_nonce(eoa).await;
                    return Err(e);
                }
            }
        }
        for txh in &tx_hashes {
            if let Err(e) = self.wait_for_receipt(txh, Duration::from_secs(30)).await {
                let _ = self.resync_nonce(eoa).await;
                return Err(e);
            }
        }
        Ok(tx_hashes)
    }

    fn encode_hfs_type_id(type_name: &str) -> [u8; 32] {
        let mut b = [0u8; 32];
        let raw = type_name.as_bytes();
        let n = raw.len().min(32);
        b[..n].copy_from_slice(&raw[..n]);
        b
    }

    pub async fn discover_hfs_by_type(
        &self,
        hfs_registry: H160,
        type_name: &str,
    ) -> Result<Option<H160>> {
        let type_id = Self::encode_hfs_type_id(type_name);
        let cd = encode_call(
            "getInstancesByType(bytes32,uint64,uint64)",
            &[AbiArg::Bytes32(type_id), AbiArg::U64(0), AbiArg::U64(32)],
        );
        let hx = self.eth_call(hfs_registry, &cd).await?;
        Ok(decode_latest_active_hfs_instance(&hx))
    }

    pub async fn discover_oracle_contracts(
        &self,
        hfs_registry: H160,
    ) -> Result<(Option<H160>, Option<H160>)> {
        let oreg_type = Self::encode_hfs_type_id(HFS_TYPE_ORACLE_REGISTRY);
        let sora_type = Self::encode_hfs_type_id(HFS_TYPE_SUPER_ORACLE);

        let cd_oreg = encode_call(
            "getInstancesByType(bytes32,uint64,uint64)",
            &[AbiArg::Bytes32(oreg_type), AbiArg::U64(0), AbiArg::U64(16)],
        );
        let cd_sora = encode_call(
            "getInstancesByType(bytes32,uint64,uint64)",
            &[AbiArg::Bytes32(sora_type), AbiArg::U64(0), AbiArg::U64(16)],
        );

        let (hex_oreg, hex_sora) = tokio::join!(
            self.eth_call(hfs_registry, &cd_oreg),
            self.eth_call(hfs_registry, &cd_sora)
        );

        let oreg = hex_oreg
            .ok()
            .and_then(|hx| decode_latest_active_hfs_instance(&hx));
        let mut sora = hex_sora
            .ok()
            .and_then(|hx| decode_latest_active_hfs_instance(&hx));

        if sora.is_none() {
            if let Some(reg_addr) = oreg {
                let cd = encode_call("canonicalSuperOracle()", &[]);
                if let Ok(hx) = self.eth_call(reg_addr, &cd).await {
                    let a = decode_address_word(&hx);
                    if a != H160::zero() {
                        sora = Some(a);
                    }
                }
            }
        }
        Ok((oreg, sora))
    }
}

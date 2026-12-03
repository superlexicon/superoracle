//! Core wire types, capability bitmasks, and decoded `OracleRegistry` / `SuperOracle` structures.

use ethereum_types::{H160, H256};
use serde::{Deserialize, Serialize};

pub const HFS_TYPE_ORACLE_REGISTRY: &str = "ORACLE_REGISTRY";
pub const HFS_TYPE_SUPER_ORACLE: &str = "SUPER_ORACLE";

pub const CAP_WEATHER_WMO: u64 = 1 << 0;
pub const CAP_SEISMIC_FDSN: u64 = 1 << 1;
pub const CAP_HYDRO_GLOFAS: u64 = 1 << 2;
pub const CAP_MARINE_SURGE: u64 = 1 << 3;
pub const CAP_FX_SPOT: u64 = 1 << 4;
pub const CAP_SPORTS_EVENTS: u64 = 1 << 5;
pub const CAP_WEBHOOK_DIGEST: u64 = 1 << 6;
pub const CAP_EQUITIES_YAHOO: u64 = 1 << 7;
pub const CAP_AVIATION_FLIGHTS: u64 = 1 << 8;
pub const CAP_CRYPTO_MARKET: u64 = 1 << 9;
pub const CAP_MACRO_RATES: u64 = 1 << 10;
pub const CAP_AIR_ENVIRONMENTAL: u64 = 1 << 11;
pub const CAP_ENERGY_GRID_CARBON: u64 = 1 << 12;
pub const CAP_SPACE_WEATHER_RF: u64 = 1 << 13;
pub const CAP_SHIPPING_TRANSIT: u64 = 1 << 14;
pub const CAP_NET_CLOUD_SLA: u64 = 1 << 15;
pub const CAP_MARITIME_FREIGHT: u64 = 1 << 16;
pub const CAP_POWER_COMMODITIES: u64 = 1 << 17;
pub const CAP_SOVEREIGN_RATES: u64 = 1 << 18;
pub const CAP_BEACON_ANCHORS: u64 = 1 << 19;
pub const CAP_CIVIL_CYBER_ALERTS: u64 = 1 << 20;
pub const CAP_BANKING_ACQUIRING: u64 = 1 << 63;

/// Bitmask enabling all 21 public real-world data connector categories (`bits 0..=20`).
pub const CAP_ALL_PUBLIC: u64 = 0x001F_FFFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum FeedSchema {
    ScalarI64Stream = 1,
    DiscreteOutcome = 2,
    Bytes32Digest = 3,
}

impl FeedSchema {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::ScalarI64Stream),
            2 => Some(Self::DiscreteOutcome),
            3 => Some(Self::Bytes32Digest),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ConnectorKind {
    WeatherWmo = 1,
    SeismicFdsn = 2,
    HydroGlofas = 3,
    MarineSurge = 4,
    FxSpot = 5,
    SportsEvents = 6,
    WebhookDigest = 7,
    EquitiesYahoo = 8,
    AviationFlights = 9,
    CryptoMarket = 10,
    MacroRates = 11,
    AirEnvironmental = 12,
    EnergyGridCarbon = 13,
    SpaceWeatherRf = 14,
    ShippingTransit = 15,
    NetCloudSla = 16,
    MaritimeFreight = 17,
    PowerCommodities = 18,
    SovereignRates = 19,
    BeaconAnchors = 20,
    CivilCyberAlerts = 21,
}

impl ConnectorKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::WeatherWmo),
            2 => Some(Self::SeismicFdsn),
            3 => Some(Self::HydroGlofas),
            4 => Some(Self::MarineSurge),
            5 => Some(Self::FxSpot),
            6 => Some(Self::SportsEvents),
            7 => Some(Self::WebhookDigest),
            8 => Some(Self::EquitiesYahoo),
            9 => Some(Self::AviationFlights),
            10 => Some(Self::CryptoMarket),
            11 => Some(Self::MacroRates),
            12 => Some(Self::AirEnvironmental),
            13 => Some(Self::EnergyGridCarbon),
            14 => Some(Self::SpaceWeatherRf),
            15 => Some(Self::ShippingTransit),
            16 => Some(Self::NetCloudSla),
            17 => Some(Self::MaritimeFreight),
            18 => Some(Self::PowerCommodities),
            19 => Some(Self::SovereignRates),
            20 => Some(Self::BeaconAnchors),
            21 => Some(Self::CivilCyberAlerts),
            _ => None,
        }
    }

    pub fn capability_bit(self) -> u64 {
        1u64 << ((self as u8 - 1) as u32)
    }

    pub fn code_str(self) -> &'static str {
        match self {
            Self::WeatherWmo => "WEATHER_WMO",
            Self::SeismicFdsn => "SEISMIC_FDSN",
            Self::HydroGlofas => "HYDRO_GLOFAS",
            Self::MarineSurge => "MARINE_SURGE",
            Self::FxSpot => "FX_SPOT",
            Self::SportsEvents => "SPORTS_EVENTS",
            Self::WebhookDigest => "WEBHOOK_DIGEST",
            Self::EquitiesYahoo => "EQUITIES_YAHOO",
            Self::AviationFlights => "AVIATION_FLIGHTS",
            Self::CryptoMarket => "CRYPTO_MARKET",
            Self::MacroRates => "MACRO_RATES",
            Self::AirEnvironmental => "AIR_ENVIRONMENTAL",
            Self::EnergyGridCarbon => "ENERGY_GRID_CARBON",
            Self::SpaceWeatherRf => "SPACE_WEATHER_RF",
            Self::ShippingTransit => "SHIPPING_TRANSIT",
            Self::NetCloudSla => "NET_CLOUD_SLA",
            Self::MaritimeFreight => "MARITIME_FREIGHT",
            Self::PowerCommodities => "POWER_COMMODITIES",
            Self::SovereignRates => "SOVEREIGN_RATES",
            Self::BeaconAnchors => "BEACON_ANCHORS",
            Self::CivilCyberAlerts => "CIVIL_CYBER_ALERTS",
        }
    }
}

pub fn pack_feed_rules(schema: FeedSchema, connector: ConnectorKind, quorum_m: u8) -> u64 {
    ((schema as u64) << 16) | ((connector as u64) << 8) | (quorum_m as u64 & 0xFF)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssignedFeed {
    pub feed_id: H256,
    pub status: u8,
    pub schema: FeedSchema,
    pub connector: ConnectorKind,
    pub quorum_m: u8,
    pub has_final: bool,
    pub due_now: bool,
    pub target_oracle: H160,
    pub creator: H160,
    pub cadence_blocks: u64,
    pub expiry_block: u64,
    pub max_deviation_x100: u64,
    pub last_reported_block: u64,
    pub min_bond: u64,
    pub label: String,
    pub params_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnChainFeedState {
    pub exists: bool,
    pub status: u8,
    pub schema_kind: u8,
    pub connector_kind: u8,
    pub quorum_m: u8,
    pub slot_count: u8,
    pub active_count: u8,
    pub seq: u64,
    pub expiry_block: u64,
    pub finalized_block: u64,
    pub median_scalar_x100: i64,
    pub spread_x100: u64,
    pub bft_covariates: u64,
    pub consensus_outcome: u16,
    pub consensus_score_a: i32,
    pub consensus_score_b: i32,
    pub consensus_digest: H256,
    pub history_total: u64,
}

#[derive(Debug, Clone)]
pub enum ObservationValue {
    Scalar {
        value_x100: i64,
        covariates_packed: u64,
    },
    Discrete {
        outcome_code: u16,
        score_a: i32,
        score_b: i32,
    },
    Digest {
        attested_root: [u8; 32],
    },
}

#[derive(Debug, Clone)]
pub struct ObservationReport {
    pub source_name: String,
    pub value: ObservationValue,
    pub raw_digest: [u8; 32],
}

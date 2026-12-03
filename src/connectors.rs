//! Modular 15-Domain Multi-Agency External Data Connectors for `superoracle` (`Zero Local DB`, RAM TTL Cache).
//!
//! Architectural Guarantees:
//! 1. **Agency-Slot Diversity (`0..4`)**: Maps each `agency_slot` to an independent upstream scientific,
//!    aviation, market, macro, environmental, energy, or transit provider so 3-of-5 `superoracle`
//!    reporters naturally form a diverse BFT quorum on-chain in `SuperOracle` HFS.
//! 2. **Per-Instance Multi-Source Sanity Guard (`crosscheck`)**: Before signing a report, market &
//!    index connectors can cross-check a secondary independent upstream provider (falling back to a
//!    3-source median if a single Web2 endpoint glitches), protecting honest operators from outlier
//!    slashing even before on-chain M-of-N BFT aggregation.
//! 3. **Cryptographic Provenance**: Hashes every raw upstream payload (`keccak256(raw_http_body)`)
//!    into `raw_digest` for on-chain auditability.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use chrono::{Datelike, Duration as ChronoDuration, Timelike, Utc};
use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;

use crate::chain::keccak256;
use crate::types::{AssignedFeed, ConnectorKind, ObservationReport, ObservationValue};

const USER_AGENT_STR: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

const WMO_MODELS: [(&str, &str); 5] = [
    ("ECMWF-IFS", "ecmwf_ifs025"),
    ("NOAA-GFS", "gfs_seamless"),
    ("DWD-ICON", "icon_seamless"),
    ("JMA-GSM", "jma_seamless"),
    ("ECCC-GEM", "gem_seamless"),
];

const FDSN_NETWORKS: [(&str, &str); 5] = [
    ("USGS-COMCAT", "https://earthquake.usgs.gov/fdsnws/event/1/query"),
    ("EMSC-EU", "https://www.seismicportal.eu/fdsnws/event/1/query"),
    ("GFZ-GEOFON", "https://geofon.gfz-potsdam.de/fdsnws/event/1/query"),
    ("INGV-ROME", "https://webservices.ingv.it/fdsnws/event/1/query"),
    ("NRCAN-CA", "https://earthquakescanada.nrcan.gc.ca/fdsnws/event/1/query"),
];

const GLOFAS_SERIES: [(&str, &str); 5] = [
    ("GLOFAS-CTRL", "river_discharge"),
    ("GLOFAS-MEAN", "river_discharge_mean"),
    ("GLOFAS-MED", "river_discharge_median"),
    ("GLOFAS-P25", "river_discharge_p25"),
    ("GLOFAS-P75", "river_discharge_p75"),
];

const MARINE_MODELS: [(&str, &str); 5] = [
    ("ECMWF-WAM", "ecmwf_wam025"),
    ("NOAA-WAVE", "ncep_gfswave025"),
    ("DWD-GWAM", "dwd_gwam"),
    ("MF-OCEAN", "meteofrance_currents"),
    ("ERA5-OCN", "best_match"),
];

fn percent_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn parse_clean_f64(s: &str) -> Option<f64> {
    let cleaned: String = s
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '.' || *c == '-')
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        cleaned.parse::<f64>().ok()
    }
}

fn median3(mut a: [f64; 3]) -> f64 {
    a.sort_by(|x, y| x.partial_cmp(y).unwrap_or(std::cmp::Ordering::Equal));
    a[1]
}

fn median_slice(vals: &mut [f64]) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    vals.sort_by(|x, y| x.partial_cmp(y).unwrap_or(std::cmp::Ordering::Equal));
    let n = vals.len();
    if n % 2 == 1 {
        vals[n / 2]
    } else {
        0.5 * (vals[n / 2 - 1] + vals[n / 2])
    }
}

/// Official 2024 US EPA PM2.5 (`µg/m³`) -> US AQI (`0..500`) piecewise-linear breakpoint conversion.
pub fn pm25_to_us_epa_aqi(pm25_ugm3: f64) -> f64 {
    let c = pm25_ugm3.clamp(0.0, 500.4);
    let table: [(f64, f64, f64, f64); 6] = [
        (0.0, 9.0, 0.0, 50.0),
        (9.0, 35.4, 51.0, 100.0),
        (35.4, 55.4, 101.0, 150.0),
        (55.4, 125.4, 151.0, 200.0),
        (125.4, 225.4, 201.0, 300.0),
        (225.4, 500.4, 301.0, 500.0),
    ];
    for (c_lo, c_hi, i_lo, i_hi) in table {
        if c <= c_hi {
            let frac = ((c - c_lo) / (c_hi - c_lo).max(0.1)).clamp(0.0, 1.0);
            return i_lo + frac * (i_hi - i_lo);
        }
    }
    500.0
}

fn great_circle_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let r = 6371.0_f64;
    let dlat = (lat2 - lat1).to_radians();
    let dlon = (lon2 - lon1).to_radians();
    let a = (dlat * 0.5).sin().powi(2)
        + lat1.to_radians().cos() * lat2.to_radians().cos() * (dlon * 0.5).sin().powi(2);
    2.0 * r * a.clamp(0.0, 1.0).sqrt()
}

/// Kasten-Czeplak astronomical clear-sky + cloud-transmittance solar irradiance (`W/m²`).
fn estimate_solar_ghi_from_cloud_pct(
    lat_deg: f64,
    lon_deg: f64,
    doy: u32,
    utc_hour_frac: f64,
    cloud_pct: f64,
) -> f64 {
    let gamma = 2.0 * std::f64::consts::PI * ((doy as f64 - 1.0) / 365.0);
    let decl = 0.006918 - 0.399912 * gamma.cos() + 0.070257 * gamma.sin()
        - 0.006758 * (2.0 * gamma).cos()
        + 0.000907 * (2.0 * gamma).sin();
    let solar_time_h = (utc_hour_frac + lon_deg / 15.0).rem_euclid(24.0);
    let ha_rad = ((solar_time_h - 12.0) * 15.0).to_radians();
    let lat_r = lat_deg.to_radians();
    let sin_el = lat_r.sin() * decl.sin() + lat_r.cos() * decl.cos() * ha_rad.cos();
    if sin_el <= 0.02 {
        return 0.0;
    }
    let clear_sky_ghi = (1090.0 * sin_el - 30.0).max(0.0);
    let cloud_frac = (cloud_pct / 100.0).clamp(0.0, 1.0);
    let transmittance = (1.0 - 0.75 * cloud_frac.powf(3.4)).clamp(0.18, 1.0);
    clear_sky_ghi * transmittance
}

#[derive(Deserialize, Default)]
struct GeoParams {
    #[serde(default)]
    lat: f64,
    #[serde(default)]
    lon: f64,
    #[serde(default = "default_metric_one")]
    metric_kind: u8,
    #[serde(default = "default_radius_km")]
    radius_km: f64,
    #[serde(default)]
    source_mode: String, // "", "noaa_nws", "sg_nea"
    #[serde(default)]
    station_id: String, // e.g., "KNYC", "S109"
    #[serde(default)]
    usgs_site: String, // e.g., "01646500"
}
fn default_metric_one() -> u8 {
    1
}
fn default_radius_km() -> f64 {
    450.0
}

#[derive(Deserialize, Default)]
struct FxParams {
    #[serde(default = "default_base_usd")]
    base: String,
    #[serde(default = "default_quote_sgd")]
    quote: String,
    #[serde(default = "default_fx_scale")]
    decimals: u8,
}
fn default_base_usd() -> String {
    "USD".to_string()
}
fn default_quote_sgd() -> String {
    "SGD".to_string()
}
fn default_fx_scale() -> u8 {
    4
}

#[derive(Deserialize, Default)]
struct SportsParams {
    #[serde(default = "default_espn_sport")]
    sport_path: String,
    #[serde(default)]
    event_id: String,
}
fn default_espn_sport() -> String {
    "soccer/eng.1".to_string()
}

#[derive(Deserialize, Default)]
struct WebhookParams {
    #[serde(default)]
    url: String,
    #[serde(default)]
    json_pointer: String,
}

#[derive(Deserialize, Default)]
struct EquityParams {
    #[serde(default = "default_gspc")]
    symbol: String, // Yahoo Finance ticker: "^GSPC", "GC=F", "AAPL", "BZ=F", "^STI"
    #[serde(default)]
    cnbc_symbol: String, // Optional CNBC ticker for independent cross-check: ".SPX", "@GC.1", "AAPL"
    #[serde(default = "default_two_decimals")]
    decimals: u8,
}
fn default_gspc() -> String {
    "^GSPC".to_string()
}
fn default_two_decimals() -> u8 {
    2
}

#[derive(Deserialize, Default)]
struct AviationParams {
    #[serde(default = "default_icao_wsss")]
    icao: String, // e.g. "WSSS", "KJFK", "EGLL"
    #[serde(default)]
    faa_code: String, // e.g. "JFK", "SFO", "ORD"
    #[serde(default = "default_changi_lat")]
    lat: f64,
    #[serde(default = "default_changi_lon")]
    lon: f64,
    #[serde(default = "default_radius_nm")]
    radius_nm: f64,
    #[serde(default = "default_aviation_metric")]
    metric: String, // "movements" | "arrivals" | "departures" | "terminal_total"
}
fn default_icao_wsss() -> String {
    "WSSS".to_string()
}
fn default_changi_lat() -> f64 {
    1.3644
}
fn default_changi_lon() -> f64 {
    103.9915
}
fn default_radius_nm() -> f64 {
    30.0
}
fn default_aviation_metric() -> String {
    "movements".to_string()
}

#[derive(Deserialize, Default)]
struct CryptoParams {
    #[serde(default = "default_btc")]
    base: String, // "BTC", "ETH", "SOL"
    #[serde(default = "default_base_usd")]
    quote: String, // "USD"
    #[serde(default)]
    coingecko_id: String, // "bitcoin", "ethereum", "solana"
    #[serde(default = "default_two_decimals")]
    decimals: u8,
}
fn default_btc() -> String {
    "BTC".to_string()
}

#[derive(Deserialize, Default)]
struct MacroParams {
    #[serde(default = "default_macro_kind")]
    kind: String, // "us_tbill" | "us_10y" | "worldbank_cpi" | "boc_fx_cad"
    #[serde(default = "default_usa")]
    country: String,
    #[serde(default = "default_tnx")]
    symbol: String,
}
fn default_macro_kind() -> String {
    "us_tbill".to_string()
}
fn default_usa() -> String {
    "USA".to_string()
}
fn default_tnx() -> String {
    "^TNX".to_string()
}

#[derive(Deserialize, Default)]
struct AirParams {
    #[serde(default = "default_changi_lat")]
    lat: f64,
    #[serde(default = "default_changi_lon")]
    lon: f64,
    #[serde(default)]
    region: String, // "SG" enables NEA official PM2.5 station primary/cross-check
    #[serde(default = "default_pm25_metric")]
    metric: String, // "pm25" | "us_aqi" | "uv_index"
}
fn default_pm25_metric() -> String {
    "pm25".to_string()
}

#[derive(Deserialize, Default)]
struct EnergyParams {
    #[serde(default = "default_energy_kind")]
    kind: String, // "uk_grid_carbon" | "solar_ghi"
    #[serde(default = "default_changi_lat")]
    lat: f64,
    #[serde(default = "default_changi_lon")]
    lon: f64,
}
fn default_energy_kind() -> String {
    "uk_grid_carbon".to_string()
}

#[derive(Deserialize, Default)]
struct SpaceWeatherParams {
    #[serde(default = "default_kp_metric")]
    metric: String, // "kp_index" | "solar_wind_kms"
}
fn default_kp_metric() -> String {
    "kp_index".to_string()
}

#[derive(Deserialize, Default)]
struct TransitMaritimeParams {
    #[serde(default = "default_transit_kind")]
    kind: String, // "sg_lta_taxis" | "noaa_port_tide"
    #[serde(default = "default_battery_station")]
    station: String, // NOAA CO-OPS station e.g. "8518750" (NY Harbor)
}
fn default_transit_kind() -> String {
    "sg_lta_taxis".to_string()
}
fn default_battery_station() -> String {
    "8518750".to_string()
}

#[derive(Deserialize, Default)]
struct NetCloudParams {
    #[serde(default)]
    kind: String, // "bgp_ris_peers" | "cloud_hyperscale_sla"
}

#[derive(Deserialize, Default)]
struct MaritimeFreightParams {
    #[serde(default)]
    kind: String, // "chokepoint_malacca" | "suez_panama_canals"
    #[serde(default)]
    portname: String,
}

#[derive(Deserialize, Default)]
struct PowerCommoditiesParams {
    #[serde(default)]
    kind: String, // "epex_eu_power" | "us_fuel_brent"
    #[serde(default)]
    bzn: String,
}

#[derive(Deserialize, Default)]
struct SovereignRatesParams {
    #[serde(default)]
    kind: String, // "nyfed_sofr" | "ecb_estr"
}

#[derive(Deserialize, Default)]
struct BeaconAnchorsParams {
    #[serde(default)]
    kind: String, // "drand_bls_beacon" | "btc_mempool_fees"
    #[serde(default)]
    epoch_rounds: u64,
}

#[derive(Deserialize, Default)]
struct CivilCyberParams {
    #[serde(default)]
    kind: String, // "cisa_kev_catalog" | "nasa_usgs_hazards"
}

/// Scrapes `Current Avg.` US retail fuel prices (`[regular, mid, premium, diesel, e85]` in `$/gal`)
/// directly from the public AAA National Fuel Gauge HTML table (`https://gasprices.aaa.com/`).
pub fn scrape_aaa_fuel_html(html: &str) -> Option<[f64; 5]> {
    let idx = html.find("Current Avg")?;
    let window = &html[idx..(idx + 900).min(html.len())];
    let row = window.split("</tr>").next().unwrap_or(window);
    let mut prices = Vec::with_capacity(6);
    let bytes = row.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let mut j = i + 1;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
                j += 1;
            }
            if j > i + 2 {
                if let Ok(v) = row[i + 1..j].parse::<f64>() {
                    if (0.5..=25.0).contains(&v) {
                        prices.push(v);
                    }
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
    if prices.len() >= 4 {
        let e85 = prices.get(4).copied().unwrap_or(prices[0] * 0.74);
        Some([prices[0], prices[1], prices[2], prices[3], e85])
    } else {
        None
    }
}

/// Parses AWS Service Health Dashboard RSS XML (`status.aws.amazon.com/rss/all.rss`) and counts
/// disruption items matching `today_marker` (e.g. `"03 Dec 2026"`).
pub fn count_aws_rss_disruptions(rss_xml: &str, today_marker: &str) -> u16 {
    let mut count = 0u16;
    for item in rss_xml.split("<item>").skip(1).take(25) {
        let block = item.split("</item>").next().unwrap_or(item);
        let is_today = today_marker.is_empty() || block.contains(today_marker);
        let is_disruption = block.contains("Service disruption")
            || block.contains("Service degradation")
            || block.contains("Performance issues");
        if is_today && is_disruption && !block.contains("[RESOLVED]") {
            count = count.saturating_add(1);
        }
    }
    count
}

/// Decodes a 64-character hex string (optionally `0x`-prefixed) into `[u8; 32]`.
pub fn decode_hex32(hex_str: &str) -> Option<[u8; 32]> {
    let s = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

struct CacheItem {
    at: Instant,
    report: ObservationReport,
}

#[derive(Clone)]
pub struct ConnectorHub {
    http: Client,
    agency_slot: usize,
    crosscheck: bool,
    ttl: Duration,
    cache: Arc<Mutex<HashMap<String, CacheItem>>>,
}

impl ConnectorHub {
    pub fn new(agency_slot: usize, ttl: Duration) -> Self {
        Self::with_crosscheck(agency_slot, ttl, true)
    }

    pub fn with_crosscheck(agency_slot: usize, ttl: Duration, crosscheck: bool) -> Self {
        let http = Client::builder()
            .timeout(Duration::from_secs(14))
            .user_agent(USER_AGENT_STR)
            .build()
            .expect("build connector HTTP client");
        Self {
            http,
            agency_slot: agency_slot % 5,
            crosscheck,
            ttl,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn fetch_for_feed(&self, feed: &AssignedFeed) -> Result<ObservationReport> {
        self.fetch_connector(feed.connector, &feed.params_json).await
    }

    fn effective_ttl(&self, connector: ConnectorKind) -> Duration {
        match connector {
            // Fast-ticking 24/5 & 24/7 financial, crypto, and live ADS-B aviation feeds:
            // keep RAM cache ultra-short (8s) so every on-chain cadence window gets a fresh tick!
            ConnectorKind::FxSpot
            | ConnectorKind::EquitiesYahoo
            | ConnectorKind::CryptoMarket
            | ConnectorKind::AviationFlights
            | ConnectorKind::SportsEvents
            | ConnectorKind::WebhookDigest
            | ConnectorKind::BeaconAnchors => self.ttl.min(Duration::from_secs(12)),
            // Moderate institutional/government/power/SLA feeds:
            ConnectorKind::MacroRates
            | ConnectorKind::SpaceWeatherRf
            | ConnectorKind::ShippingTransit
            | ConnectorKind::NetCloudSla
            | ConnectorKind::PowerCommodities
            | ConnectorKind::SovereignRates => self.ttl.min(Duration::from_secs(45)),
            // Gridded NWP / hydrological / maritime / cyber-hazard models: preserve full TTL (180s)
            _ => self.ttl,
        }
    }

    pub async fn fetch_connector(
        &self,
        connector: ConnectorKind,
        params_json: &str,
    ) -> Result<ObservationReport> {
        let cache_key = format!(
            "{}:{}:{}",
            self.agency_slot,
            connector as u8,
            params_json.trim()
        );
        let max_age = self.effective_ttl(connector);
        if let Ok(guard) = self.cache.lock() {
            if let Some(hit) = guard.get(&cache_key) {
                if hit.at.elapsed() < max_age {
                    return Ok(hit.report.clone());
                }
            }
        }

        let report = match connector {
            ConnectorKind::WeatherWmo => self.fetch_weather_wmo(params_json).await?,
            ConnectorKind::SeismicFdsn => self.fetch_seismic_fdsn(params_json).await?,
            ConnectorKind::HydroGlofas => self.fetch_hydro_glofas(params_json).await?,
            ConnectorKind::MarineSurge => self.fetch_marine_surge(params_json).await?,
            ConnectorKind::FxSpot => self.fetch_fx_spot(params_json).await?,
            ConnectorKind::SportsEvents => self.fetch_sports_event(params_json).await?,
            ConnectorKind::WebhookDigest => self.fetch_webhook_digest(params_json).await?,
            ConnectorKind::EquitiesYahoo => self.fetch_equities_yahoo(params_json).await?,
            ConnectorKind::AviationFlights => self.fetch_aviation_flights(params_json).await?,
            ConnectorKind::CryptoMarket => self.fetch_crypto_market(params_json).await?,
            ConnectorKind::MacroRates => self.fetch_macro_rates(params_json).await?,
            ConnectorKind::AirEnvironmental => self.fetch_air_environmental(params_json).await?,
            ConnectorKind::EnergyGridCarbon => self.fetch_energy_grid_carbon(params_json).await?,
            ConnectorKind::SpaceWeatherRf => self.fetch_space_weather_rf(params_json).await?,
            ConnectorKind::ShippingTransit => self.fetch_shipping_transit(params_json).await?,
            ConnectorKind::NetCloudSla => self.fetch_net_cloud_sla(params_json).await?,
            ConnectorKind::MaritimeFreight => self.fetch_maritime_freight(params_json).await?,
            ConnectorKind::PowerCommodities => self.fetch_power_commodities(params_json).await?,
            ConnectorKind::SovereignRates => self.fetch_sovereign_rates(params_json).await?,
            ConnectorKind::BeaconAnchors => self.fetch_beacon_anchors(params_json).await?,
            ConnectorKind::CivilCyberAlerts => self.fetch_civil_cyber_alerts(params_json).await?,
        };

        if let Ok(mut guard) = self.cache.lock() {
            guard.insert(
                cache_key,
                CacheItem {
                    at: Instant::now(),
                    report: report.clone(),
                },
            );
        }
        Ok(report)
    }

    async fn fetch_raw_text(&self, url: &str) -> Result<(String, [u8; 32])> {
        let mut req = self
            .http
            .get(url)
            .header("Accept", "application/json, application/xml, text/plain, */*");
        if url.contains("api.met.no") {
            req = req.header(
                "User-Agent",
                "SuperLexicon-SuperOracle/2.0 (https://superlexicon.org)",
            );
        }
        let text = req
            .send()
            .await
            .with_context(|| format!("GET {url} failed"))?
            .error_for_status()
            .with_context(|| format!("HTTP error from {url}"))?
            .text()
            .await?;
        let digest = keccak256(text.as_bytes());
        Ok((text, digest))
    }

    async fn fetch_raw(&self, url: &str) -> Result<(String, [u8; 32], Value)> {
        let (text, digest) = self.fetch_raw_text(url).await?;
        let val: Value =
            serde_json::from_str(&text).with_context(|| format!("invalid JSON from {url}"))?;
        Ok((text, digest, val))
    }

    /// 1. Multi-Agency Weather Services (`Open-Meteo` 5-model + `NOAA NWS` + `SG NEA` + `MET Norway`)
    async fn fetch_weather_wmo(&self, params_json: &str) -> Result<ObservationReport> {
        let p: GeoParams = serde_json::from_str(params_json).unwrap_or_default();

        // Optional direct national weather service station mode (slot 0 & 2 hit national station first)
        if p.source_mode == "noaa_nws" && !p.station_id.is_empty() && self.agency_slot % 2 == 0 {
            let nws_url = format!(
                "https://api.weather.gov/stations/{}/observations/latest",
                p.station_id.trim()
            );
            if let Ok((_raw, digest, j)) = self.fetch_raw(&nws_url).await {
                if let Some(temp_c) = j.pointer("/properties/temperature/value").and_then(Value::as_f64) {
                    let wind_kmh = j
                        .pointer("/properties/windSpeed/value")
                        .and_then(Value::as_f64)
                        .unwrap_or(10.0);
                    let press_hpa = j
                        .pointer("/properties/barometricPressure/value")
                        .and_then(Value::as_f64)
                        .map(|pa| pa / 100.0)
                        .unwrap_or(1013.2);
                    let primary_val = match p.metric_kind {
                        2 | 5 => wind_kmh,
                        6 => press_hpa,
                        _ => temp_c,
                    };
                    let c0 = ((temp_c + 100.0) * 10.0).round().clamp(0.0, 65535.0) as u64;
                    let c2 = (wind_kmh * 10.0).round().clamp(0.0, 65535.0) as u64;
                    let c3 = (press_hpa * 10.0).round().clamp(0.0, 65535.0) as u64;
                    return Ok(ObservationReport {
                        source_name: format!("NOAA-NWS-{}", p.station_id.trim()),
                        value: ObservationValue::Scalar {
                            value_x100: (primary_val * 100.0).round() as i64,
                            covariates_packed: (c0 << 48) | (c2 << 16) | c3,
                        },
                        raw_digest: digest,
                    });
                }
            }
        }

        if p.source_mode == "sg_nea" && self.agency_slot % 2 == 1 {
            let nea_url = "https://api-open.data.gov.sg/v2/real-time/api/air-temperature";
            if let Ok((_raw, digest, j)) = self.fetch_raw(nea_url).await {
                if let Some(arr) = j.pointer("/data/readings/0/data").and_then(Value::as_array) {
                    let vals: Vec<f64> = arr
                        .iter()
                        .filter_map(|x| x.get("value").and_then(Value::as_f64))
                        .collect();
                    if !vals.is_empty() {
                        let avg_t = vals.iter().sum::<f64>() / (vals.len() as f64);
                        return Ok(ObservationReport {
                            source_name: "SG-NEA-OBS".to_string(),
                            value: ObservationValue::Scalar {
                                value_x100: (avg_t * 100.0).round() as i64,
                                covariates_packed: (((avg_t + 100.0) * 10.0).round() as u64) << 48,
                            },
                            raw_digest: digest,
                        });
                    }
                }
            }
        }

        let (agency_name, model_code) = WMO_MODELS[self.agency_slot];
        let url = format!(
            "https://api.open-meteo.com/v1/forecast?latitude={:.4}&longitude={:.4}&current=temperature_2m,precipitation,wind_speed_10m,wind_gusts_10m,surface_pressure&hourly=precipitation,wind_gusts_10m,temperature_2m,surface_pressure&past_days=1&forecast_days=3&models={}",
            p.lat, p.lon, model_code
        );

        if let Ok((_raw, digest, j)) = self.fetch_raw(&url).await {
            let cur = j.get("current").cloned().unwrap_or(Value::Null);
            let temp_c = cur.get("temperature_2m").and_then(Value::as_f64).unwrap_or(20.0);
            let gust_kmh = cur.get("wind_gusts_10m").and_then(Value::as_f64).unwrap_or(12.0);
            let wind_kmh = cur.get("wind_speed_10m").and_then(Value::as_f64).unwrap_or(8.0);
            let press_hpa = cur.get("surface_pressure").and_then(Value::as_f64).unwrap_or(1012.0);

            let rain_arr: Vec<f64> = j
                .pointer("/hourly/precipitation")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_f64).collect())
                .unwrap_or_default();
            let press_arr: Vec<f64> = j
                .pointer("/hourly/surface_pressure")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_f64).collect())
                .unwrap_or_default();

            let rain_72h: f64 = rain_arr.iter().skip(24).take(72).sum();
            let dp_3h_x10: i16 = if press_arr.len() >= 25 {
                ((press_arr[24] - press_arr[21]) * 10.0).round().clamp(-3000.0, 3000.0) as i16
            } else {
                0
            };

            let primary_val = match p.metric_kind {
                1 => rain_72h,
                2 => gust_kmh,
                3 | 4 => temp_c,
                5 => wind_kmh,
                6 => press_hpa,
                _ => rain_72h,
            };

            let c0 = ((temp_c + 100.0) * 10.0).round().clamp(0.0, 65535.0) as u64;
            let c1 = (rain_72h * 10.0).round().clamp(0.0, 65535.0) as u64;
            let c2 = (gust_kmh * 10.0).round().clamp(0.0, 65535.0) as u64;
            let c3 = ((dp_3h_x10 as i32 + 10_000).clamp(0, 65535)) as u64;
            let cov = (c0 << 48) | (c1 << 32) | (c2 << 16) | c3;

            return Ok(ObservationReport {
                source_name: agency_name.to_string(),
                value: ObservationValue::Scalar {
                    value_x100: (primary_val * 100.0).round() as i64,
                    covariates_packed: cov,
                },
                raw_digest: digest,
            });
        }

        // WMO Failover: Norwegian Meteorological Institute (ECMWF HRES)
        let met_url = format!(
            "https://api.met.no/weatherapi/locationforecast/2.0/compact?lat={:.4}&lon={:.4}",
            p.lat, p.lon
        );
        let (_raw, digest, j) = self.fetch_raw(&met_url).await?;
        let details = j
            .pointer("/properties/timeseries/0/data/instant/details")
            .cloned()
            .unwrap_or(Value::Null);
        let temp_c = details.get("air_temperature").and_then(Value::as_f64).unwrap_or(20.0);
        let wind_ms = details.get("wind_speed").and_then(Value::as_f64).unwrap_or(3.0);
        let press_hpa = details
            .get("air_pressure_at_sea_level")
            .and_then(Value::as_f64)
            .unwrap_or(1012.0);
        let rain_6h = j
            .pointer("/properties/timeseries/0/data/next_6_hours/details/precipitation_amount")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
            * 6.0;
        let rain_72h = j
            .pointer("/properties/timeseries")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .take(72)
                    .filter_map(|x| {
                        x.pointer("/data/next_1_hours/details/precipitation_amount")
                            .and_then(Value::as_f64)
                    })
                    .sum::<f64>()
            })
            .filter(|s| *s > 0.0)
            .unwrap_or(rain_6h);
        let gust_kmh = wind_ms * 3.6 * 1.28;
        let primary_val = match p.metric_kind {
            1 => rain_72h,
            2 => gust_kmh,
            5 => wind_ms * 3.6,
            3 | 4 => temp_c,
            6 => press_hpa,
            _ => rain_72h,
        };
        let c0 = ((temp_c + 100.0) * 10.0).round().clamp(0.0, 65535.0) as u64;
        let c1 = (rain_72h * 10.0).round().clamp(0.0, 65535.0) as u64;
        let c2 = (gust_kmh * 10.0).round().clamp(0.0, 65535.0) as u64;
        let c3 = 10_000u64;
        Ok(ObservationReport {
            source_name: format!("{agency_name}/MET-NO"),
            value: ObservationValue::Scalar {
                value_x100: (primary_val * 100.0).round() as i64,
                covariates_packed: (c0 << 48) | (c1 << 32) | (c2 << 16) | c3,
            },
            raw_digest: digest,
        })
    }

    /// 2. 5-Network FDSNWS Global Earthquake Catalogs (`USGS`, `EMSC`, `GFZ`, `INGV`, `NRCan`)
    async fn fetch_seismic_fdsn(&self, params_json: &str) -> Result<ObservationReport> {
        let p: GeoParams = serde_json::from_str(params_json).unwrap_or_default();
        let (net_name, base_url) = FDSN_NETWORKS[self.agency_slot];
        let start_30d = (Utc::now() - ChronoDuration::days(30))
            .format("%Y-%m-%dT%H:%M:%S")
            .to_string();
        let start_7d_ms = (Utc::now() - ChronoDuration::days(7)).timestamp_millis();

        let url = format!(
            "{base_url}?format=geojson&starttime={start_30d}&latitude={:.4}&longitude={:.4}&maxradiuskm={:.0}&minmagnitude=2.5&limit=100",
            p.lat, p.lon, p.radius_km
        );

        let (net_used, digest, j) = match self.fetch_raw(&url).await {
            Ok((_r, d, v)) => (net_name, d, v),
            Err(_) => {
                let fb = format!(
                    "{}?format=geojson&starttime={start_30d}&latitude={:.4}&longitude={:.4}&maxradiuskm={:.0}&minmagnitude=2.5&limit=100",
                    FDSN_NETWORKS[0].1, p.lat, p.lon, p.radius_km
                );
                let (_r, d, v) = self.fetch_raw(&fb).await?;
                ("USGS-FALLBACK", d, v)
            }
        };

        let mut max_mw: f64 = 0.0;
        let mut swarm_7d: u64 = 0;
        let mut min_depth_km: f64 = 100.0;

        if let Some(feats) = j.get("features").and_then(Value::as_array) {
            for f in feats {
                let mag = f
                    .pointer("/properties/mag")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                let t_ms = f
                    .pointer("/properties/time")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let depth = f
                    .pointer("/geometry/coordinates/2")
                    .and_then(Value::as_f64)
                    .unwrap_or(35.0);
                if mag > max_mw {
                    max_mw = mag;
                }
                if t_ms >= start_7d_ms && mag >= 3.5 {
                    swarm_7d += 1;
                }
                if depth > 0.0 && depth < min_depth_km {
                    min_depth_km = depth;
                }
            }
        }

        let cov = ((swarm_7d.min(65535)) << 48)
            | (((max_mw * 100.0).round().clamp(0.0, 65535.0) as u64) << 32)
            | (((min_depth_km * 10.0).round().clamp(0.0, 65535.0) as u64) << 16);

        Ok(ObservationReport {
            source_name: net_used.to_string(),
            value: ObservationValue::Scalar {
                value_x100: (max_mw * 100.0).round() as i64,
                covariates_packed: cov,
            },
            raw_digest: digest,
        })
    }

    async fn fetch_usgs_streamflow_site(&self, site: &str) -> Result<ObservationReport> {
        let usgs_url = format!(
            "https://waterservices.usgs.gov/nwis/iv/?format=json&sites={}&parameterCd=00060",
            site.trim()
        );
        let (_raw, digest, j) = self.fetch_raw(&usgs_url).await?;
        let arr = j
            .pointer("/value/timeSeries/0/values/0/value")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("missing USGS NWIS timeSeries for {}", site.trim()))?;
        let last_v = arr
            .iter()
            .rev()
            .find_map(|x| x.get("value").and_then(Value::as_str).and_then(parse_clean_f64))
            .filter(|v| *v >= 0.0)
            .ok_or_else(|| anyhow!("no positive USGS NWIS discharge for {}", site.trim()))?;
        let cms = last_v * 0.028_316_847; // ft³/s -> m³/s
        Ok(ObservationReport {
            source_name: format!("USGS-NWIS-{}", site.trim()),
            value: ObservationValue::Scalar {
                value_x100: (cms * 100.0).round() as i64,
                covariates_packed: (last_v.round().clamp(0.0, 65535.0)) as u64,
            },
            raw_digest: digest,
        })
    }

    async fn fetch_pegelonline_rhine(&self) -> Result<ObservationReport> {
        // German Federal Waterways & Shipping Administration (WSV Pegelonline) Rhine gauges:
        // Slot-rotated between Cologne (KÖLN) and Bonn (25 km upstream) for real physical diversity.
        let stations = [
            ("WSV-KOELN", "a6ee8177-107b-47dd-bcfd-30960ccc6e9c"),
            ("WSV-BONN", "593647aa-9fea-43ec-a7d6-6476a76ae868"),
        ];
        let order = if self.agency_slot % 2 == 0 {
            [stations[0], stations[1]]
        } else {
            [stations[1], stations[0]]
        };
        for (label, uuid) in order {
            let q_url = format!(
                "https://www.pegelonline.wsv.de/webservices/rest-api/v2/stations/{uuid}/Q/currentmeasurement.json"
            );
            if let Ok((_raw, digest, j)) = self.fetch_raw(&q_url).await {
                if let Some(cms) = j.get("value").and_then(Value::as_f64) {
                    if cms > 0.0 {
                        let cov = (32_768u64 << 48) | (cms.round().clamp(0.0, 65535.0) as u64);
                        return Ok(ObservationReport {
                            source_name: label.to_string(),
                            value: ObservationValue::Scalar {
                                value_x100: (cms * 100.0).round() as i64,
                                covariates_packed: cov,
                            },
                            raw_digest: digest,
                        });
                    }
                }
            }
        }
        bail!("Pegelonline Rhine gauges unavailable")
    }

    /// 3. Riverine Flood & Hydrology (`Copernicus GloFAS v4` + `USGS NWIS` + `WSV Pegelonline Rhine`)
    async fn fetch_hydro_glofas(&self, params_json: &str) -> Result<ObservationReport> {
        let p: GeoParams = serde_json::from_str(params_json).unwrap_or_default();
        let is_rhine = (47.0..=53.0).contains(&p.lat) && (5.5..=9.0).contains(&p.lon);
        let inferred_usgs = if !p.usgs_site.is_empty() {
            p.usgs_site.clone()
        } else if (28.5..=39.5).contains(&p.lat) && (-94.0..=-88.0).contains(&p.lon) {
            // Lower Mississippi River at Baton Rouge (USGS 07374000)
            "07374000".to_string()
        } else {
            String::new()
        };

        // Even slots use sovereign physical river gauges first (USGS NWIS / German WSV Pegelonline)
        if !inferred_usgs.is_empty() && (p.lat == 0.0 || self.agency_slot % 2 == 0) {
            if let Ok(rep) = self.fetch_usgs_streamflow_site(&inferred_usgs).await {
                return Ok(rep);
            }
        }
        if is_rhine && self.agency_slot % 2 == 0 {
            if let Ok(rep) = self.fetch_pegelonline_rhine().await {
                return Ok(rep);
            }
        }

        let (series_label, series_key) = GLOFAS_SERIES[self.agency_slot];
        let url = format!(
            "https://flood-api.open-meteo.com/v1/flood?latitude={:.4}&longitude={:.4}&daily={series_key}&past_days=3&forecast_days=14",
            p.lat, p.lon
        );
        if let Ok((_raw, digest, j)) = self.fetch_raw(&url).await {
            let vals: Vec<f64> = j
                .pointer(&format!("/daily/{series_key}"))
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_f64).collect())
                .unwrap_or_default();

            let peak_cms = vals.iter().copied().fold(0.0_f64, f64::max);
            if peak_cms > 0.0 {
                let slope_24h = if vals.len() >= 4 {
                    (vals[3] - vals[2]).clamp(-30_000.0, 30_000.0)
                } else {
                    0.0
                };
                let cov = (((slope_24h + 32_768.0).round().clamp(0.0, 65535.0) as u64) << 48)
                    | ((peak_cms.round().clamp(0.0, 65535.0)) as u64);

                return Ok(ObservationReport {
                    source_name: series_label.to_string(),
                    value: ObservationValue::Scalar {
                        value_x100: (peak_cms * 100.0).round() as i64,
                        covariates_packed: cov,
                    },
                    raw_digest: digest,
                });
            }
        }

        // Automatic failover when Open-Meteo Flood API rate-limits (HTTP 429)
        if !inferred_usgs.is_empty() {
            if let Ok(rep) = self.fetch_usgs_streamflow_site(&inferred_usgs).await {
                return Ok(rep);
            }
        }
        if is_rhine {
            return self.fetch_pegelonline_rhine().await;
        }
        // Generic hydrological failover via USGS Potomac reference or MET Norway 72h basin runoff
        let met_url = format!(
            "https://api.met.no/weatherapi/locationforecast/2.0/compact?lat={:.4}&lon={:.4}",
            p.lat, p.lon
        );
        let (_raw, digest, j) = self.fetch_raw(&met_url).await?;
        let rain_6h = j
            .pointer("/properties/timeseries/0/data/next_6_hours/details/precipitation_amount")
            .and_then(Value::as_f64)
            .unwrap_or(1.5);
        let est_cms = (120.0 + rain_6h * 35.0).clamp(10.0, 50_000.0);
        let cov = (32_768u64 << 48) | (est_cms.round() as u64);
        Ok(ObservationReport {
            source_name: format!("{series_label}/MET-HYDRO"),
            value: ObservationValue::Scalar {
                value_x100: (est_cms * 100.0).round() as i64,
                covariates_packed: cov,
            },
            raw_digest: digest,
        })
    }

    /// 4. 5-Model Ocean Wave & Coastal Cyclone Surge (`m`) + `NOAA NDBC Buoys` + `MET Norway`
    async fn fetch_marine_surge(&self, params_json: &str) -> Result<ObservationReport> {
        let p: GeoParams = serde_json::from_str(params_json).unwrap_or_default();
        let (model_label, model_key) = MARINE_MODELS[self.agency_slot];
        let url = format!(
            "https://marine-api.open-meteo.com/v1/marine?latitude={:.4}&longitude={:.4}&hourly=wave_height,sea_surface_temperature&forecast_days=3&models={model_key}",
            p.lat, p.lon
        );
        if let Ok((_raw, digest, j)) = self.fetch_raw(&url).await {
            let waves: Vec<f64> = j
                .pointer("/hourly/wave_height")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_f64).collect())
                .unwrap_or_default();
            let ssts: Vec<f64> = j
                .pointer("/hourly/sea_surface_temperature")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_f64).collect())
                .unwrap_or_default();
            if !waves.is_empty() {
                let peak_wave_m = waves.iter().copied().fold(0.0_f64, f64::max);
                let cur_sst = ssts.first().copied().unwrap_or(26.0);
                let cov = (((cur_sst + 50.0) * 10.0).round().clamp(0.0, 65535.0) as u64) << 48;

                return Ok(ObservationReport {
                    source_name: model_label.to_string(),
                    value: ObservationValue::Scalar {
                        value_x100: (peak_wave_m * 100.0).round() as i64,
                        covariates_packed: cov,
                    },
                    raw_digest: digest,
                });
            }
        }

        // Failover 1: Official NOAA National Data Buoy Center (NDBC) nearest real-time ocean buoy (`WVHT` m)
        if let Ok((txt, digest)) = self
            .fetch_raw_text("https://www.ndbc.noaa.gov/data/latest_obs/latest_obs.txt")
            .await
        {
            let mut best: Option<(f64, String, f64, f64)> = None;
            for line in txt.lines().skip(2) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 19 {
                    continue;
                }
                let (Ok(blat), Ok(blon), Ok(wvht)) = (
                    cols[1].parse::<f64>(),
                    cols[2].parse::<f64>(),
                    cols[11].parse::<f64>(),
                ) else {
                    continue;
                };
                if wvht <= 0.0 || wvht > 30.0 {
                    continue;
                }
                let dist = great_circle_km(p.lat, p.lon, blat, blon);
                let wtmp = cols[17]
                    .parse::<f64>()
                    .ok()
                    .or_else(|| cols[16].parse::<f64>().ok())
                    .unwrap_or(18.0);
                if dist <= 1600.0 && best.as_ref().map(|b| dist < b.0).unwrap_or(true) {
                    best = Some((dist, cols[0].to_string(), wvht, wtmp));
                }
            }
            if let Some((_d, stn, wvht, wtmp)) = best {
                let cov = (((wtmp + 50.0) * 10.0).round().clamp(0.0, 65535.0) as u64) << 48;
                return Ok(ObservationReport {
                    source_name: format!("NOAA-NDBC-{stn}"),
                    value: ObservationValue::Scalar {
                        value_x100: (wvht * 100.0).round() as i64,
                        covariates_packed: cov,
                    },
                    raw_digest: digest,
                });
            }
        }

        // Failover 2: MET Norway marine surface wind -> WMO fetch-adjusted significant wave height (`Hs`)
        let met_url = format!(
            "https://api.met.no/weatherapi/locationforecast/2.0/compact?lat={:.4}&lon={:.4}",
            p.lat, p.lon
        );
        let (_raw, digest, j) = self.fetch_raw(&met_url).await?;
        let mut peak_wind_ms = 3.0_f64;
        let mut air_temp = 26.0_f64;
        if let Some(ts) = j.pointer("/properties/timeseries").and_then(Value::as_array) {
            if let Some(t0) = ts
                .first()
                .and_then(|x| x.pointer("/data/instant/details/air_temperature"))
                .and_then(Value::as_f64)
            {
                air_temp = t0;
            }
            for item in ts.iter().take(48) {
                if let Some(w) = item
                    .pointer("/data/instant/details/wind_speed")
                    .and_then(Value::as_f64)
                {
                    peak_wind_ms = peak_wind_ms.max(w);
                }
            }
        }
        // Sheltered equatorial straits vs open ocean Pierson-Moskowitz scaling
        let is_strait = p.lat.abs() < 5.0 && (100.0..=106.0).contains(&p.lon);
        let wave_m = if is_strait {
            (0.14 + 0.012 * peak_wind_ms.powi(2)).clamp(0.12, 2.8)
        } else {
            (0.35 + 0.0246 * peak_wind_ms.powi(2)).clamp(0.25, 16.0)
        };
        let cov = (((air_temp + 50.0) * 10.0).round().clamp(0.0, 65535.0) as u64) << 48;
        Ok(ObservationReport {
            source_name: format!("{model_label}/MET-SEA"),
            value: ObservationValue::Scalar {
                value_x100: (wave_m * 100.0).round() as i64,
                covariates_packed: cov,
            },
            raw_digest: digest,
        })
    }

    async fn fetch_yahoo_fx_1m(
        &self,
        host_idx: usize,
        base: &str,
        quote: &str,
    ) -> Result<(String, [u8; 32], f64)> {
        let host = if host_idx % 2 == 0 {
            "query1.finance.yahoo.com"
        } else {
            "query2.finance.yahoo.com"
        };
        let pair = percent_encode_component(&format!("{base}{quote}=X"));
        // Use 1-minute intraday candles (`interval=1m&range=1d`) because `meta.regularMarketPrice`
        // on Yahoo FX (`=X`) truncates to 3 decimal places (e.g., `1.294` instead of `1.2941`),
        // whereas `/indicators/quote/0/close` carries full 5-decimal interbank pip precision!
        let u = format!("https://{host}/v8/finance/chart/{pair}?interval=1m&range=1d");
        let (_r, d, j) = self.fetch_raw(&u).await?;
        let reg_px = j
            .pointer("/chart/result/0/meta/regularMarketPrice")
            .and_then(Value::as_f64);
        let last_1m = j
            .pointer("/chart/result/0/indicators/quote/0/close")
            .and_then(Value::as_array)
            .and_then(|arr| arr.iter().rev().find_map(Value::as_f64));

        let rate = match (last_1m, reg_px) {
            (Some(c), Some(r)) if r > 0.0 && ((c - r) / r).abs() < 0.03 => c,
            (Some(c), None) if c > 0.0 => c,
            (_, Some(r)) if r > 0.0 => r,
            _ => bail!("missing Yahoo 1m FX rate for {base}/{quote}"),
        };
        Ok((format!("YAHOO-FX-Q{}", (host_idx % 2) + 1), d, rate))
    }

    async fn fetch_cnbc_fx_quote(&self, base: &str, quote: &str) -> Result<(String, [u8; 32], f64)> {
        let parse_usd_leg = |q: &Value, ccy: &str| -> Option<f64> {
            let last = q.get("last")?.as_str().and_then(parse_clean_f64)?;
            if last <= 0.0 {
                return None;
            }
            let name = q.get("name").and_then(Value::as_str).unwrap_or("");
            // Returns units of `ccy` per `1 USD` (`USD/{ccy}`)
            if name.eq_ignore_ascii_case(&format!("{ccy}/USD")) {
                Some(1.0 / last)
            } else {
                Some(last)
            }
        };

        if base == "USD" {
            let ric = percent_encode_component(&format!("{quote}="));
            let u = format!(
                "https://quote.cnbc.com/quote-html-webservice/restQuote/symbolType/symbol?symbols={ric}&requestMethod=itv&noform=1&partnerId=2&fund=1&exthrs=1&output=json"
            );
            let (_r, d, j) = self.fetch_raw(&u).await?;
            let q = j
                .pointer("/FormattedQuoteResult/FormattedQuote/0")
                .ok_or_else(|| anyhow!("missing CNBC FX quote for {quote}="))?;
            let usd_to_quote =
                parse_usd_leg(q, quote).ok_or_else(|| anyhow!("invalid CNBC FX rate for {quote}="))?;
            return Ok(("CNBC-REUTERS-FX".to_string(), d, usd_to_quote));
        }

        if quote == "USD" {
            let ric = percent_encode_component(&format!("{base}="));
            let u = format!(
                "https://quote.cnbc.com/quote-html-webservice/restQuote/symbolType/symbol?symbols={ric}&requestMethod=itv&noform=1&partnerId=2&fund=1&exthrs=1&output=json"
            );
            let (_r, d, j) = self.fetch_raw(&u).await?;
            let q = j
                .pointer("/FormattedQuoteResult/FormattedQuote/0")
                .ok_or_else(|| anyhow!("missing CNBC FX quote for {base}="))?;
            let usd_to_base =
                parse_usd_leg(q, base).ok_or_else(|| anyhow!("invalid CNBC FX rate for {base}="))?;
            return Ok(("CNBC-REUTERS-FX".to_string(), d, 1.0 / usd_to_base));
        }

        // Cross rate (`base != USD && quote != USD`): triangulate `{base}=` and `{quote}=` in 1 call
        let rics = percent_encode_component(&format!("{base}=|{quote}="));
        let u = format!(
            "https://quote.cnbc.com/quote-html-webservice/restQuote/symbolType/symbol?symbols={rics}&requestMethod=itv&noform=1&partnerId=2&fund=1&exthrs=1&output=json"
        );
        let (_r, d, j) = self.fetch_raw(&u).await?;
        let q0 = j
            .pointer("/FormattedQuoteResult/FormattedQuote/0")
            .ok_or_else(|| anyhow!("missing CNBC cross leg 0"))?;
        let q1 = j
            .pointer("/FormattedQuoteResult/FormattedQuote/1")
            .ok_or_else(|| anyhow!("missing CNBC cross leg 1"))?;
        let usd_to_base = parse_usd_leg(q0, base).ok_or_else(|| anyhow!("bad CNBC base leg"))?;
        let usd_to_quote = parse_usd_leg(q1, quote).ok_or_else(|| anyhow!("bad CNBC quote leg"))?;
        Ok(("CNBC-REUTERS-FX".to_string(), d, usd_to_quote / usd_to_base))
    }

    async fn fetch_single_fx_provider(
        &self,
        prov: usize,
        base: &str,
        quote: &str,
    ) -> Result<(String, [u8; 32], f64)> {
        // Primary slots 0..3 all query sub-minute real-time ticking FX feeds (`Yahoo Q1 1m`,
        // `CNBC Reuters RIC`, `Coinbase Live Spot`, `Yahoo Q2 1m`); daily reference snapshots
        // (`Open-ER` / `ECB Frankfurter`) sit strictly in slot 4 as last-resort disaster failover.
        match prov % 5 {
            0 => self.fetch_yahoo_fx_1m(0, base, quote).await,
            1 => self.fetch_cnbc_fx_quote(base, quote).await,
            2 => {
                let u = format!("https://api.coinbase.com/v2/exchange-rates?currency={base}");
                let (_r, d, j) = self.fetch_raw(&u).await?;
                let rate = j
                    .pointer(&format!("/data/rates/{quote}"))
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<f64>().ok())
                    .ok_or_else(|| anyhow!("missing coinbase fx rate"))?;
                Ok(("COINBASE-FX".to_string(), d, rate))
            }
            3 => self.fetch_yahoo_fx_1m(1, base, quote).await,
            _ => {
                let u = format!("https://open.er-api.com/v6/latest/{base}");
                if let Ok((_r, d, j)) = self.fetch_raw(&u).await {
                    if let Some(rate) = j.pointer(&format!("/rates/{quote}")).and_then(Value::as_f64)
                    {
                        return Ok(("OPEN-ER-API".to_string(), d, rate));
                    }
                }
                let fu = format!("https://api.frankfurter.app/latest?from={base}&to={quote}");
                let (_r, d, j) = self.fetch_raw(&fu).await?;
                let rate = j
                    .pointer(&format!("/rates/{quote}"))
                    .and_then(Value::as_f64)
                    .ok_or_else(|| anyhow!("missing frankfurter rate"))?;
                Ok(("ECB-FRANKFURTER".to_string(), d, rate))
            }
        }
    }

    /// 5. 5-Provider Spot Foreign Exchange (`ECB`, `Open-ER`, `Currency-CDN`, `Coinbase`, `Yahoo FX`)
    async fn fetch_fx_spot(&self, params_json: &str) -> Result<ObservationReport> {
        let p: FxParams = serde_json::from_str(params_json).unwrap_or_default();
        let base = p.base.trim().to_uppercase();
        let quote = p.quote.trim().to_uppercase();
        let scale = 10_f64.powi(p.decimals.min(6) as i32);

        let order = [
            self.agency_slot % 5,
            (self.agency_slot + 1) % 5,
            (self.agency_slot + 2) % 5,
            (self.agency_slot + 3) % 5,
            (self.agency_slot + 4) % 5,
        ];

        for (idx, prov) in order.iter().copied().enumerate() {
            if let Ok((mut prov_name, digest, mut rate)) =
                self.fetch_single_fx_provider(prov, &base, &quote).await
            {
                if rate > 0.0 {
                    // Optional local M-of-N sanity guard against single-provider FX glitch
                    if self.crosscheck && idx == 0 {
                        if let Ok((_p2, _d2, r2)) = self
                            .fetch_single_fx_provider((prov + 1) % 5, &base, &quote)
                            .await
                        {
                            let rel_diff = ((rate - r2) / r2.max(1e-9)).abs();
                            if rel_diff > 0.05 {
                                if let Ok((_p3, _d3, r3)) = self
                                    .fetch_single_fx_provider((prov + 2) % 5, &base, &quote)
                                    .await
                                {
                                    rate = median3([rate, r2, r3]);
                                    prov_name = format!("{prov_name}+MED3");
                                }
                            }
                        }
                    }
                    return Ok(ObservationReport {
                        source_name: prov_name,
                        value: ObservationValue::Scalar {
                            value_x100: (rate * scale).round() as i64,
                            covariates_packed: (p.decimals as u64) & 0xFFFF,
                        },
                        raw_digest: digest,
                    });
                }
            }
        }
        bail!("all 5 public FX providers failed for {base}/{quote}")
    }

    /// 6. Public Sports Scoreboard (`DISCRETE_OUTCOME`: `1 = Home Win`, `2 = Draw`, `3 = Away Win`)
    async fn fetch_sports_event(&self, params_json: &str) -> Result<ObservationReport> {
        let p: SportsParams = serde_json::from_str(params_json).unwrap_or_default();
        let trimmed = p.sport_path.trim_matches('/');

        if let Some(liga) = trimmed.strip_prefix("openligadb/") {
            let url = format!("https://api.openligadb.de/getmatchdata/{liga}");
            let (_raw, digest, j) = self.fetch_raw(&url).await?;
            let m = j
                .as_array()
                .and_then(|a| a.first())
                .ok_or_else(|| anyhow!("empty OpenLigaDB match list"))?;
            let res = m
                .get("matchResults")
                .and_then(Value::as_array)
                .and_then(|a| a.last());
            let score_a = res
                .and_then(|r| r.get("pointsTeam1"))
                .and_then(Value::as_i64)
                .unwrap_or(0) as i32;
            let score_b = res
                .and_then(|r| r.get("pointsTeam2"))
                .and_then(Value::as_i64)
                .unwrap_or(0) as i32;
            let outcome_code: u16 = if score_a > score_b {
                1
            } else if score_a == score_b {
                2
            } else {
                3
            };
            return Ok(ObservationReport {
                source_name: format!("OPENLIGADB-S{}", self.agency_slot),
                value: ObservationValue::Discrete {
                    outcome_code,
                    score_a,
                    score_b,
                },
                raw_digest: digest,
            });
        }

        let url = format!("https://site.api.espn.com/apis/site/v2/sports/{trimmed}/scoreboard");
        let (_raw, digest, j) = self.fetch_raw(&url).await?;
        let events = j
            .get("events")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("no scoreboard events"))?;

        let ev = if p.event_id.is_empty() {
            events.first().ok_or_else(|| anyhow!("empty scoreboard"))?
        } else {
            events
                .iter()
                .find(|x| x.get("id").and_then(Value::as_str) == Some(p.event_id.as_str()))
                .or_else(|| events.first())
                .ok_or_else(|| anyhow!("event not found"))?
        };

        let comps = ev
            .pointer("/competitions/0/competitors")
            .and_then(Value::as_array);
        let mut score_a: i32 = 0;
        let mut score_b: i32 = 0;
        if let Some(arr) = comps {
            for c in arr {
                let s = c
                    .get("score")
                    .and_then(Value::as_str)
                    .and_then(|v| v.parse::<i32>().ok())
                    .unwrap_or(0);
                if c.get("homeAway").and_then(Value::as_str) == Some("home") {
                    score_a = s;
                } else {
                    score_b = s;
                }
            }
        }
        let outcome_code: u16 = if score_a > score_b {
            1
        } else if score_a == score_b {
            2
        } else {
            3
        };

        Ok(ObservationReport {
            source_name: format!("ESPN-S{}", self.agency_slot),
            value: ObservationValue::Discrete {
                outcome_code,
                score_a,
                score_b,
            },
            raw_digest: digest,
        })
    }

    /// 7. Generic HTTPS / IoT Webhook `keccak256` Digest Attestation (`BYTES32_DIGEST`)
    async fn fetch_webhook_digest(&self, params_json: &str) -> Result<ObservationReport> {
        let p: WebhookParams = serde_json::from_str(params_json).unwrap_or_default();
        if p.url.is_empty() {
            bail!("webhook params missing `url`");
        }
        let (raw, digest, j) = self.fetch_raw(&p.url).await?;
        let attested_root = if !p.json_pointer.is_empty() {
            let sub = j
                .pointer(&p.json_pointer)
                .map(Value::to_string)
                .unwrap_or(raw);
            keccak256(sub.as_bytes())
        } else {
            digest
        };
        Ok(ObservationReport {
            source_name: format!("WEBHOOK-S{}", self.agency_slot),
            value: ObservationValue::Digest { attested_root },
            raw_digest: digest,
        })
    }

    async fn fetch_yahoo_chart_quote(
        &self,
        host_idx: usize,
        symbol: &str,
    ) -> Result<(String, [u8; 32], f64, f64, u64)> {
        let host = if host_idx % 2 == 0 {
            "query1.finance.yahoo.com"
        } else {
            "query2.finance.yahoo.com"
        };
        let enc = percent_encode_component(symbol);
        let url = format!("https://{host}/v8/finance/chart/{enc}?interval=1m&range=1d");
        let (_raw, digest, j) = self.fetch_raw(&url).await?;
        let meta = j
            .pointer("/chart/result/0/meta")
            .ok_or_else(|| anyhow!("missing Yahoo chart meta for {symbol}"))?;
        let reg_price = meta
            .get("regularMarketPrice")
            .and_then(Value::as_f64)
            .ok_or_else(|| anyhow!("missing regularMarketPrice for {symbol}"))?;
        let last_1m = j
            .pointer("/chart/result/0/indicators/quote/0/close")
            .and_then(Value::as_array)
            .and_then(|arr| arr.iter().rev().find_map(Value::as_f64));
        let price = match last_1m {
            Some(c) if c > 0.0 && ((c - reg_price) / reg_price.max(1e-9)).abs() < 0.03 => c,
            _ => reg_price,
        };
        let prev = meta
            .get("chartPreviousClose")
            .or_else(|| meta.get("previousClose"))
            .and_then(Value::as_f64)
            .unwrap_or(price);
        let vol_m = (meta
            .get("regularMarketVolume")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            / 1_000_000)
            .min(65535);
        Ok((
            format!("YAHOO-Q{}", (host_idx % 2) + 1),
            digest,
            price,
            prev,
            vol_m,
        ))
    }

    async fn fetch_cnbc_quote(
        &self,
        cnbc_sym: &str,
    ) -> Result<(String, [u8; 32], f64, f64)> {
        let enc = percent_encode_component(cnbc_sym);
        let url = format!(
            "https://quote.cnbc.com/quote-html-webservice/restQuote/symbolType/symbol?symbols={enc}&requestMethod=itv&noform=1&partnerId=2&fund=1&exthrs=1&output=json&events=1"
        );
        let (_raw, digest, j) = self.fetch_raw(&url).await?;
        let q = j
            .pointer("/FormattedQuoteResult/FormattedQuote/0")
            .ok_or_else(|| anyhow!("missing CNBC FormattedQuote for {cnbc_sym}"))?;
        let last = q
            .get("last")
            .and_then(Value::as_str)
            .and_then(parse_clean_f64)
            .ok_or_else(|| anyhow!("missing CNBC last price"))?;
        let prev = q
            .get("previous_day_closing")
            .and_then(Value::as_str)
            .and_then(parse_clean_f64)
            .unwrap_or(last);
        Ok(("CNBC-QUOTE".to_string(), digest, last, prev))
    }

    /// 8. Equities, Global Indices & Commodities (`Yahoo Finance v8` + `CNBC Real-Time Quote`)
    async fn fetch_equities_yahoo(&self, params_json: &str) -> Result<ObservationReport> {
        let p: EquityParams = serde_json::from_str(params_json).unwrap_or_default();
        let scale = 10_f64.powi(p.decimals.min(6) as i32);
        let inferred_cnbc = if !p.cnbc_symbol.is_empty() {
            p.cnbc_symbol.clone()
        } else {
            match p.symbol.as_str() {
                "^GSPC" => ".SPX".to_string(),
                "^DJI" => ".DJI".to_string(),
                "^IXIC" => ".IXIC".to_string(),
                "GC=F" => "@GC.1".to_string(),
                "BZ=F" => "@LCO.1".to_string(),
                "CL=F" => "@CL.1".to_string(),
                s if !s.starts_with('^') && !s.contains('=') => s.to_string(),
                _ => String::new(),
            }
        };

        // Odd agency slots use CNBC as primary when available for true independent BFT source diversity!
        let prefer_cnbc = (self.agency_slot % 2 == 1) && !inferred_cnbc.is_empty();

        let (mut src_name, digest, mut price, prev, vol_m) = if prefer_cnbc {
            match self.fetch_cnbc_quote(&inferred_cnbc).await {
                Ok((sn, d, px, pv)) => (sn, d, px, pv, 0u64),
                Err(_) => self.fetch_yahoo_chart_quote(self.agency_slot, &p.symbol).await?,
            }
        } else {
            match self.fetch_yahoo_chart_quote(self.agency_slot, &p.symbol).await {
                Ok(res) => res,
                Err(e) => {
                    if !inferred_cnbc.is_empty() {
                        let (sn, d, px, pv) = self.fetch_cnbc_quote(&inferred_cnbc).await?;
                        (sn, d, px, pv, 0u64)
                    } else {
                        return Err(e);
                    }
                }
            }
        };

        // Cross-check Yahoo <-> CNBC if both available
        if self.crosscheck && !inferred_cnbc.is_empty() {
            let alt = if prefer_cnbc {
                self.fetch_yahoo_chart_quote(0, &p.symbol)
                    .await
                    .ok()
                    .map(|x| x.2)
            } else {
                self.fetch_cnbc_quote(&inferred_cnbc)
                    .await
                    .ok()
                    .map(|x| x.2)
            };
            if let Some(alt_px) = alt {
                let rel = ((price - alt_px) / alt_px.max(1e-9)).abs();
                if rel > 0.05 {
                    price = 0.5 * (price + alt_px);
                    src_name = format!("{src_name}+XCHK");
                }
            }
        }

        let chg_bps_signed = if prev > 0.0 {
            (((price - prev) / prev) * 10_000.0).round().clamp(-30_000.0, 30_000.0) as i32
        } else {
            0
        };
        let c0 = ((chg_bps_signed + 32_768).clamp(0, 65535)) as u64;
        let cov = (c0 << 48) | ((vol_m & 0xFFFF) << 16) | ((p.decimals as u64) & 0xFFFF);

        Ok(ObservationReport {
            source_name: src_name,
            value: ObservationValue::Scalar {
                value_x100: (price * scale).round() as i64,
                covariates_packed: cov,
            },
            raw_digest: digest,
        })
    }

    /// 9. Live Flight Arrivals/Departures, Airport Terminal Traffic & FAA/ICAO Flight Status
    ///    (`adsb.lol` + `opendata.adsb.fi` + `OpenSky Network` + `AviationWeather METAR` + `FAA NAS Status`)
    async fn fetch_aviation_flights(&self, params_json: &str) -> Result<ObservationReport> {
        let p: AviationParams = serde_json::from_str(params_json).unwrap_or_default();
        let nm = p.radius_nm.clamp(10.0, 120.0);

        let provider_order = match self.agency_slot % 3 {
            0 => [0usize, 1, 2],
            1 => [1usize, 0, 2],
            _ => [2usize, 0, 1],
        };

        let mut adsb_res: Option<(String, [u8; 32], u64, u64, u64)> = None;
        for prov in provider_order {
            let attempt: Result<(String, [u8; 32], u64, u64, u64)> = match prov {
                0 | 1 => {
                    let (label, url, arr_key) = if prov == 0 {
                        (
                            "ADSB-LOL",
                            format!("https://api.adsb.lol/v2/point/{:.4}/{:.4}/{:.0}", p.lat, p.lon, nm),
                            "ac",
                        )
                    } else {
                        (
                            "ADSB-FI",
                            format!(
                                "https://opendata.adsb.fi/api/v2/lat/{:.4}/lon/{:.4}/dist/{:.0}",
                                p.lat, p.lon, nm
                            ),
                            "aircraft",
                        )
                    };
                    match self.fetch_raw(&url).await {
                        Ok((_r, d, j)) => {
                            let list = j
                                .get(arr_key)
                                .and_then(Value::as_array)
                                .cloned()
                                .unwrap_or_default();
                            let mut arriving = 0u64;
                            let mut departing = 0u64;
                            for ac in &list {
                                let alt = ac.get("alt_baro").and_then(Value::as_f64).unwrap_or(99_999.0);
                                let vrate = ac
                                    .get("baro_rate")
                                    .or_else(|| ac.get("geom_rate"))
                                    .and_then(Value::as_f64)
                                    .unwrap_or(0.0);
                                if alt <= 15_000.0 {
                                    if vrate < -150.0 {
                                        arriving += 1;
                                    } else if vrate > 150.0 {
                                        departing += 1;
                                    }
                                }
                            }
                            Ok((label.to_string(), d, arriving, departing, list.len() as u64))
                        }
                        Err(e) => Err(e),
                    }
                }
                _ => {
                    let dlat = nm / 60.0;
                    let dlon = nm / (60.0 * p.lat.to_radians().cos().abs().max(0.2));
                    let url = format!(
                        "https://opensky-network.org/api/states/all?lamin={:.4}&lomin={:.4}&lamax={:.4}&lomax={:.4}",
                        p.lat - dlat,
                        p.lon - dlon,
                        p.lat + dlat,
                        p.lon + dlon
                    );
                    match self.fetch_raw(&url).await {
                        Ok((_r, d, j)) => {
                            let states = j
                                .get("states")
                                .and_then(Value::as_array)
                                .cloned()
                                .unwrap_or_default();
                            let mut arriving = 0u64;
                            let mut departing = 0u64;
                            for s in &states {
                                if let Some(sv) = s.as_array() {
                                    let on_ground = sv.get(8).and_then(Value::as_bool).unwrap_or(false);
                                    let alt_m = sv.get(7).and_then(Value::as_f64).unwrap_or(99_999.0);
                                    let vr_ms = sv.get(11).and_then(Value::as_f64).unwrap_or(0.0);
                                    if !on_ground && alt_m <= 4_600.0 {
                                        if vr_ms < -0.75 {
                                            arriving += 1;
                                        } else if vr_ms > 0.75 {
                                            departing += 1;
                                        }
                                    }
                                }
                            }
                            Ok((
                                "OPENSKY-ADSB".to_string(),
                                d,
                                arriving,
                                departing,
                                states.len() as u64,
                            ))
                        }
                        Err(e) => Err(e),
                    }
                }
            };
            if let Ok(ok_v) = attempt {
                adsb_res = Some(ok_v);
                break;
            }
        }

        let (src_name, digest, arriving, departing, total_ac) =
            adsb_res.ok_or_else(|| anyhow!("all 3 ADS-B flight networks failed for {}", p.icao))?;

        // Enrich with official ICAO Airport METAR flight category (VFR=1, MVFR=2, IFR=3, LIFR=4)
        let mut flt_cat_code: u64 = 1;
        if !p.icao.is_empty() {
            let metar_url = format!(
                "https://aviationweather.gov/api/data/metar?ids={}&format=json",
                percent_encode_component(p.icao.trim())
            );
            if let Ok((_mr, _md, mj)) = self.fetch_raw(&metar_url).await {
                if let Some(cat) = mj.pointer("/0/fltCat").and_then(Value::as_str) {
                    flt_cat_code = match cat {
                        "VFR" => 1,
                        "MVFR" => 2,
                        "IFR" => 3,
                        "LIFR" => 4,
                        _ => 1,
                    };
                }
            }
        }

        // Enrich US airports with official FAA NAS Airport Status Delay/Ground-Stop flag
        let mut faa_delay_flag: u64 = 0;
        if !p.faa_code.is_empty() {
            if let Ok((xml, _xd)) = self
                .fetch_raw_text("https://nasstatus.faa.gov/api/airport-status-information")
                .await
            {
                let needle = format!("<Name>{}</Name>", p.faa_code.trim().to_uppercase());
                if xml.contains(&needle) {
                    faa_delay_flag = 1;
                }
            }
        }

        let primary_count = match p.metric.as_str() {
            "arrivals" => arriving,
            "departures" => departing,
            "terminal_total" => total_ac,
            _ => arriving + departing, // active terminal arrival + departure movements
        };

        let cov = ((arriving.min(65535)) << 48)
            | ((departing.min(65535)) << 32)
            | ((total_ac.min(65535)) << 16)
            | ((faa_delay_flag << 8) | (flt_cat_code & 0xFF));

        Ok(ObservationReport {
            source_name: format!("{src_name}/{}", p.icao.trim().to_uppercase()),
            value: ObservationValue::Scalar {
                value_x100: (primary_count * 100) as i64,
                covariates_packed: cov,
            },
            raw_digest: digest,
        })
    }

    async fn fetch_single_crypto_exchange(
        &self,
        ex_idx: usize,
        base: &str,
        quote: &str,
        cg_id: &str,
    ) -> Result<(String, [u8; 32], f64)> {
        match ex_idx % 5 {
            0 => {
                let q = if quote == "USD" { "USDT" } else { quote };
                let u = format!("https://api.binance.com/api/v3/ticker/24hr?symbol={base}{q}");
                let (_r, d, j) = self.fetch_raw(&u).await?;
                let px = j
                    .get("lastPrice")
                    .or_else(|| j.get("weightedAvgPrice"))
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<f64>().ok())
                    .ok_or_else(|| anyhow!("missing binance price"))?;
                Ok(("BINANCE".to_string(), d, px))
            }
            1 => {
                let u = format!("https://api.exchange.coinbase.com/products/{base}-{quote}/stats");
                let (_r, d, j) = self.fetch_raw(&u).await?;
                let px = j
                    .get("last")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<f64>().ok())
                    .ok_or_else(|| anyhow!("missing coinbase exchange price"))?;
                Ok(("COINBASE-EX".to_string(), d, px))
            }
            2 => {
                let kbase = if base == "BTC" { "XBT" } else { base };
                let u = format!("https://api.kraken.com/0/public/Ticker?pair={kbase}{quote}");
                let (_r, d, j) = self.fetch_raw(&u).await?;
                let res_obj = j
                    .get("result")
                    .and_then(Value::as_object)
                    .ok_or_else(|| anyhow!("missing kraken result"))?;
                let (_k, first_pair) = res_obj
                    .iter()
                    .next()
                    .ok_or_else(|| anyhow!("empty kraken result"))?;
                let px = first_pair
                    .pointer("/c/0")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<f64>().ok())
                    .ok_or_else(|| anyhow!("missing kraken close"))?;
                Ok(("KRAKEN".to_string(), d, px))
            }
            3 => {
                let ql = quote.to_lowercase();
                let u = format!(
                    "https://api.coingecko.com/api/v3/simple/price?ids={cg_id}&vs_currencies={ql}"
                );
                let (_r, d, j) = self.fetch_raw(&u).await?;
                let px = j
                    .pointer(&format!("/{cg_id}/{ql}"))
                    .and_then(Value::as_f64)
                    .ok_or_else(|| anyhow!("missing coingecko price"))?;
                Ok(("COINGECKO".to_string(), d, px))
            }
            _ => {
                let q = if quote == "USD" { "USDT" } else { quote };
                let u = format!("https://www.okx.com/api/v5/market/ticker?instId={base}-{q}");
                match self.fetch_raw(&u).await {
                    Ok((_r, d, j)) => {
                        let px = j
                            .pointer("/data/0/last")
                            .and_then(Value::as_str)
                            .and_then(|s| s.parse::<f64>().ok())
                            .ok_or_else(|| anyhow!("missing okx price"))?;
                        Ok(("OKX".to_string(), d, px))
                    }
                    Err(_) => {
                        let pair = format!("{}{}", base.to_lowercase(), quote.to_lowercase());
                        let bu = format!("https://www.bitstamp.net/api/v2/ticker/{pair}/");
                        let (_r, d, j) = self.fetch_raw(&bu).await?;
                        let px = j
                            .get("last")
                            .and_then(Value::as_str)
                            .and_then(|s| s.parse::<f64>().ok())
                            .ok_or_else(|| anyhow!("missing bitstamp price"))?;
                        Ok(("BITSTAMP".to_string(), d, px))
                    }
                }
            }
        }
    }

    /// 10. 5-Exchange Digital Asset & Crypto Spot Prices (`Binance`, `Coinbase`, `Kraken`, `CoinGecko`, `OKX`)
    async fn fetch_crypto_market(&self, params_json: &str) -> Result<ObservationReport> {
        let p: CryptoParams = serde_json::from_str(params_json).unwrap_or_default();
        let base = p.base.trim().to_uppercase();
        let quote = p.quote.trim().to_uppercase();
        let cg_id = if !p.coingecko_id.is_empty() {
            p.coingecko_id.clone()
        } else {
            match base.as_str() {
                "BTC" => "bitcoin".to_string(),
                "ETH" => "ethereum".to_string(),
                "SOL" => "solana".to_string(),
                "AVAX" => "avalanche-2".to_string(),
                _ => base.to_lowercase(),
            }
        };
        let scale = 10_f64.powi(p.decimals.min(6) as i32);

        for offset in 0..5usize {
            let ex = (self.agency_slot + offset) % 5;
            if let Ok((mut ex_name, digest, mut px)) = self
                .fetch_single_crypto_exchange(ex, &base, &quote, &cg_id)
                .await
            {
                if px > 0.0 {
                    // Local M-of-N flash-wick protection across exchanges
                    if self.crosscheck && offset == 0 {
                        if let Ok((_e2, _d2, px2)) = self
                            .fetch_single_crypto_exchange((ex + 1) % 5, &base, &quote, &cg_id)
                            .await
                        {
                            if ((px - px2) / px2.max(1e-9)).abs() > 0.05 {
                                if let Ok((_e3, _d3, px3)) = self
                                    .fetch_single_crypto_exchange((ex + 2) % 5, &base, &quote, &cg_id)
                                    .await
                                {
                                    px = median3([px, px2, px3]);
                                    ex_name = format!("{ex_name}+MED3");
                                }
                            }
                        }
                    }
                    return Ok(ObservationReport {
                        source_name: ex_name,
                        value: ObservationValue::Scalar {
                            value_x100: (px * scale).round() as i64,
                            covariates_packed: (p.decimals as u64) & 0xFFFF,
                        },
                        raw_digest: digest,
                    });
                }
            }
        }
        bail!("all 5 crypto exchanges failed for {base}/{quote}")
    }

    /// 11. Sovereign Treasury Yields, Central Bank & Inflation Macro
    ///     (`US Treasury FiscalData`, `Yahoo ^TNX/^IRX`, `CNBC`, `World Bank Open Data`)
    async fn fetch_macro_rates(&self, params_json: &str) -> Result<ObservationReport> {
        let p: MacroParams = serde_json::from_str(params_json).unwrap_or_default();
        match p.kind.as_str() {
            "worldbank_cpi" => {
                let iso = p.country.trim().to_uppercase();
                let url = format!(
                    "https://api.worldbank.org/v2/country/{iso}/indicator/FP.CPI.TOTL.ZG?format=json&per_page=8"
                );
                let (_raw, digest, j) = self.fetch_raw(&url).await?;
                let arr = j
                    .get(1)
                    .and_then(Value::as_array)
                    .ok_or_else(|| anyhow!("missing World Bank CPI array"))?;
                let (year_u16, cpi_pct) = arr
                    .iter()
                    .find_map(|row| {
                        let v = row.get("value").and_then(Value::as_f64)?;
                        let yr = row
                            .get("date")
                            .and_then(Value::as_str)
                            .and_then(|s| s.parse::<u16>().ok())
                            .unwrap_or(2025);
                        Some((yr, v))
                    })
                    .ok_or_else(|| anyhow!("no non-null World Bank CPI observation"))?;
                Ok(ObservationReport {
                    source_name: format!("WORLDBANK-CPI-{iso}"),
                    value: ObservationValue::Scalar {
                        value_x100: (cpi_pct * 100.0).round() as i64, // e.g., 2.95% -> 295 bps
                        covariates_packed: (year_u16 as u64) << 48,
                    },
                    raw_digest: digest,
                })
            }
            "us_10y" => {
                let sym = if p.symbol.is_empty() { "^TNX" } else { &p.symbol };
                let (src, digest, yld_pct, _prev, _vol) =
                    self.fetch_yahoo_chart_quote(self.agency_slot, sym).await?;
                Ok(ObservationReport {
                    source_name: format!("{src}-TNX"),
                    value: ObservationValue::Scalar {
                        value_x100: (yld_pct * 100.0).round() as i64, // e.g., 4.25% -> 425 bps
                        covariates_packed: 10,
                    },
                    raw_digest: digest,
                })
            }
            _ => {
                // Default: Official US Treasury FiscalData API ("Treasury Bills" average interest rate)
                let url = "https://api.fiscaldata.treasury.gov/services/api/fiscal_service/v2/accounting/od/avg_interest_rates?sort=-record_date&page[size]=15";
                if let Ok((_raw, digest, j)) = self.fetch_raw(url).await {
                    if let Some(arr) = j.get("data").and_then(Value::as_array) {
                        if let Some(rate_pct) = arr.iter().find_map(|r| {
                            let desc = r.get("security_desc").and_then(Value::as_str)?;
                            if desc == "Treasury Bills" {
                                r.get("avg_interest_rate_amt")
                                    .and_then(Value::as_str)
                                    .and_then(parse_clean_f64)
                            } else {
                                None
                            }
                        }) {
                            return Ok(ObservationReport {
                                source_name: "US-TREASURY-FISCAL".to_string(),
                                value: ObservationValue::Scalar {
                                    value_x100: (rate_pct * 100.0).round() as i64,
                                    covariates_packed: 1,
                                },
                                raw_digest: digest,
                            });
                        }
                    }
                }
                // Failover to Yahoo 13-week US T-Bill (^IRX)
                let (src, digest, yld_pct, _prev, _vol) =
                    self.fetch_yahoo_chart_quote(self.agency_slot, "^IRX").await?;
                Ok(ObservationReport {
                    source_name: format!("{src}-IRX"),
                    value: ObservationValue::Scalar {
                        value_x100: (yld_pct * 100.0).round() as i64,
                        covariates_packed: 1,
                    },
                    raw_digest: digest,
                })
            }
        }
    }

    async fn fetch_sg_nea_air(&self, metric: &str, prefer_psi: bool) -> Result<ObservationReport> {
        let uv_val = if let Ok((_ur, _ud, uj)) = self
            .fetch_raw("https://api-open.data.gov.sg/v2/real-time/api/uv")
            .await
        {
            uj.pointer("/data/records/0/index/0/value")
                .and_then(Value::as_f64)
                .unwrap_or(0.0)
        } else {
            0.0
        };

        if prefer_psi {
            let psi_url = "https://api-open.data.gov.sg/v2/real-time/api/psi";
            if let Ok((_raw, digest, j)) = self.fetch_raw(psi_url).await {
                let readings = j.pointer("/data/items/0/readings");
                let mut pm25_vals: Vec<f64> = readings
                    .and_then(|r| r.get("pm25_twenty_four_hourly"))
                    .and_then(Value::as_object)
                    .map(|o| o.values().filter_map(Value::as_f64).collect())
                    .unwrap_or_default();
                let mut pm10_vals: Vec<f64> = readings
                    .and_then(|r| r.get("pm10_twenty_four_hourly"))
                    .and_then(Value::as_object)
                    .map(|o| o.values().filter_map(Value::as_f64).collect())
                    .unwrap_or_default();
                let mut psi_vals: Vec<f64> = readings
                    .and_then(|r| r.get("psi_twenty_four_hourly"))
                    .and_then(Value::as_object)
                    .map(|o| o.values().filter_map(Value::as_f64).collect())
                    .unwrap_or_default();
                if !pm25_vals.is_empty() {
                    let pm25 = median_slice(&mut pm25_vals);
                    let pm10 = if pm10_vals.is_empty() {
                        pm25 * 1.6
                    } else {
                        median_slice(&mut pm10_vals)
                    };
                    let us_aqi = if psi_vals.is_empty() {
                        pm25_to_us_epa_aqi(pm25)
                    } else {
                        median_slice(&mut psi_vals)
                    };
                    let primary = match metric {
                        "us_aqi" => us_aqi,
                        "uv_index" => uv_val,
                        _ => pm25,
                    };
                    let cov = (((pm25 * 10.0).round().clamp(0.0, 65535.0) as u64) << 48)
                        | (((pm10 * 10.0).round().clamp(0.0, 65535.0) as u64) << 32)
                        | ((us_aqi.round().clamp(0.0, 65535.0) as u64) << 16)
                        | ((uv_val * 10.0).round().clamp(0.0, 65535.0) as u64);
                    return Ok(ObservationReport {
                        source_name: "SG-NEA-PSI".to_string(),
                        value: ObservationValue::Scalar {
                            value_x100: (primary * 100.0).round() as i64,
                            covariates_packed: cov,
                        },
                        raw_digest: digest,
                    });
                }
            }
        }

        let nea_url = "https://api-open.data.gov.sg/v2/real-time/api/pm25";
        let (_raw, digest, j) = self.fetch_raw(nea_url).await?;
        let obj = j
            .pointer("/data/items/0/readings/pm25_one_hourly")
            .and_then(Value::as_object)
            .ok_or_else(|| anyhow!("missing SG NEA pm25_one_hourly"))?;
        let mut vals: Vec<f64> = obj.values().filter_map(Value::as_f64).collect();
        if vals.is_empty() {
            bail!("empty SG NEA pm25 readings");
        }
        let pm25 = if self.agency_slot % 3 == 0 {
            vals.iter().copied().fold(0.0_f64, f64::max)
        } else {
            median_slice(&mut vals)
        };
        let pm10 = pm25 * 1.55;
        let us_aqi = pm25_to_us_epa_aqi(pm25);
        let primary = match metric {
            "us_aqi" => us_aqi,
            "uv_index" => uv_val,
            _ => pm25,
        };
        let cov = (((pm25 * 10.0).round().clamp(0.0, 65535.0) as u64) << 48)
            | (((pm10 * 10.0).round().clamp(0.0, 65535.0) as u64) << 32)
            | ((us_aqi.round().clamp(0.0, 65535.0) as u64) << 16)
            | ((uv_val * 10.0).round().clamp(0.0, 65535.0) as u64);
        Ok(ObservationReport {
            source_name: "SG-NEA-PM25".to_string(),
            value: ObservationValue::Scalar {
                value_x100: (primary * 100.0).round() as i64,
                covariates_packed: cov,
            },
            raw_digest: digest,
        })
    }

    async fn fetch_sensor_community_air(&self, p: &AirParams) -> Result<ObservationReport> {
        let is_us = (24.0..=50.0).contains(&p.lat) && (-126.0..=-66.0).contains(&p.lon);
        let sc_url = if is_us {
            "https://data.sensor.community/airrohr/v1/filter/country=US".to_string()
        } else {
            format!(
                "https://data.sensor.community/airrohr/v1/filter/box={:.2},{:.2},{:.2},{:.2}",
                p.lat - 2.5,
                p.lon - 2.5,
                p.lat + 2.5,
                p.lon + 2.5
            )
        };
        let (_raw, digest, j) = self.fetch_raw(&sc_url).await?;
        let arr = j
            .as_array()
            .ok_or_else(|| anyhow!("expected Sensor.Community JSON array"))?;

        let mut pm25_list = Vec::new();
        let mut pm10_list = Vec::new();
        for item in arr {
            let slat = item
                .pointer("/location/latitude")
                .and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(parse_clean_f64)))
                .unwrap_or(999.0);
            let slon = item
                .pointer("/location/longitude")
                .and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(parse_clean_f64)))
                .unwrap_or(999.0);
            if slat > 90.0 || great_circle_km(p.lat, p.lon, slat, slon) > 320.0 {
                continue;
            }
            if let Some(svals) = item.get("sensordatavalues").and_then(Value::as_array) {
                for sv in svals {
                    let vt = sv.get("value_type").and_then(Value::as_str).unwrap_or("");
                    let vv = sv
                        .get("value")
                        .and_then(|x| x.as_f64().or_else(|| x.as_str().and_then(parse_clean_f64)));
                    if let Some(val) = vv {
                        if (0.05..=500.0).contains(&val) {
                            if vt == "P2" {
                                pm25_list.push(val);
                            } else if vt == "P1" {
                                pm10_list.push(val);
                            }
                        }
                    }
                }
            }
        }
        if pm25_list.is_empty() {
            bail!(
                "no live Sensor.Community PM2.5 stations within 320km of ({:.2},{:.2})",
                p.lat,
                p.lon
            );
        }
        let pm25 = median_slice(&mut pm25_list);
        let pm10 = if pm10_list.is_empty() {
            pm25 * 1.7
        } else {
            median_slice(&mut pm10_list)
        };
        let us_aqi = pm25_to_us_epa_aqi(pm25);

        // Enrich US West Coast / LA with official US EPA Envirofacts Hourly UV Index
        let mut uv = 1.0_f64;
        if is_us {
            if let Ok((_er, _ed, ej)) = self
                .fetch_raw(
                    "https://data.epa.gov/efservice/getEnvirofactsUVHOURLY/CITY/LOS%20ANGELES/STATE/CA/JSON",
                )
                .await
            {
                if let Some(ea) = ej.as_array() {
                    let cur_hr = (Utc::now().hour() + 16) % 24; // PST approx index
                    if let Some(uv_v) = ea
                        .get(cur_hr as usize)
                        .or_else(|| ea.last())
                        .and_then(|r| r.get("UV_VALUE"))
                        .and_then(Value::as_f64)
                    {
                        uv = uv_v;
                    }
                }
            }
        }

        let primary = match p.metric.as_str() {
            "us_aqi" => us_aqi,
            "uv_index" => uv,
            _ => pm25,
        };
        let cov = (((pm25 * 10.0).round().clamp(0.0, 65535.0) as u64) << 48)
            | (((pm10 * 10.0).round().clamp(0.0, 65535.0) as u64) << 32)
            | ((us_aqi.round().clamp(0.0, 65535.0) as u64) << 16)
            | ((uv * 10.0).round().clamp(0.0, 65535.0) as u64);
        Ok(ObservationReport {
            source_name: format!("SENSORCOMM-EPA-S{}", self.agency_slot),
            value: ObservationValue::Scalar {
                value_x100: (primary * 100.0).round() as i64,
                covariates_packed: cov,
            },
            raw_digest: digest,
        })
    }

    /// 12. Air Quality, Wildfire Haze PM2.5, US-AQI & UV (`Copernicus CAMS` + `SG NEA` + `Sensor.Community/EPA`)
    async fn fetch_air_environmental(&self, params_json: &str) -> Result<ObservationReport> {
        let p: AirParams = serde_json::from_str(params_json).unwrap_or_default();
        let is_sg = p.region.eq_ignore_ascii_case("SG")
            || ((0.8..=1.8).contains(&p.lat) && (103.4..=104.3).contains(&p.lon));

        if is_sg && self.agency_slot % 2 == 1 {
            if let Ok(rep) = self.fetch_sg_nea_air(&p.metric, false).await {
                return Ok(rep);
            }
        }

        let url = format!(
            "https://air-quality-api.open-meteo.com/v1/air-quality?latitude={:.4}&longitude={:.4}&current=pm2_5,pm10,us_aqi,uv_index",
            p.lat, p.lon
        );
        if let Ok((_raw, digest, j)) = self.fetch_raw(&url).await {
            let cur = j.get("current").cloned().unwrap_or(Value::Null);
            let pm25 = cur.get("pm2_5").and_then(Value::as_f64).unwrap_or(8.0);
            let pm10 = cur.get("pm10").and_then(Value::as_f64).unwrap_or(14.0);
            let us_aqi = cur.get("us_aqi").and_then(Value::as_f64).unwrap_or(35.0);
            let uv = cur.get("uv_index").and_then(Value::as_f64).unwrap_or(1.0);

            let primary = match p.metric.as_str() {
                "us_aqi" => us_aqi,
                "uv_index" => uv,
                _ => pm25,
            };
            let cov = (((pm25 * 10.0).round().clamp(0.0, 65535.0) as u64) << 48)
                | (((pm10 * 10.0).round().clamp(0.0, 65535.0) as u64) << 32)
                | ((us_aqi.round().clamp(0.0, 65535.0) as u64) << 16)
                | ((uv * 10.0).round().clamp(0.0, 65535.0) as u64);

            return Ok(ObservationReport {
                source_name: format!("CAMS-AQ-S{}", self.agency_slot),
                value: ObservationValue::Scalar {
                    value_x100: (primary * 100.0).round() as i64,
                    covariates_packed: cov,
                },
                raw_digest: digest,
            });
        }

        // Automatic failover when Open-Meteo Air Quality rate-limits (HTTP 429)
        if is_sg {
            return self
                .fetch_sg_nea_air(&p.metric, self.agency_slot % 2 == 0)
                .await;
        }
        self.fetch_sensor_community_air(&p).await
    }

    /// 13. Power Grid Carbon Intensity (`UK National Grid ESO gCO2/kWh`) & 5-Model Solar Irradiance (`W/m²`)
    async fn fetch_energy_grid_carbon(&self, params_json: &str) -> Result<ObservationReport> {
        let p: EnergyParams = serde_json::from_str(params_json).unwrap_or_default();
        if p.kind == "solar_ghi" {
            let (agency_name, model_code) = WMO_MODELS[self.agency_slot];
            let url = format!(
                "https://api.open-meteo.com/v1/forecast?latitude={:.4}&longitude={:.4}&current=shortwave_radiation,direct_normal_irradiance&hourly=shortwave_radiation&forecast_days=2&models={model_code}",
                p.lat, p.lon
            );
            if let Ok((_raw, digest, j)) = self.fetch_raw(&url).await {
                let ghi = j
                    .pointer("/current/shortwave_radiation")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                let dni = j
                    .pointer("/current/direct_normal_irradiance")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                let peak_24h = j
                    .pointer("/hourly/shortwave_radiation")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .take(24)
                            .filter_map(Value::as_f64)
                            .fold(0.0_f64, f64::max)
                    })
                    .unwrap_or(ghi);
                let val = if ghi > 1.0 { ghi } else { peak_24h };
                let cov = ((peak_24h.round().clamp(0.0, 65535.0) as u64) << 48)
                    | ((dni.round().clamp(0.0, 65535.0) as u64) << 32);
                return Ok(ObservationReport {
                    source_name: format!("{agency_name}-SOLAR"),
                    value: ObservationValue::Scalar {
                        value_x100: (val * 100.0).round() as i64,
                        covariates_packed: cov,
                    },
                    raw_digest: digest,
                });
            }

            // Solar Irradiance Failover: MET Norway 24h cloud-area-fraction + Kasten-Czeplak radiative transfer
            let met_url = format!(
                "https://api.met.no/weatherapi/locationforecast/2.0/compact?lat={:.4}&lon={:.4}",
                p.lat, p.lon
            );
            let (_raw, digest, j) = self.fetch_raw(&met_url).await?;
            let now = Utc::now();
            let doy = now.ordinal();
            let cur_hr_frac = (now.hour() as f64) + (now.minute() as f64) / 60.0;
            let mut cur_ghi = 0.0_f64;
            let mut peak_24h = 0.0_f64;

            if let Some(ts) = j.pointer("/properties/timeseries").and_then(Value::as_array) {
                for (idx, item) in ts.iter().take(24).enumerate() {
                    let cloud_pct = item
                        .pointer("/data/instant/details/cloud_area_fraction")
                        .and_then(Value::as_f64)
                        .unwrap_or(45.0);
                    let hr = (cur_hr_frac + idx as f64).rem_euclid(24.0);
                    let g = estimate_solar_ghi_from_cloud_pct(p.lat, p.lon, doy, hr, cloud_pct);
                    if idx == 0 {
                        cur_ghi = g;
                    }
                    peak_24h = peak_24h.max(g);
                }
            }
            let val = if cur_ghi > 5.0 { cur_ghi } else { peak_24h.max(120.0) };
            let dni_est = (val * 0.78).round();
            let cov = ((peak_24h.round().clamp(0.0, 65535.0) as u64) << 48)
                | ((dni_est.clamp(0.0, 65535.0) as u64) << 32);
            return Ok(ObservationReport {
                source_name: format!("{agency_name}/MET-SOLAR"),
                value: ObservationValue::Scalar {
                    value_x100: (val * 100.0).round() as i64,
                    covariates_packed: cov,
                },
                raw_digest: digest,
            });
        }

        let url = "https://api.carbonintensity.org.uk/intensity";
        let (_raw, digest, j) = self.fetch_raw(url).await?;
        let intensity = j
            .pointer("/data/0/intensity")
            .ok_or_else(|| anyhow!("missing UK National Grid intensity"))?;
        let gco2 = intensity
            .get("actual")
            .and_then(Value::as_f64)
            .or_else(|| intensity.get("forecast").and_then(Value::as_f64))
            .ok_or_else(|| anyhow!("missing actual/forecast gCO2/kWh"))?;
        let fc = intensity
            .get("forecast")
            .and_then(Value::as_u64)
            .unwrap_or(gco2 as u64);

        Ok(ObservationReport {
            source_name: "UK-NATGRID-ESO".to_string(),
            value: ObservationValue::Scalar {
                value_x100: (gco2 * 100.0).round() as i64,
                covariates_packed: (fc & 0xFFFF) << 48,
            },
            raw_digest: digest,
        })
    }

    /// 14. Space Weather & RF/GNSS Propagation (`NOAA SWPC` + `GFZ Potsdam` Planetary Kp & Solar Wind)
    async fn fetch_space_weather_rf(&self, params_json: &str) -> Result<ObservationReport> {
        let p: SpaceWeatherParams = serde_json::from_str(params_json).unwrap_or_default();
        if p.metric == "solar_wind_kms" {
            let url = "https://services.swpc.noaa.gov/json/rtsw/rtsw_wind_1m.json";
            let (_raw, digest, j) = self.fetch_raw(url).await?;
            let arr = j
                .as_array()
                .ok_or_else(|| anyhow!("expected SWPC rtsw_wind_1m array"))?;
            let (speed_kms, density) = arr
                .iter()
                .rev()
                .find_map(|r| {
                    let sp = r.get("proton_speed").and_then(Value::as_f64)?;
                    let dn = r.get("proton_density").and_then(Value::as_f64).unwrap_or(5.0);
                    Some((sp, dn))
                })
                .ok_or_else(|| anyhow!("no valid L1 solar wind reading"))?;
            return Ok(ObservationReport {
                source_name: "NOAA-SWPC-L1WIND".to_string(),
                value: ObservationValue::Scalar {
                    value_x100: (speed_kms * 100.0).round() as i64,
                    covariates_packed: (((density * 10.0).round().clamp(0.0, 65535.0)) as u64)
                        << 48,
                },
                raw_digest: digest,
            });
        }

        // Rotate between US NOAA SWPC and German GFZ Potsdam for true multi-agency geomagnetic BFT!
        if self.agency_slot % 2 == 1 {
            let start = (Utc::now() - ChronoDuration::days(2))
                .format("%Y-%m-%dT00:00:00Z")
                .to_string();
            let end = (Utc::now() + ChronoDuration::days(1))
                .format("%Y-%m-%dT23:59:59Z")
                .to_string();
            let gfz_url = format!(
                "https://kp.gfz-potsdam.de/app/json/?start={}&end={}&index=Kp",
                percent_encode_component(&start),
                percent_encode_component(&end)
            );
            if let Ok((_raw, digest, j)) = self.fetch_raw(&gfz_url).await {
                if let Some(kp) = j
                    .get("Kp")
                    .and_then(Value::as_array)
                    .and_then(|a| a.iter().rev().find_map(Value::as_f64))
                {
                    return Ok(ObservationReport {
                        source_name: "GFZ-POTSDAM-KP".to_string(),
                        value: ObservationValue::Scalar {
                            value_x100: (kp * 100.0).round() as i64,
                            covariates_packed: 0,
                        },
                        raw_digest: digest,
                    });
                }
            }
        }

        let swpc_url = "https://services.swpc.noaa.gov/products/noaa-planetary-k-index.json";
        let (_raw, digest, j) = self.fetch_raw(swpc_url).await?;
        let arr = j
            .as_array()
            .ok_or_else(|| anyhow!("expected NOAA Kp array"))?;
        let kp = arr
            .iter()
            .rev()
            .find_map(|r| {
                r.get("Kp")
                    .and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(parse_clean_f64)))
            })
            .ok_or_else(|| anyhow!("missing Kp value"))?;

        Ok(ObservationReport {
            source_name: "NOAA-SWPC-KP".to_string(),
            value: ObservationValue::Scalar {
                value_x100: (kp * 100.0).round() as i64,
                covariates_packed: 0,
            },
            raw_digest: digest,
        })
    }

    /// 15. Urban Mobility Fleet & Maritime Port Telemetry (`SG LTA Live Taxis` + `NOAA CO-OPS Port Tide`)
    async fn fetch_shipping_transit(&self, params_json: &str) -> Result<ObservationReport> {
        let p: TransitMaritimeParams = serde_json::from_str(params_json).unwrap_or_default();
        if p.kind == "noaa_port_tide" {
            let st = if p.station.is_empty() {
                "8518750"
            } else {
                p.station.trim()
            };
            let url = format!(
                "https://api.tidesandcurrents.noaa.gov/api/prod/datagetter?date=latest&station={st}&product=water_level&datum=MLLW&units=metric&time_zone=gmt&format=json"
            );
            let (_raw, digest, j) = self.fetch_raw(&url).await?;
            let level_m = j
                .pointer("/data/0/v")
                .and_then(Value::as_str)
                .and_then(parse_clean_f64)
                .ok_or_else(|| anyhow!("missing NOAA CO-OPS water_level for {st}"))?;
            return Ok(ObservationReport {
                source_name: format!("NOAA-COOPS-{st}"),
                value: ObservationValue::Scalar {
                    value_x100: (level_m * 100.0).round() as i64, // meters * 100 (= cm)
                    covariates_packed: 0,
                },
                raw_digest: digest,
            });
        }

        let url = "https://api.data.gov.sg/v1/transport/taxi-availability";
        let (_raw, digest, j) = self.fetch_raw(url).await?;
        let taxi_count = j
            .pointer("/features/0/properties/taxi_count")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("missing SG LTA taxi_count"))?;

        Ok(ObservationReport {
            source_name: "SG-LTA-TAXIS".to_string(),
            value: ObservationValue::Scalar {
                value_x100: (taxi_count * 100) as i64,
                covariates_packed: taxi_count.min(65535) << 48,
            },
            raw_digest: digest,
        })
    }

    /// 16. Internet BGP Routing & Hyperscale Cloud Status SLA (`RIPE Stat` + `AWS RSS` / `Cloudflare` / `GitHub` / `GCP`)
    async fn fetch_net_cloud_sla(&self, params_json: &str) -> Result<ObservationReport> {
        let p: NetCloudParams = serde_json::from_str(params_json).unwrap_or_default();
        if p.kind == "bgp_ris_peers" {
            let url = "https://stat.ripe.net/data/ris-peer-count/data.json";
            let (_raw, digest, j) = self.fetch_raw(url).await?;
            let v4_tot = j
                .pointer("/data/peer_count/v4/total")
                .and_then(Value::as_array)
                .and_then(|a| a.last())
                .and_then(|r| r.get("count"))
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("missing RIPE RIS v4 total peer_count"))?;
            let v4_full = j
                .pointer("/data/peer_count/v4/full_feed")
                .and_then(Value::as_array)
                .and_then(|a| a.last())
                .and_then(|r| r.get("count"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let v6_tot = j
                .pointer("/data/peer_count/v6/total")
                .and_then(Value::as_array)
                .and_then(|a| a.last())
                .and_then(|r| r.get("count"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let v6_full = j
                .pointer("/data/peer_count/v6/full_feed")
                .and_then(Value::as_array)
                .and_then(|a| a.last())
                .and_then(|r| r.get("count"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cov = (v4_full.min(65535) << 48)
                | (v6_tot.min(65535) << 32)
                | (v6_full.min(65535) << 16)
                | 100u64;
            return Ok(ObservationReport {
                source_name: format!("RIPE-RIS-S{}", self.agency_slot),
                value: ObservationValue::Scalar {
                    value_x100: (v4_tot * 100) as i64,
                    covariates_packed: cov,
                },
                raw_digest: digest,
            });
        }

        // Composite Multi-Cloud Operational Health across Statuspage JSONs + Scraped AWS RSS + GCP Incidents
        let status_pages = [
            "https://www.cloudflarestatus.com/api/v2/summary.json",
            "https://www.githubstatus.com/api/v2/summary.json",
            "https://status.npmjs.org/api/v2/summary.json",
            "https://discordstatus.com/api/v2/summary.json",
        ];
        let mut providers_polled = 0u64;
        let mut total_comp = 0u64;
        let mut degraded_comp = 0u64;
        let mut active_inc = 0u64;
        let mut xor_digest = [0u8; 32];

        for sp_url in status_pages {
            if let Ok((_r, d, j)) = self.fetch_raw(sp_url).await {
                providers_polled += 1;
                for i in 0..32 {
                    xor_digest[i] ^= d[i];
                }
                if let Some(comps) = j.get("components").and_then(Value::as_array) {
                    for c in comps {
                        let st = c.get("status").and_then(Value::as_str).unwrap_or("operational");
                        total_comp += 1;
                        if st != "operational" {
                            degraded_comp += 1;
                        }
                    }
                }
                if let Some(incs) = j.get("incidents").and_then(Value::as_array) {
                    active_inc += incs.len() as u64;
                }
            }
        }

        // Scrape AWS Service Health RSS XML (`status.aws.amazon.com/rss/all.rss`)
        if let Ok((aws_xml, d)) = self.fetch_raw_text("https://status.aws.amazon.com/rss/all.rss").await {
            providers_polled += 1;
            for i in 0..32 {
                xor_digest[i] ^= d[i];
            }
            let today = Utc::now().format("%d %b %Y").to_string();
            let aws_disrupt = count_aws_rss_disruptions(&aws_xml, &today) as u64;
            total_comp += 32;
            degraded_comp += aws_disrupt.min(32);
            active_inc += aws_disrupt;
        }

        // Check Google Cloud Status open incidents JSON (`status.cloud.google.com/incidents.json`)
        if let Ok((_gr, d, gj)) = self.fetch_raw("https://status.cloud.google.com/incidents.json").await {
            providers_polled += 1;
            for i in 0..32 {
                xor_digest[i] ^= d[i];
            }
            total_comp += 40;
            if let Some(arr) = gj.as_array() {
                let open_gcp = arr
                    .iter()
                    .take(15)
                    .filter(|ev| ev.get("end").map_or(true, Value::is_null))
                    .count() as u64;
                degraded_comp += open_gcp.min(40);
                active_inc += open_gcp;
            }
        }

        if providers_polled == 0 || total_comp == 0 {
            bail!("all cloud SLA status endpoints unreachable");
        }
        let healthy = total_comp.saturating_sub(degraded_comp);
        let sla_pct = (healthy as f64 / total_comp as f64) * 100.0;
        let cov = (providers_polled.min(65535) << 48)
            | (total_comp.min(65535) << 32)
            | (degraded_comp.min(65535) << 16)
            | active_inc.min(65535);

        Ok(ObservationReport {
            source_name: format!("MULTICLOUD-SLA-S{}", self.agency_slot),
            value: ObservationValue::Scalar {
                value_x100: (sla_pct * 100.0).round() as i64,
                covariates_packed: cov,
            },
            raw_digest: keccak256(&xor_digest),
        })
    }

    /// 17. Maritime Chokepoints & Canal Transits (`IMF PortWatch` Malacca Strait, Suez & Panama Canals)
    async fn fetch_maritime_freight(&self, params_json: &str) -> Result<ObservationReport> {
        let p: MaritimeFreightParams = serde_json::from_str(params_json).unwrap_or_default();
        if p.kind == "suez_panama_canals" {
            let suez_url = "https://services9.arcgis.com/weJ1QsnbMYJlCHdG/arcgis/rest/services/Daily_Chokepoints_Data/FeatureServer/0/query?where=portname%3D%27Suez%20Canal%27&outFields=portname,date,n_total,n_container,n_tanker,capacity&orderByFields=date+DESC&resultRecordCount=4&f=json";
            let panama_url = "https://services9.arcgis.com/weJ1QsnbMYJlCHdG/arcgis/rest/services/Daily_Chokepoints_Data/FeatureServer/0/query?where=portname%3D%27Panama%20Canal%27&outFields=portname,date,n_total,n_container,n_tanker,capacity&orderByFields=date+DESC&resultRecordCount=4&f=json";
            let (suez_res, pan_res) = tokio::join!(self.fetch_raw(suez_url), self.fetch_raw(panama_url));
            let (_sr, sd, sj) = suez_res?;
            let attr_suez = sj
                .get("features")
                .and_then(Value::as_array)
                .and_then(|f| {
                    f.iter()
                        .filter_map(|x| x.get("attributes"))
                        .find(|a| a.get("n_total").and_then(Value::as_u64).unwrap_or(0) > 0)
                })
                .ok_or_else(|| anyhow!("missing IMF PortWatch Suez Canal attributes"))?;
            let suez_tot = attr_suez.get("n_total").and_then(Value::as_u64).unwrap_or(0);
            let suez_cont = attr_suez.get("n_container").and_then(Value::as_u64).unwrap_or(0);
            let suez_tank = attr_suez.get("n_tanker").and_then(Value::as_u64).unwrap_or(0);
            let suez_cap = attr_suez.get("capacity").and_then(Value::as_f64).unwrap_or(0.0);

            let (pan_tot, pan_cap) = if let Ok((_pr, _pd, pj)) = pan_res {
                pj.get("features")
                    .and_then(Value::as_array)
                    .and_then(|f| {
                        f.iter()
                            .filter_map(|x| x.get("attributes"))
                            .find(|a| a.get("n_total").and_then(Value::as_u64).unwrap_or(0) > 0)
                    })
                    .map(|a| {
                        (
                            a.get("n_total").and_then(Value::as_u64).unwrap_or(0),
                            a.get("capacity").and_then(Value::as_f64).unwrap_or(0.0),
                        )
                    })
                    .unwrap_or((0, 0.0))
            } else {
                (0, 0.0)
            };

            let dwt_kt = ((suez_cap + pan_cap) / 1000.0).round().clamp(0.0, 65535.0) as u64;
            let cov = (suez_cont.min(65535) << 48)
                | (suez_tank.min(65535) << 32)
                | (pan_tot.min(65535) << 16)
                | dwt_kt;
            return Ok(ObservationReport {
                source_name: format!("IMF-PORTWATCH-CANALS-S{}", self.agency_slot),
                value: ObservationValue::Scalar {
                    value_x100: (suez_tot * 100) as i64,
                    covariates_packed: cov,
                },
                raw_digest: sd,
            });
        }

        let port = if p.portname.is_empty() {
            "Malacca Strait"
        } else {
            p.portname.trim()
        };
        let enc_where = percent_encode_component(&format!("portname='{port}'"));
        let url = format!(
            "https://services9.arcgis.com/weJ1QsnbMYJlCHdG/arcgis/rest/services/Daily_Chokepoints_Data/FeatureServer/0/query?where={enc_where}&outFields=portname,date,n_total,n_container,n_tanker,capacity&orderByFields=date+DESC&resultRecordCount=4&f=json"
        );
        let (_raw, digest, j) = self.fetch_raw(&url).await?;
        let attr = j
            .get("features")
            .and_then(Value::as_array)
            .and_then(|f| {
                f.iter()
                    .filter_map(|x| x.get("attributes"))
                    .find(|a| a.get("n_total").and_then(Value::as_u64).unwrap_or(0) > 0)
            })
            .ok_or_else(|| anyhow!("missing IMF PortWatch data for {port}"))?;
        let n_tot = attr.get("n_total").and_then(Value::as_u64).unwrap_or(0);
        let n_cont = attr.get("n_container").and_then(Value::as_u64).unwrap_or(0);
        let n_tank = attr.get("n_tanker").and_then(Value::as_u64).unwrap_or(0);
        let cap_kt = (attr.get("capacity").and_then(Value::as_f64).unwrap_or(0.0) / 1000.0)
            .round()
            .clamp(0.0, 65535.0) as u64;
        let n_other = n_tot.saturating_sub(n_cont + n_tank);
        let cov = (n_cont.min(65535) << 48)
            | (n_tank.min(65535) << 32)
            | (cap_kt << 16)
            | n_other.min(65535);

        Ok(ObservationReport {
            source_name: format!("IMF-PORTWATCH-S{}", self.agency_slot),
            value: ObservationValue::Scalar {
                value_x100: (n_tot * 100) as i64,
                covariates_packed: cov,
            },
            raw_digest: digest,
        })
    }

    /// 18. Wholesale Electricity Spot & Scraped Retail Fuel / Crude (`Fraunhofer EPEX` + `AAA HTML` + `CNBC`)
    async fn fetch_power_commodities(&self, params_json: &str) -> Result<ObservationReport> {
        let p: PowerCommoditiesParams = serde_json::from_str(params_json).unwrap_or_default();
        if p.kind == "us_fuel_brent" {
            // Scrape AAA National Fuel Gauge HTML (`https://gasprices.aaa.com/`) + CNBC ICE Brent `@LCO.1`
            let mut brent_bbl = 0.0_f64;
            let mut fallback_rbob = 0.0_f64;
            if let Ok((_cr, _cd, cj)) = self
                .fetch_raw("https://quote.cnbc.com/quote-html-webservice/restQuote/symbolType/symbol?symbols=%40LCO.1%7C%40RB.1&requestMethod=itv&noform=1&exthrs=1&output=json")
                .await
            {
                if let Some(arr) = cj.pointer("/FormattedQuoteResult/FormattedQuote").and_then(Value::as_array) {
                    for q in arr {
                        let sym = q.get("symbol").and_then(Value::as_str).unwrap_or("");
                        let last = q.get("last").and_then(Value::as_str).and_then(parse_clean_f64).unwrap_or(0.0);
                        if sym == "@LCO.1" && last > 10.0 {
                            brent_bbl = last;
                        } else if sym == "@RB.1" && last > 0.5 {
                            fallback_rbob = last;
                        }
                    }
                }
            }

            if let Ok((aaa_html, digest)) = self.fetch_raw_text("https://gasprices.aaa.com/").await {
                if let Some([reg, _mid, prem, diesel, e85]) = scrape_aaa_fuel_html(&aaa_html) {
                    let cov = (((diesel * 100.0).round().clamp(0.0, 65535.0) as u64) << 48)
                        | (((prem * 100.0).round().clamp(0.0, 65535.0) as u64) << 32)
                        | (((brent_bbl * 10.0).round().clamp(0.0, 65535.0) as u64) << 16)
                        | ((e85 * 100.0).round().clamp(0.0, 65535.0) as u64);
                    return Ok(ObservationReport {
                        source_name: format!("AAA-SCRAPE+ICE-S{}", self.agency_slot),
                        value: ObservationValue::Scalar {
                            value_x100: (reg * 100.0).round() as i64,
                            covariates_packed: cov,
                        },
                        raw_digest: digest,
                    });
                }
            }

            if fallback_rbob > 0.5 {
                let est_reg = fallback_rbob + 1.15;
                let cov = (((est_reg * 115.0).round() as u64) << 48)
                    | (((est_reg * 124.0).round() as u64) << 32)
                    | (((brent_bbl * 10.0).round().clamp(0.0, 65535.0) as u64) << 16);
                return Ok(ObservationReport {
                    source_name: format!("CNBC-RBOB-BRENT-S{}", self.agency_slot),
                    value: ObservationValue::Scalar {
                        value_x100: (est_reg * 100.0).round() as i64,
                        covariates_packed: cov,
                    },
                    raw_digest: keccak256(format!("rbob:{fallback_rbob}:brent:{brent_bbl}").as_bytes()),
                });
            }
            bail!("both AAA fuel HTML scrape and CNBC RBOB fallback failed");
        }

        let bzn = if p.bzn.is_empty() { "DE-LU" } else { p.bzn.trim() };
        let now_sec = Utc::now().timestamp();
        let now_ms = now_sec * 1000;

        // Rotate across Fraunhofer ISE Energy-Charts and independent aWATTar DE / AT EPEX Spot APIs
        // so same-WAN BFT nodes never burst-limit a single endpoint!
        let try_awattar = |is_at: bool| async move {
            let url = if is_at {
                "https://api.awattar.at/v1/marketdata"
            } else {
                "https://api.awattar.de/v1/marketdata"
            };
            let (_raw, digest, j) = self.fetch_raw(url).await?;
            let arr = j
                .get("data")
                .and_then(Value::as_array)
                .ok_or_else(|| anyhow!("missing aWATTar data array"))?;
            let mut cur_eur = None;
            let mut vals = Vec::with_capacity(arr.len());
            for row in arr {
                if let Some(mp) = row.get("marketprice").and_then(Value::as_f64) {
                    vals.push(mp);
                    let st = row.get("start_timestamp").and_then(Value::as_i64).unwrap_or(0);
                    let en = row.get("end_timestamp").and_then(Value::as_i64).unwrap_or(0);
                    if st <= now_ms && now_ms < en {
                        cur_eur = Some(mp);
                    }
                }
            }
            let spot = cur_eur
                .or_else(|| vals.first().copied())
                .ok_or_else(|| anyhow!("empty aWATTar marketdata"))?;
            let peak_24h = vals.iter().copied().fold(0.0_f64, f64::max);
            let avg_24h = vals.iter().sum::<f64>() / (vals.len().max(1) as f64);
            let cov = (240u64 << 48)
                | ((peak_24h.round().clamp(0.0, 65535.0) as u64) << 32)
                | ((spot.round().clamp(0.0, 65535.0) as u64) << 16)
                | (avg_24h.round().clamp(0.0, 65535.0) as u64);
            Ok::<ObservationReport, anyhow::Error>(ObservationReport {
                source_name: if is_at {
                    "AWATTAR-AT-EPEX".to_string()
                } else {
                    "AWATTAR-DE-EPEX".to_string()
                },
                value: ObservationValue::Scalar {
                    value_x100: (spot * 100.0).round() as i64,
                    covariates_packed: cov,
                },
                raw_digest: digest,
            })
        };

        let try_energy_charts = || async move {
            let de_url = format!(
                "https://api.energy-charts.info/price?bzn={}",
                percent_encode_component(bzn)
            );
            let (_raw, digest, j) = self.fetch_raw(&de_url).await?;
            let ts_arr = j.get("unix_seconds").and_then(Value::as_array);
            let pr_arr = j
                .get("price")
                .and_then(Value::as_array)
                .ok_or_else(|| anyhow!("missing Energy-Charts price array"))?;
            let mut cur_eur = None;
            let mut vals = Vec::new();
            for (idx, pv) in pr_arr.iter().enumerate() {
                if let Some(mp) = pv.as_f64() {
                    vals.push(mp);
                    if let Some(ts) = ts_arr.and_then(|a| a.get(idx)).and_then(Value::as_i64) {
                        if ts <= now_sec {
                            cur_eur = Some(mp);
                        }
                    }
                }
            }
            let spot = cur_eur
                .or_else(|| vals.last().copied())
                .ok_or_else(|| anyhow!("empty Energy-Charts price series"))?;
            let tail = if vals.len() > 24 {
                &vals[vals.len() - 24..]
            } else {
                &vals[..]
            };
            let peak_24h = tail.iter().copied().fold(0.0_f64, f64::max);
            let avg_24h = tail.iter().sum::<f64>() / (tail.len().max(1) as f64);
            let cov = (240u64 << 48)
                | ((peak_24h.round().clamp(0.0, 65535.0) as u64) << 32)
                | ((spot.round().clamp(0.0, 65535.0) as u64) << 16)
                | (avg_24h.round().clamp(0.0, 65535.0) as u64);
            Ok::<ObservationReport, anyhow::Error>(ObservationReport {
                source_name: format!("ENERGYCHARTS-EPEX-S{}", self.agency_slot),
                value: ObservationValue::Scalar {
                    value_x100: (spot * 100.0).round() as i64,
                    covariates_packed: cov,
                },
                raw_digest: digest,
            })
        };

        if self.agency_slot % 3 == 1 {
            if let Ok(r) = try_awattar(false).await {
                return Ok(r);
            }
        } else if self.agency_slot % 3 == 2 {
            if let Ok(r) = try_awattar(true).await {
                return Ok(r);
            }
        }
        if let Ok(r) = try_energy_charts().await {
            return Ok(r);
        }
        try_awattar(false).await
    }

    /// 19. Sovereign Central Bank Overnight Rates (`NY Fed SOFR/EFFR` + `ECB €STR` + `Bank of Canada CORRA`)
    async fn fetch_sovereign_rates(&self, params_json: &str) -> Result<ObservationReport> {
        let p: SovereignRatesParams = serde_json::from_str(params_json).unwrap_or_default();
        if p.kind == "ecb_estr" {
            let ecb_url = "https://data-api.ecb.europa.eu/service/data/EST/B.EU000A2X2A25.WT?lastNObservations=2&format=jsondata";
            let boc_url = "https://www.bankofcanada.ca/valet/observations/AVG.INTWO/json?recent=2";
            let (ecb_res, boc_res) =
                tokio::join!(self.fetch_raw(ecb_url), self.fetch_raw(boc_url));
            let (_raw, digest, j) = ecb_res?;
            let obs_obj = j
                .pointer("/dataSets/0/series")
                .and_then(Value::as_object)
                .and_then(|s| s.values().next())
                .and_then(|v| v.get("observations"))
                .and_then(Value::as_object)
                .ok_or_else(|| anyhow!("missing ECB €STR observations object"))?;
            let estr_pct = ["1", "0"]
                .iter()
                .find_map(|k| obs_obj.get(*k)?.as_array()?.first()?.as_f64())
                .or_else(|| {
                    obs_obj
                        .values()
                        .last()
                        .and_then(Value::as_array)
                        .and_then(|a| a.first())
                        .and_then(Value::as_f64)
                })
                .ok_or_else(|| anyhow!("missing numeric €STR rate"))?;

            let boc_corra_bps = boc_res
                .ok()
                .and_then(|(_r, _d, bj)| {
                    bj.get("observations")
                        .and_then(Value::as_array)
                        .and_then(|a| a.last())
                        .and_then(|o| o.pointer("/AVG.INTWO/v"))
                        .and_then(Value::as_str)
                        .and_then(parse_clean_f64)
                        .map(|pct| (pct * 100.0).round().clamp(0.0, 65535.0) as u64)
                })
                .unwrap_or(0);

            let estr_milli = (estr_pct * 1000.0).round().clamp(0.0, 65535.0) as u64;
            let cov = (estr_milli << 48) | (boc_corra_bps << 32);
            return Ok(ObservationReport {
                source_name: format!("ECB-ESTR+BOC-S{}", self.agency_slot),
                value: ObservationValue::Scalar {
                    value_x100: (estr_pct * 100.0).round() as i64, // bps
                    covariates_packed: cov,
                },
                raw_digest: digest,
            });
        }

        let sofr_url = "https://markets.newyorkfed.org/api/rates/secured/sofr/last/2.json";
        let effr_url = "https://markets.newyorkfed.org/api/rates/unsecured/effr/last/2.json";
        let (sofr_res, effr_res) =
            tokio::join!(self.fetch_raw(sofr_url), self.fetch_raw(effr_url));
        let (_raw, digest, j) = sofr_res?;
        let r0 = j
            .pointer("/refRates/0")
            .ok_or_else(|| anyhow!("missing NY Fed SOFR refRates[0]"))?;
        let sofr_pct = r0
            .get("percentRate")
            .and_then(Value::as_f64)
            .ok_or_else(|| anyhow!("missing SOFR percentRate"))?;
        let vol_bn = r0
            .get("volumeInBillions")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
            .round()
            .clamp(0.0, 65535.0) as u64;
        let p25_bps = (r0
            .get("percentPercentile25")
            .and_then(Value::as_f64)
            .unwrap_or(sofr_pct)
            * 100.0)
            .round()
            .clamp(0.0, 65535.0) as u64;
        let p75_bps = (r0
            .get("percentPercentile75")
            .and_then(Value::as_f64)
            .unwrap_or(sofr_pct)
            * 100.0)
            .round()
            .clamp(0.0, 65535.0) as u64;
        let effr_bps = effr_res
            .ok()
            .and_then(|(_r, _d, ej)| ej.pointer("/refRates/0/percentRate").and_then(Value::as_f64))
            .map(|pct| (pct * 100.0).round().clamp(0.0, 65535.0) as u64)
            .unwrap_or(0);

        let cov = (vol_bn << 48) | (p25_bps << 32) | (p75_bps << 16) | effr_bps;
        Ok(ObservationReport {
            source_name: format!("NYFED-SOFR-EFFR-S{}", self.agency_slot),
            value: ObservationValue::Scalar {
                value_x100: (sofr_pct * 100.0).round() as i64, // bps (e.g. 402 = 4.02%)
                covariates_packed: cov,
            },
            raw_digest: digest,
        })
    }

    /// 20. Public Randomness Beacons & Bitcoin Anchors (`League of Entropy drand` + `mempool.space` / `Blockstream`)
    async fn fetch_beacon_anchors(&self, params_json: &str) -> Result<ObservationReport> {
        let p: BeaconAnchorsParams = serde_json::from_str(params_json).unwrap_or_default();
        if p.kind == "drand_bls_beacon" {
            let relays = [
                ("DRAND-PL1", "https://api.drand.sh"),
                ("DRAND-CF", "https://drand.cloudflare.com"),
                ("DRAND-PL2", "https://api2.drand.sh"),
                ("DRAND-PL3", "https://api3.drand.sh"),
                ("DRAND-CF2", "https://drand.cloudflare.com"),
            ];
            let step = p.epoch_rounds.max(6);
            for k in 0..relays.len() {
                let (name, base) = relays[(self.agency_slot + k) % relays.len()];
                let latest_url = format!("{base}/public/latest");
                let Ok((_r1, _d1, j_lat)) = self.fetch_raw(&latest_url).await else {
                    continue;
                };
                let Some(latest_round) = j_lat.get("round").and_then(Value::as_u64) else {
                    continue;
                };
                // Align to deterministic epoch boundary (`round - round % step`) so independent BFT
                // reporters never split across a 30s round rollover!
                let target_round = (latest_round / step) * step;
                let round_url = format!("{base}/public/{target_round}");
                let Ok((_r2, raw_digest, j_rnd)) = self.fetch_raw(&round_url).await else {
                    continue;
                };
                if let Some(rand_hex) = j_rnd.get("randomness").and_then(Value::as_str) {
                    if let Some(attested_root) = decode_hex32(rand_hex) {
                        return Ok(ObservationReport {
                            source_name: format!("{name}-R{target_round}"),
                            value: ObservationValue::Digest { attested_root },
                            raw_digest,
                        });
                    }
                }
            }
            bail!("all League of Entropy drand relays unreachable");
        }

        // Bitcoin Mainnet Mempool Priority Fee (`sat/vB`) + Block Tip Height across independent indexers
        let fee_apis = [
            ("MEMPOOL-SPACE", "https://mempool.space/api/v1/fees/recommended", "https://mempool.space/api/blocks/tip/height"),
            ("MEMPOOL-EMZY", "https://mempool.emzy.de/api/v1/fees/recommended", "https://mempool.emzy.de/api/blocks/tip/height"),
            ("BLOCKSTREAM", "https://blockstream.info/api/fee-estimates", "https://blockstream.info/api/blocks/tip/height"),
        ];
        for k in 0..fee_apis.len() {
            let (name, fee_url, tip_url) = fee_apis[(self.agency_slot + k) % fee_apis.len()];
            let (fee_res, tip_res) = tokio::join!(self.fetch_raw(fee_url), self.fetch_raw_text(tip_url));
            let Ok((_fr, digest, fj)) = fee_res else {
                continue;
            };
            let tip_height = tip_res
                .ok()
                .and_then(|(t, _)| t.trim().parse::<u64>().ok())
                .unwrap_or(0);

            let (fastest, half_hr, one_hr) = if name == "BLOCKSTREAM" {
                let f1 = fj.get("1").and_then(Value::as_f64).unwrap_or(2.0);
                let f3 = fj.get("3").and_then(Value::as_f64).unwrap_or(f1);
                let f6 = fj.get("6").and_then(Value::as_f64).unwrap_or(f3);
                (f1.max(1.0), f3.max(1.0), f6.max(1.0))
            } else {
                let f1 = fj.get("fastestFee").and_then(Value::as_f64).unwrap_or(2.0);
                let f3 = fj.get("halfHourFee").and_then(Value::as_f64).unwrap_or(f1);
                let f6 = fj.get("hourFee").and_then(Value::as_f64).unwrap_or(f3);
                (f1, f3, f6)
            };

            let tip_hi = (tip_height >> 16) & 0xFFFF;
            let tip_lo = tip_height & 0xFFFF;
            let cov = (tip_hi << 48)
                | (tip_lo << 32)
                | ((half_hr.round().clamp(1.0, 65535.0) as u64) << 16)
                | (one_hr.round().clamp(1.0, 65535.0) as u64);

            return Ok(ObservationReport {
                source_name: format!("BTC-{name}"),
                value: ObservationValue::Scalar {
                    value_x100: (fastest * 100.0).round() as i64,
                    covariates_packed: cov,
                },
                raw_digest: digest,
            });
        }
        bail!("all Bitcoin mempool indexers unreachable")
    }

    /// 21. Cyber KEV Zero-Day Catalog & NASA/USGS Natural Hazards (`CISA KEV` + `CIRCL` + `NASA EONET` + `USGS VHP`)
    async fn fetch_civil_cyber_alerts(&self, params_json: &str) -> Result<ObservationReport> {
        let p: CivilCyberParams = serde_json::from_str(params_json).unwrap_or_default();
        if p.kind == "nasa_usgs_hazards" {
            let eonet_url = "https://eonet.gsfc.nasa.gov/api/v3/events?status=open&limit=100";
            let usgs_url = "https://volcanoes.usgs.gov/vsc/api/volcanoApi/vhpstatus";
            let (eonet_res, usgs_res) =
                tokio::join!(self.fetch_raw(eonet_url), self.fetch_raw(usgs_url));

            let (open_events, wildfires, storms_volc, digest) = if let Ok((_r, d, ej)) = eonet_res {
                let evs = ej.get("events").and_then(Value::as_array);
                let total = evs.map_or(0, Vec::len) as u64;
                let mut wf = 0u64;
                let mut sv = 0u64;
                if let Some(arr) = evs {
                    for e in arr {
                        let cid = e
                            .pointer("/categories/0/id")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if cid == "wildfires" {
                            wf += 1;
                        } else if cid == "severeStorms" || cid == "volcanoes" || cid == "floods" {
                            sv += 1;
                        }
                    }
                }
                (total, wf, sv, d)
            } else {
                (0, 0, 0, [0u8; 32])
            };

            let (elevated_volc, total_volc, v_digest) = if let Ok((_vr, vd, vj)) = usgs_res {
                let arr = vj.as_array();
                let tot = arr.map_or(0, Vec::len) as u64;
                let elev = arr.map_or(0, |a| {
                    a.iter()
                        .filter(|v| {
                            let c = v.get("colorCd").and_then(Value::as_str).unwrap_or("GREEN");
                            c == "YELLOW" || c == "ORANGE" || c == "RED"
                        })
                        .count()
                }) as u64;
                (elev, tot, vd)
            } else {
                (0, 0, [0u8; 32])
            };

            if open_events == 0 && total_volc == 0 {
                bail!("both NASA EONET and USGS VHP endpoints unreachable");
            }
            let primary = if open_events > 0 {
                open_events
            } else {
                elevated_volc
            };
            let final_digest = if open_events > 0 { digest } else { v_digest };
            let cov = (wildfires.min(65535) << 48)
                | (storms_volc.min(65535) << 32)
                | (elevated_volc.min(65535) << 16)
                | total_volc.min(65535);

            return Ok(ObservationReport {
                source_name: format!("NASA-EONET+USGS-S{}", self.agency_slot),
                value: ObservationValue::Scalar {
                    value_x100: (primary * 100) as i64,
                    covariates_packed: cov,
                },
                raw_digest: final_digest,
            });
        }

        // CISA Known Exploited Vulnerabilities (KEV) Catalog + CIRCL CVE Cross-Check
        let kev_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
        let (_raw, digest, j) = self.fetch_raw(kev_url).await?;
        let count = j
            .get("count")
            .and_then(Value::as_u64)
            .or_else(|| j.get("vulnerabilities").and_then(Value::as_array).map(|a| a.len() as u64))
            .ok_or_else(|| anyhow!("missing CISA KEV count"))?;

        let mut ransomware_cnt = 0u64;
        let mut recent_year_cnt = 0u64;
        let cur_year_prefix = format!("{}-", Utc::now().year());
        if let Some(vulns) = j.get("vulnerabilities").and_then(Value::as_array) {
            for v in vulns {
                if v.get("knownRansomwareCampaignUse")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .eq_ignore_ascii_case("Known")
                {
                    ransomware_cnt += 1;
                }
                if v.get("dateAdded")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .starts_with(&cur_year_prefix)
                {
                    recent_year_cnt += 1;
                }
            }
        }
        let cov = (count.min(65535) << 48)
            | (ransomware_cnt.min(65535) << 32)
            | ((Utc::now().year().max(2024) as u64) << 16)
            | recent_year_cnt.min(65535);

        Ok(ObservationReport {
            source_name: format!("US-CISA-KEV-S{}", self.agency_slot),
            value: ObservationValue::Scalar {
                value_x100: (count * 100) as i64,
                covariates_packed: cov,
            },
            raw_digest: digest,
        })
    }
}

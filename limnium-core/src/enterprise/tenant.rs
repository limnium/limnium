//! MSP multi-tenant control plane: tenant lifecycle (onboard, suspend,
//! offboard, export, legal hold, delete), per-tenant quotas, storage /
//! egress / request metering, billing reports, and white-label portal
//! branding (#303).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

use super::{admin_dir, load_json_or, normalize_path_prefix, save_json, validate_id, TENANTS_FILE};

/// One gibibyte used for billing arithmetic.
pub const GIB: u64 = 1024 * 1024 * 1024;
/// Default storage rate: 10 cents per GiB-month.
pub const DEFAULT_STORAGE_CENTS_PER_GB_MONTH: u64 = 10;
/// Default egress rate: 2 cents per GiB.
pub const DEFAULT_EGRESS_CENTS_PER_GB: u64 = 2;
/// Default request rate: 1 cent per 1,000 requests.
pub const DEFAULT_REQUESTS_CENTS_PER_1000: u64 = 1;
/// Default white-label accent colour.
pub const DEFAULT_ACCENT_COLOR: &str = "#1f6feb";

/// Tenant lifecycle status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TenantStatus {
    #[default]
    Active,
    Suspended,
    Offboarded,
}

impl TenantStatus {
    /// Parse a status name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "active" => Some(Self::Active),
            "suspended" => Some(Self::Suspended),
            "offboarded" => Some(Self::Offboarded),
            _ => None,
        }
    }

    /// Stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Offboarded => "offboarded",
        }
    }
}

/// Per-tenant quotas (`None` = unlimited).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TenantQuota {
    pub max_storage_bytes: Option<u64>,
    pub max_egress_bytes_month: Option<u64>,
    pub max_requests_day: Option<u64>,
}

/// Billing rates and included allowances (integer cents, deterministic
/// ceiling arithmetic — never floating point).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BillingConfig {
    pub currency: String,
    pub storage_cents_per_gb_month: u64,
    pub egress_cents_per_gb: u64,
    pub requests_cents_per_1000: u64,
    pub included_storage_bytes: u64,
    pub included_egress_bytes: u64,
    pub included_requests: u64,
}

impl Default for BillingConfig {
    fn default() -> Self {
        Self {
            currency: "USD".to_string(),
            storage_cents_per_gb_month: DEFAULT_STORAGE_CENTS_PER_GB_MONTH,
            egress_cents_per_gb: DEFAULT_EGRESS_CENTS_PER_GB,
            requests_cents_per_1000: DEFAULT_REQUESTS_CENTS_PER_1000,
            included_storage_bytes: 0,
            included_egress_bytes: 0,
            included_requests: 0,
        }
    }
}

/// White-label portal branding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Branding {
    pub display_name: String,
    pub accent_color: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footer: Option<String>,
}

impl Default for Branding {
    fn default() -> Self {
        Self {
            display_name: String::new(),
            accent_color: DEFAULT_ACCENT_COLOR.to_string(),
            logo_url: None,
            support_email: None,
            custom_domain: None,
            footer: None,
        }
    }
}

/// A managed tenant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tenant {
    pub id: String,
    pub name: String,
    pub slug: String,
    #[serde(default)]
    pub status: TenantStatus,
    /// Vault directory relative to the control-plane root
    /// (`tenants/<id>/vault`).
    pub vault_path: String,
    pub created_ms: u64,
    pub updated_ms: u64,
    #[serde(default)]
    pub quotas: TenantQuota,
    #[serde(default)]
    pub billing: BillingConfig,
    #[serde(default)]
    pub branding: Branding,
    #[serde(default)]
    pub legal_hold: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offboarded_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

/// Input for creating a tenant.
#[derive(Clone, Debug, Default)]
pub struct NewTenant {
    pub id: String,
    pub name: String,
    pub slug: Option<String>,
    pub quotas: TenantQuota,
    pub billing: BillingConfig,
    pub branding: Branding,
    pub metadata: BTreeMap<String, String>,
}

/// Persisted tenant registry (`<vault>/admin/tenants.json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TenantStore {
    pub version: u32,
    pub tenants: BTreeMap<String, Tenant>,
}

impl TenantStore {
    /// Load the registry.
    ///
    /// # Errors
    ///
    /// Propagates I/O and JSON errors.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = admin_dir(vault_dir).join(TENANTS_FILE);
        let mut store: Self = load_json_or(&path, Self::default())?;
        store.version = 1;
        Ok(store)
    }

    /// Persist the registry.
    ///
    /// # Errors
    ///
    /// Propagates I/O and JSON errors.
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        let path = admin_dir(vault_dir).join(TENANTS_FILE);
        save_json(&path, self)
    }
}

/// Vault directory for a tenant under the control-plane root.
#[must_use]
pub fn tenant_vault_dir(vault_dir: &Path, tenant_id: &str) -> PathBuf {
    vault_dir.join("tenants").join(tenant_id).join("vault")
}

fn validate_branding(branding: &Branding) -> Result<()> {
    let color = branding.accent_color.trim();
    let valid_color = color.len() == 7
        && color.starts_with('#')
        && color[1..].chars().all(|c| c.is_ascii_hexdigit());
    if !valid_color {
        return Err(VaultError::InvalidInput(format!(
            "accent_color must be `#RRGGBB`, got `{}`",
            branding.accent_color
        )));
    }
    Ok(())
}

/// Onboard a new tenant: record it and create its vault directory.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for invalid ids/slugs or a
/// duplicate tenant, or propagates vault creation errors.
pub fn add_tenant(vault_dir: &Path, input: NewTenant, now_ms: u64) -> Result<Tenant> {
    validate_id("tenant id", &input.id)?;
    if input.id == super::DEFAULT_TENANT {
        return Err(VaultError::InvalidInput(
            "tenant id `default` is reserved".to_string(),
        ));
    }
    if input.name.trim().is_empty() {
        return Err(VaultError::InvalidInput(
            "tenant name must not be empty".to_string(),
        ));
    }
    let slug = match input.slug.as_deref() {
        Some(slug) if !slug.trim().is_empty() => {
            validate_id("tenant slug", slug)?;
            slug.to_string()
        }
        _ => input.id.clone(),
    };
    validate_branding(&input.branding)?;
    let mut store = TenantStore::load(vault_dir)?;
    if store.tenants.contains_key(&input.id) {
        return Err(VaultError::InvalidInput(format!(
            "tenant `{}` already exists",
            input.id
        )));
    }
    if store
        .tenants
        .values()
        .any(|tenant| tenant.slug == slug && tenant.status != TenantStatus::Offboarded)
    {
        return Err(VaultError::InvalidInput(format!(
            "tenant slug `{slug}` is already in use"
        )));
    }
    let vault_path = format!("tenants/{}/vault", input.id);
    let target = vault_dir.join(&vault_path);
    // Create the tenant vault (catalog, snapshot dir, lock) up front.
    let _vault = crate::Vault::open(&target)?;
    let mut branding = input.branding;
    if branding.display_name.trim().is_empty() {
        branding.display_name.clone_from(&input.name);
    }
    let tenant = Tenant {
        id: input.id.clone(),
        name: input.name,
        slug,
        status: TenantStatus::Active,
        vault_path,
        created_ms: now_ms,
        updated_ms: now_ms,
        quotas: input.quotas,
        billing: input.billing,
        branding,
        legal_hold: false,
        hold_reason: None,
        offboarded_ms: None,
        metadata: input.metadata,
    };
    store.tenants.insert(tenant.id.clone(), tenant.clone());
    store.save(vault_dir)?;
    Ok(tenant)
}

/// Fetch a tenant by id.
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] when the tenant does not exist.
pub fn get_tenant(vault_dir: &Path, id: &str) -> Result<Tenant> {
    TenantStore::load(vault_dir)?
        .tenants
        .get(id)
        .cloned()
        .ok_or_else(|| VaultError::PathNotFound(format!("tenant `{id}` not found")))
}

/// List every tenant, sorted by id.
///
/// # Errors
///
/// Propagates storage errors.
pub fn list_tenants(vault_dir: &Path) -> Result<Vec<Tenant>> {
    Ok(TenantStore::load(vault_dir)?
        .tenants
        .into_values()
        .collect())
}

/// Suspend a tenant (API access is refused while suspended).
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] for an unknown tenant or
/// [`VaultError::PolicyRefused`] for an offboarded tenant.
pub fn suspend_tenant(vault_dir: &Path, id: &str, now_ms: u64) -> Result<Tenant> {
    let mut store = TenantStore::load(vault_dir)?;
    let tenant = store
        .tenants
        .get_mut(id)
        .ok_or_else(|| VaultError::PathNotFound(format!("tenant `{id}` not found")))?;
    if tenant.status == TenantStatus::Offboarded {
        return Err(VaultError::PolicyRefused(format!(
            "tenant `{id}` is offboarded"
        )));
    }
    tenant.status = TenantStatus::Suspended;
    tenant.updated_ms = now_ms;
    let updated = tenant.clone();
    store.save(vault_dir)?;
    Ok(updated)
}

/// Resume a suspended tenant.
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] for an unknown tenant or
/// [`VaultError::PolicyRefused`] for an offboarded tenant.
pub fn resume_tenant(vault_dir: &Path, id: &str, now_ms: u64) -> Result<Tenant> {
    let mut store = TenantStore::load(vault_dir)?;
    let tenant = store
        .tenants
        .get_mut(id)
        .ok_or_else(|| VaultError::PathNotFound(format!("tenant `{id}` not found")))?;
    if tenant.status == TenantStatus::Offboarded {
        return Err(VaultError::PolicyRefused(format!(
            "tenant `{id}` is offboarded and cannot be resumed"
        )));
    }
    tenant.status = TenantStatus::Active;
    tenant.updated_ms = now_ms;
    let updated = tenant.clone();
    store.save(vault_dir)?;
    Ok(updated)
}

/// Toggle the legal hold on a tenant.
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] for an unknown tenant.
pub fn set_legal_hold(
    vault_dir: &Path,
    id: &str,
    hold: bool,
    reason: Option<&str>,
    now_ms: u64,
) -> Result<Tenant> {
    let mut store = TenantStore::load(vault_dir)?;
    let tenant = store
        .tenants
        .get_mut(id)
        .ok_or_else(|| VaultError::PathNotFound(format!("tenant `{id}` not found")))?;
    tenant.legal_hold = hold;
    tenant.hold_reason = if hold {
        reason.map(str::to_string)
    } else {
        None
    };
    tenant.updated_ms = now_ms;
    let updated = tenant.clone();
    store.save(vault_dir)?;
    Ok(updated)
}

/// Mark a tenant offboarded (blocks API access and enables deletion).
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] for an unknown tenant.
pub fn offboard_tenant(vault_dir: &Path, id: &str, now_ms: u64) -> Result<Tenant> {
    let mut store = TenantStore::load(vault_dir)?;
    let tenant = store
        .tenants
        .get_mut(id)
        .ok_or_else(|| VaultError::PathNotFound(format!("tenant `{id}` not found")))?;
    tenant.status = TenantStatus::Offboarded;
    tenant.offboarded_ms = Some(now_ms);
    tenant.updated_ms = now_ms;
    let updated = tenant.clone();
    store.save(vault_dir)?;
    Ok(updated)
}

/// Delete an offboarded tenant and its vault directory. Requires
/// `confirm == id`, refuses while a legal hold is active, and refuses
/// active/suspended tenants (offboard first).
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for a missing confirmation,
/// [`VaultError::PolicyRefused`] for legal hold or non-offboarded
/// status, or propagates I/O errors.
pub fn delete_tenant(vault_dir: &Path, id: &str, confirm: &str, now_ms: u64) -> Result<Tenant> {
    if confirm != id {
        return Err(VaultError::InvalidInput(format!(
            "tenant deletion requires --confirm {id}"
        )));
    }
    let mut store = TenantStore::load(vault_dir)?;
    let Some(tenant) = store.tenants.get(id).cloned() else {
        return Err(VaultError::PathNotFound(format!("tenant `{id}` not found")));
    };
    if tenant.legal_hold {
        return Err(VaultError::PolicyRefused(format!(
            "tenant `{id}` is under legal hold and cannot be deleted"
        )));
    }
    if tenant.status != TenantStatus::Offboarded {
        return Err(VaultError::PolicyRefused(format!(
            "tenant `{id}` must be offboarded before deletion"
        )));
    }
    let target = vault_dir.join(&tenant.vault_path);
    let expected = vault_dir.join("tenants").join(id);
    if !target.starts_with(&expected) {
        return Err(VaultError::Corrupt(format!(
            "tenant `{id}` vault path escapes the tenants directory"
        )));
    }
    if expected.exists() {
        fs::remove_dir_all(&expected)?;
    }
    store.tenants.remove(id);
    store.save(vault_dir)?;
    let mut removed = tenant;
    removed.updated_ms = now_ms;
    removed.status = TenantStatus::Offboarded;
    Ok(removed)
}

/// Export a tenant (metadata, usage, billing, and vault files) as a
/// deterministic USTAR TAR archive.
///
/// # Errors
///
/// Propagates storage and archive errors.
pub fn export_tenant(
    vault_dir: &Path,
    id: &str,
    out: &Path,
    now_ms: u64,
) -> Result<TenantExportReport> {
    let tenant = get_tenant(vault_dir, id)?;
    let period = current_period(now_ms);
    let usage = usage_report(vault_dir, id, Some(&period), now_ms)?;
    let billing = billing_report(vault_dir, id, Some(&period), now_ms)?;
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut tenant_json = serde_json::to_vec_pretty(&tenant)?;
    tenant_json.push(b'\n');
    files.push(("tenant.json".to_string(), tenant_json));
    let mut usage_json = serde_json::to_vec_pretty(&usage)?;
    usage_json.push(b'\n');
    files.push(("usage.json".to_string(), usage_json));
    let mut billing_json = serde_json::to_vec_pretty(&billing)?;
    billing_json.push(b'\n');
    files.push(("billing.json".to_string(), billing_json));
    files.push((
        "billing.csv".to_string(),
        billing_csv(&billing).into_bytes(),
    ));
    let vault_target = vault_dir.join(&tenant.vault_path);
    let mut vault_files = Vec::new();
    collect_files(&vault_target, &vault_target, &mut vault_files)?;
    vault_files.sort_by(|a, b| a.0.cmp(&b.0));
    for (relative, bytes) in vault_files {
        files.push((format!("vault/{relative}"), bytes));
    }
    let tar = crate::serve_ui::build_tar(&files)
        .map_err(|error| VaultError::Corrupt(format!("tenant export tar: {error}")))?;
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(out, &tar)?;
    let sha256 = super::sha256_hex(&tar);
    Ok(TenantExportReport {
        tenant: id.to_string(),
        target: out.to_string_lossy().to_string(),
        files: files.len(),
        bytes: tar.len() as u64,
        sha256,
    })
}

/// Outcome of [`export_tenant`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantExportReport {
    pub tenant: String,
    pub target: String,
    pub files: usize,
    pub bytes: u64,
    pub sha256: String,
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            collect_files(root, &path, out)?;
        } else if file_type.is_file() {
            let relative = path
                .strip_prefix(root)
                .map_err(|_| VaultError::Corrupt("tenant export path".to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            out.push((relative, fs::read(&path)?));
        }
    }
    Ok(())
}

/// Sum of file sizes under a directory (0 when absent).
///
/// # Errors
///
/// Propagates I/O errors.
pub fn directory_bytes(dir: &Path) -> Result<u64> {
    let mut total = 0u64;
    if !dir.is_dir() {
        return Ok(0);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let metadata = entry.metadata()?;
        if metadata.is_dir() {
            total = total.saturating_add(directory_bytes(&entry.path())?);
        } else if metadata.is_file() {
            total = total.saturating_add(metadata.len());
        }
    }
    Ok(total)
}

/// Stored bytes for a tenant's vault directory.
///
/// # Errors
///
/// Propagates storage errors.
pub fn tenant_storage_bytes(vault_dir: &Path, id: &str) -> Result<u64> {
    let tenant = get_tenant(vault_dir, id)?;
    directory_bytes(&vault_dir.join(&tenant.vault_path))
}

/// Metered metric names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeterMetric {
    /// Storage gauge (bytes currently stored).
    StorageBytes,
    /// Egress counter (bytes transferred out).
    EgressBytes,
    /// Request counter.
    Requests,
}

impl MeterMetric {
    /// Parse a metric name (also accepts kebab-case).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "storage_bytes" | "storage" => Some(Self::StorageBytes),
            "egress_bytes" | "egress" => Some(Self::EgressBytes),
            "requests" | "request" => Some(Self::Requests),
            _ => None,
        }
    }

    /// Stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StorageBytes => "storage_bytes",
            Self::EgressBytes => "egress_bytes",
            Self::Requests => "requests",
        }
    }
}

/// One metering record (`<vault>/admin/metering.jsonl`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeterRecord {
    pub ts_ms: u64,
    pub tenant: String,
    pub metric: MeterMetric,
    pub amount: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

fn metering_path(vault_dir: &Path) -> PathBuf {
    admin_dir(vault_dir).join(super::METERING_FILE)
}

/// Load every metering record in append order.
///
/// # Errors
///
/// Propagates I/O and JSON errors.
pub fn load_metering(vault_dir: &Path) -> Result<Vec<MeterRecord>> {
    let path = metering_path(vault_dir);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&path)?;
    let mut records = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let record: MeterRecord = serde_json::from_str(line).map_err(|error| {
            VaultError::Corrupt(format!("metering log line {}: {error}", index + 1))
        })?;
        records.push(record);
    }
    Ok(records)
}

/// Append one metering record.
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] for an unknown tenant, or
/// propagates I/O errors.
pub fn record_meter(
    vault_dir: &Path,
    tenant: &str,
    metric: MeterMetric,
    amount: u64,
    resource: Option<&str>,
    now_ms: u64,
) -> Result<MeterRecord> {
    let _tenant = get_tenant(vault_dir, tenant)?;
    let record = MeterRecord {
        ts_ms: now_ms,
        tenant: tenant.to_string(),
        metric,
        amount,
        resource: resource.map(str::to_string),
    };
    let mut line = serde_json::to_string(&record)?;
    line.push('\n');
    super::append_line(&metering_path(vault_dir), &line)?;
    Ok(record)
}

/// Record a storage gauge for a tenant from its actual vault directory
/// size. Returns the recorded bytes.
///
/// # Errors
///
/// Propagates tenant/storage errors.
pub fn refresh_storage_gauge(vault_dir: &Path, tenant: &str, now_ms: u64) -> Result<u64> {
    let bytes = tenant_storage_bytes(vault_dir, tenant)?;
    let _ = record_meter(
        vault_dir,
        tenant,
        MeterMetric::StorageBytes,
        bytes,
        Some("vault"),
        now_ms,
    )?;
    Ok(bytes)
}

/// `YYYY-MM` UTC period for a timestamp.
#[must_use]
pub fn period_for(ts_ms: u64) -> String {
    let civil = crate::civil_time::civil_from_ms(ts_ms);
    format!("{:04}-{:02}", civil.year, civil.month)
}

/// Current UTC period (`YYYY-MM`).
#[must_use]
pub fn current_period(now_ms: u64) -> String {
    period_for(now_ms)
}

/// Parse a `YYYY-MM` period.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for malformed periods.
pub fn parse_period(period: &str) -> Result<(i64, u8)> {
    let trimmed = period.trim();
    let Some((year, month)) = trimmed.split_once('-') else {
        return Err(VaultError::InvalidInput(format!(
            "period must be YYYY-MM, got `{period}`"
        )));
    };
    if year.len() != 4 || month.len() != 2 {
        return Err(VaultError::InvalidInput(format!(
            "period must be YYYY-MM, got `{period}`"
        )));
    }
    let year: i64 = year
        .parse()
        .map_err(|_| VaultError::InvalidInput(format!("invalid period year in `{period}`")))?;
    let month: u8 = month
        .parse()
        .map_err(|_| VaultError::InvalidInput(format!("invalid period month in `{period}`")))?;
    if !(1..=12).contains(&month) {
        return Err(VaultError::InvalidInput(format!(
            "period month must be 1-12: `{period}`"
        )));
    }
    Ok((year, month))
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn period_end_ms(year: i64, month: u8) -> u64 {
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let days = days_from_civil(next_year, i64::from(next_month), 1);
    u64::try_from(days.max(0))
        .unwrap_or(0)
        .saturating_mul(86_400_000)
}

fn quarter_day_ms(ts_ms: u64) -> u64 {
    ts_ms - (ts_ms % 86_400_000)
}

/// Quota status snapshot for a tenant at `now_ms`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaStatus {
    pub tenant: String,
    pub storage_bytes: u64,
    pub max_storage_bytes: Option<u64>,
    pub storage_exceeded: bool,
    pub egress_bytes_this_month: u64,
    pub max_egress_bytes_month: Option<u64>,
    pub egress_exceeded: bool,
    pub requests_today: u64,
    pub max_requests_day: Option<u64>,
    pub requests_exceeded: bool,
}

/// Usage summary for one tenant period.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageReport {
    pub tenant: String,
    pub period: String,
    pub storage_bytes: u64,
    pub egress_bytes: u64,
    pub requests: u64,
    pub quota: QuotaStatus,
    pub records: usize,
}

fn period_usage(
    records: &[MeterRecord],
    tenant: &str,
    period: &str,
    year: i64,
    month: u8,
) -> (u64, u64, u64, usize) {
    let end_ms = period_end_ms(year, month);
    let mut storage = 0u64;
    let mut storage_ts = 0u64;
    let mut egress = 0u64;
    let mut requests = 0u64;
    let mut count = 0usize;
    // Latest storage gauge before the period end (carried forward from an
    // earlier period when the current period has no gauge).
    let mut carry_storage = 0u64;
    let mut carry_ts = 0u64;
    for record in records.iter().filter(|record| record.tenant == tenant) {
        let record_period = period_for(record.ts_ms);
        if record.metric == MeterMetric::StorageBytes
            && record.ts_ms < end_ms
            && record.ts_ms >= carry_ts
        {
            carry_storage = record.amount;
            carry_ts = record.ts_ms;
        }
        if record_period != period {
            continue;
        }
        count += 1;
        match record.metric {
            MeterMetric::StorageBytes => {
                if record.ts_ms >= storage_ts {
                    storage = record.amount;
                    storage_ts = record.ts_ms;
                }
            }
            MeterMetric::EgressBytes => egress = egress.saturating_add(record.amount),
            MeterMetric::Requests => requests = requests.saturating_add(record.amount),
        }
    }
    if storage_ts == 0 {
        storage = carry_storage;
    }
    (storage, egress, requests, count)
}

/// Parse a period string into its parts.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for malformed periods.
pub fn parse_period_or_current(period: Option<&str>, now_ms: u64) -> Result<(String, i64, u8)> {
    if let Some(text) = period {
        let (year, month) = parse_period(text)?;
        Ok((format!("{year:04}-{month:02}"), year, month))
    } else {
        let civil = crate::civil_time::civil_from_ms(now_ms);
        Ok((
            format!("{:04}-{:02}", civil.year, civil.month),
            civil.year,
            civil.month,
        ))
    }
}

/// Compute quota status for a tenant at `now_ms`.
///
/// # Errors
///
/// Propagates tenant and storage errors.
pub fn quota_status(vault_dir: &Path, id: &str, now_ms: u64) -> Result<QuotaStatus> {
    let tenant = get_tenant(vault_dir, id)?;
    let records = load_metering(vault_dir)?;
    let period = period_for(now_ms);
    let civil = crate::civil_time::civil_from_ms(now_ms);
    let (_, egress, _, _) = period_usage(&records, id, &period, civil.year, civil.month);
    let storage = latest_storage(&records, id, now_ms);
    let day_start = quarter_day_ms(now_ms);
    let requests_today: u64 = records
        .iter()
        .filter(|record| {
            record.tenant == id
                && record.metric == MeterMetric::Requests
                && record.ts_ms >= day_start
                && record.ts_ms <= now_ms.saturating_add(1)
        })
        .map(|record| record.amount)
        .sum();
    Ok(QuotaStatus {
        tenant: id.to_string(),
        storage_bytes: storage,
        max_storage_bytes: tenant.quotas.max_storage_bytes,
        storage_exceeded: tenant
            .quotas
            .max_storage_bytes
            .is_some_and(|limit| storage > limit),
        egress_bytes_this_month: egress,
        max_egress_bytes_month: tenant.quotas.max_egress_bytes_month,
        egress_exceeded: tenant
            .quotas
            .max_egress_bytes_month
            .is_some_and(|limit| egress > limit),
        requests_today,
        max_requests_day: tenant.quotas.max_requests_day,
        requests_exceeded: tenant
            .quotas
            .max_requests_day
            .is_some_and(|limit| requests_today >= limit),
    })
}

fn latest_storage(records: &[MeterRecord], tenant: &str, now_ms: u64) -> u64 {
    records
        .iter()
        .filter(|record| {
            record.tenant == tenant
                && record.metric == MeterMetric::StorageBytes
                && record.ts_ms <= now_ms
        })
        .max_by_key(|record| record.ts_ms)
        .map_or(0, |record| record.amount)
}

/// Build a usage report for a tenant and period (default: current).
///
/// # Errors
///
/// Propagates tenant, period, and storage errors.
pub fn usage_report(
    vault_dir: &Path,
    id: &str,
    period: Option<&str>,
    now_ms: u64,
) -> Result<UsageReport> {
    let _tenant = get_tenant(vault_dir, id)?;
    let (period, year, month) = parse_period_or_current(period, now_ms)?;
    let records = load_metering(vault_dir)?;
    let (storage, egress, requests, count) = period_usage(&records, id, &period, year, month);
    Ok(UsageReport {
        tenant: id.to_string(),
        period,
        storage_bytes: storage,
        egress_bytes: egress,
        requests,
        quota: quota_status(vault_dir, id, now_ms)?,
        records: count,
    })
}

/// Render a usage report as CSV.
#[must_use]
pub fn usage_csv(report: &UsageReport) -> String {
    let mut out = String::new();
    out.push_str("tenant,period,storage_bytes,egress_bytes,requests,storage_exceeded,egress_exceeded,requests_exceeded\n");
    let _ = writeln!(
        out,
        "{},{},{},{},{},{},{},{}",
        report.tenant,
        report.period,
        report.storage_bytes,
        report.egress_bytes,
        report.requests,
        report.quota.storage_exceeded,
        report.quota.egress_exceeded,
        report.quota.requests_exceeded,
    );
    out
}

/// One billing line item (integer cents).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BillingLineItem {
    pub metric: String,
    pub description: String,
    pub quantity: u64,
    pub included: u64,
    pub billable: u64,
    pub unit: String,
    pub rate_cents: u64,
    pub amount_cents: u64,
}

/// Billing report for one tenant period.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BillingReport {
    pub tenant: String,
    pub period: String,
    pub currency: String,
    pub usage: UsageReport,
    pub line_items: Vec<BillingLineItem>,
    pub total_cents: u64,
}

fn ceil_div(numerator: u64, denominator: u64) -> u64 {
    if numerator == 0 || denominator == 0 {
        0
    } else {
        numerator.saturating_add(denominator - 1) / denominator
    }
}

/// Build a billing report for a tenant and period (default: current).
///
/// # Errors
///
/// Propagates tenant, period, and storage errors.
pub fn billing_report(
    vault_dir: &Path,
    id: &str,
    period: Option<&str>,
    now_ms: u64,
) -> Result<BillingReport> {
    let tenant = get_tenant(vault_dir, id)?;
    let usage = usage_report(vault_dir, id, period, now_ms)?;
    let config = &tenant.billing;
    let storage_billable = usage
        .storage_bytes
        .saturating_sub(config.included_storage_bytes);
    let storage_cents = ceil_div(
        storage_billable.saturating_mul(config.storage_cents_per_gb_month),
        GIB,
    );
    let egress_billable = usage
        .egress_bytes
        .saturating_sub(config.included_egress_bytes);
    let egress_cents = ceil_div(
        egress_billable.saturating_mul(config.egress_cents_per_gb),
        GIB,
    );
    let requests_billable = usage.requests.saturating_sub(config.included_requests);
    let requests_cents = ceil_div(
        requests_billable.saturating_mul(config.requests_cents_per_1000),
        1_000,
    );
    let line_items = vec![
        BillingLineItem {
            metric: "storage_bytes".to_string(),
            description: "Stored bytes (month-end gauge)".to_string(),
            quantity: usage.storage_bytes,
            included: config.included_storage_bytes,
            billable: storage_billable,
            unit: "GiB-month".to_string(),
            rate_cents: config.storage_cents_per_gb_month,
            amount_cents: storage_cents,
        },
        BillingLineItem {
            metric: "egress_bytes".to_string(),
            description: "Egress bytes transferred".to_string(),
            quantity: usage.egress_bytes,
            included: config.included_egress_bytes,
            billable: egress_billable,
            unit: "GiB".to_string(),
            rate_cents: config.egress_cents_per_gb,
            amount_cents: egress_cents,
        },
        BillingLineItem {
            metric: "requests".to_string(),
            description: "API requests".to_string(),
            quantity: usage.requests,
            included: config.included_requests,
            billable: requests_billable,
            unit: "1000 requests".to_string(),
            rate_cents: config.requests_cents_per_1000,
            amount_cents: requests_cents,
        },
    ];
    let total_cents = line_items.iter().map(|item| item.amount_cents).sum();
    Ok(BillingReport {
        tenant: id.to_string(),
        period: usage.period.clone(),
        currency: config.currency.clone(),
        usage,
        line_items,
        total_cents,
    })
}

/// Render a billing report as CSV.
#[must_use]
pub fn billing_csv(report: &BillingReport) -> String {
    let mut out = String::from(
        "metric,description,quantity,included,billable,unit,rate_cents,amount_cents\n",
    );
    for item in &report.line_items {
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{}",
            item.metric,
            item.description,
            item.quantity,
            item.included,
            item.billable,
            item.unit,
            item.rate_cents,
            item.amount_cents
        );
    }
    let _ = write!(out, "total,,,,,{},{}", report.currency, report.total_cents);
    out
}

/// Result of a quota check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaCheck {
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<String>,
    pub used: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl QuotaCheck {
    fn allowed() -> Self {
        Self {
            allowed: true,
            metric: None,
            used: 0,
            limit: None,
            reason: None,
        }
    }
}

/// Check whether a tenant may make one API request now (requests/day
/// quota) and is active. Suspended/offboarded tenants are refused.
///
/// # Errors
///
/// Propagates tenant/storage errors.
pub fn check_request_quota(vault_dir: &Path, id: &str, now_ms: u64) -> Result<QuotaCheck> {
    let tenant = get_tenant(vault_dir, id)?;
    match tenant.status {
        TenantStatus::Active => {}
        TenantStatus::Suspended => {
            return Ok(QuotaCheck {
                allowed: false,
                metric: None,
                used: 0,
                limit: None,
                reason: Some(format!("tenant `{id}` is suspended")),
            });
        }
        TenantStatus::Offboarded => {
            return Ok(QuotaCheck {
                allowed: false,
                metric: None,
                used: 0,
                limit: None,
                reason: Some(format!("tenant `{id}` is offboarded")),
            });
        }
    }
    let Some(limit) = tenant.quotas.max_requests_day else {
        return Ok(QuotaCheck::allowed());
    };
    let records = load_metering(vault_dir)?;
    let day_start = quarter_day_ms(now_ms);
    let used: u64 = records
        .iter()
        .filter(|record| {
            record.tenant == id
                && record.metric == MeterMetric::Requests
                && record.ts_ms >= day_start
                && record.ts_ms <= now_ms.saturating_add(1)
        })
        .map(|record| record.amount)
        .sum();
    if used >= limit {
        return Ok(QuotaCheck {
            allowed: false,
            metric: Some("requests".to_string()),
            used,
            limit: Some(limit),
            reason: Some(format!(
                "daily request quota exceeded for tenant `{id}`: {used} >= {limit}"
            )),
        });
    }
    Ok(QuotaCheck::allowed())
}

/// Check whether `additional_bytes` of egress fits within the monthly
/// egress quota.
///
/// # Errors
///
/// Propagates tenant/storage errors.
pub fn check_egress_quota(
    vault_dir: &Path,
    id: &str,
    additional_bytes: u64,
    now_ms: u64,
) -> Result<QuotaCheck> {
    let tenant = get_tenant(vault_dir, id)?;
    let Some(limit) = tenant.quotas.max_egress_bytes_month else {
        return Ok(QuotaCheck::allowed());
    };
    let records = load_metering(vault_dir)?;
    let period = period_for(now_ms);
    let civil = crate::civil_time::civil_from_ms(now_ms);
    let (_, egress, _, _) = period_usage(&records, id, &period, civil.year, civil.month);
    let projected = egress.saturating_add(additional_bytes);
    if projected > limit {
        return Ok(QuotaCheck {
            allowed: false,
            metric: Some("egress_bytes".to_string()),
            used: egress,
            limit: Some(limit),
            reason: Some(format!(
                "monthly egress quota exceeded for tenant `{id}`: {projected} > {limit}"
            )),
        });
    }
    Ok(QuotaCheck::allowed())
}

/// Check whether the latest storage gauge fits within the storage quota.
///
/// # Errors
///
/// Propagates tenant/storage errors.
pub fn check_storage_quota(vault_dir: &Path, id: &str, now_ms: u64) -> Result<QuotaCheck> {
    let tenant = get_tenant(vault_dir, id)?;
    let Some(limit) = tenant.quotas.max_storage_bytes else {
        return Ok(QuotaCheck::allowed());
    };
    let records = load_metering(vault_dir)?;
    let used = latest_storage(&records, id, now_ms);
    if used > limit {
        return Ok(QuotaCheck {
            allowed: false,
            metric: Some("storage_bytes".to_string()),
            used,
            limit: Some(limit),
            reason: Some(format!(
                "storage quota exceeded for tenant `{id}`: {used} > {limit}"
            )),
        });
    }
    Ok(QuotaCheck::allowed())
}

fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Render the white-label portal HTML for a tenant, listing the `IdPs`
/// scoped to it (or unscoped ones). Returns `None` for an unknown tenant.
#[must_use]
pub fn render_portal_page(vault_dir: &Path, id: &str) -> Option<String> {
    let tenant = get_tenant(vault_dir, id).ok()?;
    let config = super::AdminConfig::load(vault_dir).unwrap_or_default();
    let branding = &tenant.branding;
    let display_name = if branding.display_name.trim().is_empty() {
        tenant.name.as_str()
    } else {
        branding.display_name.as_str()
    };
    let mut idp_links = String::new();
    for (name, idp) in &config.idps {
        let tenant_ok = idp.tenant().is_none_or(|assigned| assigned == id);
        if !tenant_ok {
            continue;
        }
        let href = format!(
            "/api/v1/auth/{}/{}/login",
            idp.kind(),
            super::api::percent_encode(name)
        );
        let _ = writeln!(
            idp_links,
            "<a class=\"sso\" href=\"{}\">Continue with {}</a>",
            html_escape(&href),
            html_escape(idp.display_name())
        );
    }
    if idp_links.is_empty() {
        idp_links.push_str(
            "<p class=\"muted\">No single sign-on provider is configured for this portal.</p>\n",
        );
    }
    let logo = branding
        .logo_url
        .as_deref()
        .map_or_else(String::new, |url| {
            format!(
                "<img class=\"logo\" src=\"{}\" alt=\"{}\">",
                html_escape(url),
                html_escape(display_name)
            )
        });
    let footer = branding.footer.as_deref().map_or_else(
        || format!("{} · powered by Limnium", html_escape(display_name)),
        html_escape,
    );
    let support = branding
        .support_email
        .as_deref()
        .map_or_else(String::new, |email| {
            format!(
                "<p class=\"muted\">Support: <a href=\"mailto:{}\">{}</a></p>",
                html_escape(email),
                html_escape(email)
            )
        });
    let domain = branding
        .custom_domain
        .as_deref()
        .map_or_else(String::new, |domain| {
            format!(
                "<p class=\"muted\">Custom domain: {}</p>",
                html_escape(domain)
            )
        });
    Some(format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title} — restore portal</title>\n\
         <style>:root{{--accent:{accent};}}body{{font-family:system-ui,sans-serif;margin:0;\
         background:#0d1117;color:#e6edf3;display:flex;min-height:100vh;align-items:center;\
         justify-content:center;}}.card{{max-width:28rem;padding:2rem;border:1px solid #30363d;\
         border-radius:12px;background:#161b22;}}.sso{{display:block;margin:0.5rem 0;padding:\
         0.75rem 1rem;border-radius:8px;background:var(--accent);color:#fff;text-decoration:none;\
         text-align:center;}}.muted{{color:#8b949e;font-size:0.9rem;}}.logo{{max-height:3rem;}}\
         </style>\n</head>\n<body>\n<main class=\"card\">\n{logo}\n<h1>{title}</h1>\n\
         <p>Sign in to restore your backups.</p>\n{idp_links}{support}{domain}\n\
         <footer class=\"muted\">{footer}</footer>\n</main>\n</body>\n</html>\n",
        title = html_escape(display_name),
        accent = html_escape(branding.accent_color.trim()),
        idp_links = idp_links,
        support = support,
        domain = domain,
        footer = footer,
        logo = logo,
    ))
}

/// Validate and normalize a tenant path prefix (re-exported helper).
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for unsafe prefixes.
pub fn validate_tenant_prefix(prefix: &str) -> Result<String> {
    normalize_path_prefix(prefix)
}

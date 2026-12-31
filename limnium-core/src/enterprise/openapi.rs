//! `OpenAPI` 3.1 specification for the enterprise/MSP control-plane API
//! (#303). The specification is maintained as a JSON document at
//! `docs/openapi/limnium-admin-api.json` and embedded at compile time so
//! `limnium admin openapi` and `GET /api/v1/openapi.json` can never drift
//! from the documented file.

use serde_json::Value;

/// The embedded `OpenAPI` document.
pub const OPENAPI_JSON: &str = include_str!("../../../docs/openapi/limnium-admin-api.json");

/// Parse and return the `OpenAPI` document.
///
/// # Panics
///
/// Panics only if the embedded compile-time document is invalid JSON,
/// which the test suite prevents.
#[must_use]
pub fn spec() -> Value {
    serde_json::from_str(OPENAPI_JSON).expect("embedded OpenAPI document is valid JSON")
}

/// Pretty-printed `OpenAPI` document for `limnium admin openapi`.
///
/// # Errors
///
/// Propagates JSON formatting errors (never expected for the embedded
/// valid document).
pub fn spec_pretty() -> crate::error::Result<String> {
    let mut text = serde_json::to_string_pretty(&spec())?;
    text.push('\n');
    Ok(text)
}

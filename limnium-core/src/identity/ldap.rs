//! Minimal pure-Rust LDAP v3 client for read-only Active Directory /
//! LDAP directory export (#298).
//!
//! The client speaks `LDAPv3` over plain TCP (`ldap://host[:port]`):
//! simple `BindRequest`, subtree `SearchRequest` for `(objectClass=*)`
//! (or `(&(objectClass=*)(uSNChanged>=N))` for incremental pulls), and
//! `SearchResultEntry` / `SearchResultDone` parsing. BER is implemented
//! in this file (definite lengths, short and long form) — no `OpenLDAP`,
//! no C, no subprocess.
//!
//! Objects carry their AD recovery metadata (`objectGUID`, `objectSID`,
//! `uSNChanged`, `uSNCreated`, `whenCreated`, `whenChanged`,
//! `isDeleted`, `distinguishedName`) in the exported JSON and LDIF.
//! `ldaps://` is rejected with an explicit error (use `ldap://` on an
//! isolated network or a local TLS-terminating tunnel); binary
//! attribute values are stored as `base64:<b64>` and rendered as RFC 2849
//! `attr:: <base64>` in LDIF.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use base64::Engine as _;

use crate::error::{Result, VaultError};
use crate::identity::{FetchResult, IdentityObject, ObjectRef};

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_ENUMERATED: u8 = 0x0a;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_BIND_REQUEST: u8 = 0x60;
const TAG_BIND_RESPONSE: u8 = 0x61;
const TAG_UNBIND_REQUEST: u8 = 0x42;
const TAG_SEARCH_REQUEST: u8 = 0x63;
const TAG_SEARCH_RESULT_ENTRY: u8 = 0x64;
const TAG_SEARCH_RESULT_DONE: u8 = 0x65;
const TAG_AND: u8 = 0xa0;
const TAG_GREATER_OR_EQUAL: u8 = 0xa5;
const TAG_PRESENT: u8 = 0x87;

const DEFAULT_LDAP_PORT: u16 = 389;
const MAX_LDAP_MESSAGE: usize = 32 * 1024 * 1024;

/// Decoded LDAP attribute values (raw bytes, attribute names lowercased).
pub type LdapAttributes = BTreeMap<String, Vec<Vec<u8>>>;

/// One entry returned by a directory search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LdapEntry {
    pub dn: String,
    pub attributes: LdapAttributes,
}

fn corrupt(message: impl Into<String>) -> VaultError {
    VaultError::Corrupt(format!("ldap: {}", message.into()))
}

fn encode_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let bytes = len.to_be_bytes();
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len() - 1);
    let significant = &bytes[first..];
    let mut out = Vec::with_capacity(1 + significant.len());
    out.push(0x80 | significant.len() as u8);
    out.extend_from_slice(significant);
    out
}

/// Encode a BER TLV with the given tag and content.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + content.len());
    out.push(tag);
    out.extend_from_slice(&encode_length(content.len()));
    out.extend_from_slice(content);
    out
}

fn encode_integer(tag: u8, value: i64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut start = 0usize;
    // Minimal two's-complement encoding.
    while start + 1 < bytes.len() {
        let current = bytes[start];
        let next = bytes[start + 1];
        if (current == 0x00 && next & 0x80 == 0) || (current == 0xff && next & 0x80 != 0) {
            start += 1;
        } else {
            break;
        }
    }
    tlv(tag, &bytes[start..])
}

fn encode_octet_string(value: &[u8]) -> Vec<u8> {
    tlv(TAG_OCTET_STRING, value)
}

fn encode_bool(value: bool) -> Vec<u8> {
    tlv(TAG_BOOLEAN, &[u8::from(value)])
}

fn concat(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

fn ldap_message(message_id: i64, protocol_op: &[u8]) -> Vec<u8> {
    let content = concat(&[
        encode_integer(TAG_INTEGER, message_id),
        protocol_op.to_vec(),
    ]);
    tlv(TAG_SEQUENCE, &content)
}

/// Encode a simple `BindRequest` LDAP message.
#[must_use]
pub fn bind_request(message_id: i64, dn: &str, password: &[u8]) -> Vec<u8> {
    let content = concat(&[
        encode_integer(TAG_INTEGER, 3),
        encode_octet_string(dn.as_bytes()),
        tlv(0x80, password),
    ]);
    ldap_message(message_id, &tlv(TAG_BIND_REQUEST, &content))
}

/// Encode an `UnbindRequest` LDAP message.
#[must_use]
pub fn unbind_request(message_id: i64) -> Vec<u8> {
    ldap_message(message_id, &tlv(TAG_UNBIND_REQUEST, &[]))
}

/// Encode a subtree `SearchRequest` for all objects, optionally
/// incremental from `usn` (`uSNChanged >= usn`).
#[must_use]
pub fn search_request(message_id: i64, base_dn: &str, since_usn: Option<u64>) -> Vec<u8> {
    let present = tlv(TAG_PRESENT, b"objectClass");
    let filter = match since_usn {
        None => present,
        Some(usn) => {
            let ge = tlv(
                TAG_GREATER_OR_EQUAL,
                &concat(&[
                    encode_octet_string(b"uSNChanged"),
                    encode_octet_string(usn.to_string().as_bytes()),
                ]),
            );
            tlv(TAG_AND, &concat(&[present, ge]))
        }
    };
    let content = concat(&[
        encode_octet_string(base_dn.as_bytes()),
        encode_integer(TAG_ENUMERATED, 2), // wholeSubtree
        encode_integer(TAG_ENUMERATED, 0), // neverDerefAliases
        encode_integer(TAG_INTEGER, 0),    // sizeLimit
        encode_integer(TAG_INTEGER, 0),    // timeLimit
        encode_bool(false),                // typesOnly
        filter,
        tlv(TAG_SEQUENCE, &[]), // all user attributes
    ]);
    ldap_message(message_id, &tlv(TAG_SEARCH_REQUEST, &content))
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_tlv(&mut self) -> Result<(u8, &'a [u8])> {
        let tag = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| corrupt("truncated tag"))?;
        self.pos += 1;
        let first = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| corrupt("truncated length"))?;
        self.pos += 1;
        let length = if first & 0x80 == 0 {
            usize::from(first)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return Err(corrupt("unsupported BER length form"));
            }
            let mut value = 0usize;
            for _ in 0..count {
                let byte = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| corrupt("truncated long length"))?;
                self.pos += 1;
                value = (value << 8) | usize::from(byte);
            }
            value
        };
        let end = self
            .pos
            .checked_add(length)
            .ok_or_else(|| corrupt("length overflow"))?;
        if end > self.bytes.len() {
            return Err(corrupt("truncated value"));
        }
        let value = &self.bytes[self.pos..end];
        self.pos = end;
        Ok((tag, value))
    }
}

fn parse_integer_value(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    let mut value: i64 = if bytes[0] & 0x80 != 0 { -1 } else { 0 };
    for byte in bytes {
        value = (value << 8) | i64::from(*byte);
    }
    value
}

/// Decoded LDAP response protocol operation.
enum LdapResponse {
    BindResult { code: i64, diagnostic: String },
    SearchEntry(LdapEntry),
    SearchDone { code: i64, diagnostic: String },
    Other,
}

fn parse_result_tail(content: &[u8]) -> (i64, String) {
    let mut reader = Reader::new(content);
    let code = reader.read_tlv().map_or(0, |(tag, value)| {
        if tag == TAG_ENUMERATED || tag == TAG_INTEGER {
            parse_integer_value(value)
        } else {
            0
        }
    });
    let _matched_dn = reader.read_tlv();
    let diagnostic = reader
        .read_tlv()
        .map(|(_, value)| String::from_utf8_lossy(value).to_string())
        .unwrap_or_default();
    (code, diagnostic)
}

fn parse_entry(content: &[u8]) -> Result<LdapEntry> {
    let mut reader = Reader::new(content);
    let (tag, dn_bytes) = reader.read_tlv()?;
    if tag != TAG_OCTET_STRING {
        return Err(corrupt("search entry DN is not an OCTET STRING"));
    }
    let dn = String::from_utf8_lossy(dn_bytes).to_string();
    let mut attributes: LdapAttributes = BTreeMap::new();
    if reader.remaining() > 0 {
        let (attr_tag, attrs_content) = reader.read_tlv()?;
        if attr_tag != TAG_SEQUENCE {
            return Err(corrupt("search entry attributes are not a SEQUENCE"));
        }
        let mut attrs_reader = Reader::new(attrs_content);
        while attrs_reader.remaining() > 0 {
            let (_, partial) = attrs_reader.read_tlv()?;
            let mut partial_reader = Reader::new(partial);
            let (type_tag, type_bytes) = partial_reader.read_tlv()?;
            if type_tag != TAG_OCTET_STRING {
                return Err(corrupt("attribute type is not an OCTET STRING"));
            }
            let name = String::from_utf8_lossy(type_bytes).to_ascii_lowercase();
            let mut values = Vec::new();
            if partial_reader.remaining() > 0 {
                let (set_tag, set_content) = partial_reader.read_tlv()?;
                if set_tag != TAG_SET {
                    return Err(corrupt("attribute values are not a SET"));
                }
                let mut set_reader = Reader::new(set_content);
                while set_reader.remaining() > 0 {
                    let (value_tag, value_bytes) = set_reader.read_tlv()?;
                    if value_tag != TAG_OCTET_STRING {
                        return Err(corrupt("attribute value is not an OCTET STRING"));
                    }
                    values.push(value_bytes.to_vec());
                }
            }
            attributes.entry(name).or_default().extend(values);
        }
    }
    Ok(LdapEntry { dn, attributes })
}

fn parse_ldap_message(bytes: &[u8]) -> Result<(i64, LdapResponse)> {
    let mut outer = Reader::new(bytes);
    let (tag, content) = outer.read_tlv()?;
    if tag != TAG_SEQUENCE {
        return Err(corrupt("LDAP message is not a SEQUENCE"));
    }
    let mut reader = Reader::new(content);
    let (id_tag, id_bytes) = reader.read_tlv()?;
    if id_tag != TAG_INTEGER {
        return Err(corrupt("LDAP message id is not an INTEGER"));
    }
    let message_id = parse_integer_value(id_bytes);
    let (op_tag, op_content) = reader.read_tlv()?;
    let response = match op_tag {
        TAG_BIND_RESPONSE => {
            let (code, diagnostic) = parse_result_tail(op_content);
            LdapResponse::BindResult { code, diagnostic }
        }
        TAG_SEARCH_RESULT_ENTRY => LdapResponse::SearchEntry(parse_entry(op_content)?),
        TAG_SEARCH_RESULT_DONE => {
            let (code, diagnostic) = parse_result_tail(op_content);
            LdapResponse::SearchDone { code, diagnostic }
        }
        _ => LdapResponse::Other,
    };
    Ok((message_id, response))
}

fn read_message(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut header = Vec::with_capacity(2);
    let mut one = [0u8; 1];
    stream.read_exact(&mut one)?;
    header.push(one[0]);
    stream.read_exact(&mut one)?;
    header.push(one[0]);
    let first_len = one[0];
    let content_len: usize = if first_len & 0x80 == 0 {
        usize::from(first_len)
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > 4 {
            return Err(corrupt("unsupported BER message length"));
        }
        let mut len_bytes = vec![0u8; count];
        stream.read_exact(&mut len_bytes)?;
        header.extend_from_slice(&len_bytes);
        len_bytes
            .iter()
            .fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte))
    };
    if content_len > MAX_LDAP_MESSAGE {
        return Err(corrupt("LDAP message exceeds size limit"));
    }
    let mut body = vec![0u8; content_len];
    stream.read_exact(&mut body)?;
    header.extend_from_slice(&body);
    Ok(header)
}

fn parse_host_port(base_url: &str) -> Result<(String, u16)> {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.starts_with("ldaps://") {
        return Err(VaultError::InvalidInput(
            "ldap: ldaps:// is not supported in this build; use ldap:// on an isolated network or a local TLS-terminating tunnel"
                .to_string(),
        ));
    }
    let rest = trimmed.strip_prefix("ldap://").ok_or_else(|| {
        VaultError::InvalidInput(format!(
            "ldap: base URL must start with ldap:// (got `{base_url}`)"
        ))
    })?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(VaultError::InvalidInput(
            "ldap: base URL has no host".to_string(),
        ));
    }
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']').ok_or_else(|| {
            VaultError::InvalidInput(format!("ldap: malformed IPv6 host in `{base_url}`"))
        })?;
        let host = &authority[..=end];
        let port = match authority[end + 1..].strip_prefix(':') {
            Some(port) => port.parse::<u16>().map_err(|_| {
                VaultError::InvalidInput(format!("ldap: invalid port in `{base_url}`"))
            })?,
            None => DEFAULT_LDAP_PORT,
        };
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => {
                let parsed: u16 = port.parse().map_err(|_| {
                    VaultError::InvalidInput(format!("ldap: invalid port in `{base_url}`"))
                })?;
                (host.to_string(), parsed)
            }
            _ => (authority.to_string(), DEFAULT_LDAP_PORT),
        }
    };
    if host.is_empty() {
        return Err(VaultError::InvalidInput(
            "ldap: base URL has no host".to_string(),
        ));
    }
    Ok((host, port))
}

/// LDAP bind and subtree search client.
#[derive(Clone, Debug)]
pub struct LdapClient {
    host: String,
    port: u16,
    timeout_secs: u64,
}

impl LdapClient {
    /// Build a client for `ldap://host[:port]`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for an unsupported scheme or
    /// malformed URL.
    pub fn new(base_url: &str, timeout_secs: u64) -> Result<Self> {
        let (host, port) = parse_host_port(base_url)?;
        Ok(Self {
            host,
            port,
            timeout_secs: timeout_secs.max(1),
        })
    }

    fn connect(&self) -> Result<TcpStream> {
        let timeout = Duration::from_secs(self.timeout_secs);
        let target = format!("{}:{}", self.host, self.port);
        let addrs: Vec<_> = target
            .to_socket_addrs()
            .map_err(|error| corrupt(format!("resolve {target}: {error}")))?
            .collect();
        let addr = addrs
            .first()
            .ok_or_else(|| corrupt(format!("resolve {target}: no addresses")))?;
        let stream = TcpStream::connect_timeout(addr, timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        Ok(stream)
    }

    fn exchange(stream: &mut TcpStream, request: &[u8]) -> Result<Vec<u8>> {
        stream.write_all(request)?;
        stream.flush()?;
        read_message(stream)
    }

    fn bind(stream: &mut TcpStream, dn: &str, password: &[u8]) -> Result<()> {
        let request = bind_request(1, dn, password);
        let response = Self::exchange(stream, &request)?;
        let (_, parsed) = parse_ldap_message(&response)?;
        match parsed {
            LdapResponse::BindResult { code, diagnostic } => {
                if code == 0 {
                    Ok(())
                } else {
                    Err(corrupt(format!(
                        "bind failed (result code {code}): {diagnostic}"
                    )))
                }
            }
            _ => Err(corrupt("unexpected response to bind")),
        }
    }

    fn search(
        stream: &mut TcpStream,
        base_dn: &str,
        since_usn: Option<u64>,
    ) -> Result<Vec<LdapEntry>> {
        let request = search_request(2, base_dn, since_usn);
        stream.write_all(&request)?;
        stream.flush()?;
        let mut entries = Vec::new();
        loop {
            let bytes = read_message(stream)?;
            let (_, parsed) = parse_ldap_message(&bytes)?;
            match parsed {
                LdapResponse::SearchEntry(entry) => entries.push(entry),
                LdapResponse::SearchDone { code, diagnostic } => {
                    if code == 0 {
                        return Ok(entries);
                    }
                    return Err(corrupt(format!(
                        "search failed (result code {code}): {diagnostic}"
                    )));
                }
                LdapResponse::BindResult { code, diagnostic } => {
                    return Err(corrupt(format!(
                        "unexpected bind response during search (code {code}): {diagnostic}"
                    )));
                }
                LdapResponse::Other => {}
            }
        }
    }

    /// Bind (when DN/password are supplied) and run a subtree search.
    ///
    /// # Errors
    ///
    /// Returns an error on connection, bind, or search failure.
    pub fn search_entries(
        &self,
        bind_dn: Option<&str>,
        password: Option<&[u8]>,
        base_dn: &str,
        since_usn: Option<u64>,
    ) -> Result<Vec<LdapEntry>> {
        let mut stream = self.connect()?;
        if let Some(dn) = bind_dn {
            Self::bind(&mut stream, dn, password.unwrap_or_default())?;
        } else {
            Self::bind(&mut stream, "", b"")?;
        }
        let entries = Self::search(&mut stream, base_dn, since_usn)?;
        let _ = stream.write_all(&unbind_request(3));
        Ok(entries)
    }
}

fn attribute_first<'a>(attrs: &'a LdapAttributes, name: &str) -> Option<&'a [u8]> {
    attrs
        .get(name)
        .and_then(|values| values.first())
        .map(Vec::as_slice)
}

fn attribute_text(attrs: &LdapAttributes, name: &str) -> Option<String> {
    attribute_first(attrs, name).map(|bytes| String::from_utf8_lossy(bytes).to_string())
}

/// Encode an attribute value for JSON/LDIF: UTF-8 text stays text,
/// binary values become `base64:<b64>`.
pub fn encode_attribute_value(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.bytes().any(|byte| byte == 0) => text.to_string(),
        _ => format!(
            "base64:{}",
            base64::engine::general_purpose::STANDARD.encode(bytes)
        ),
    }
}

/// Decode a stored attribute value (`base64:` prefix or plain text).
#[must_use]
pub fn decode_attribute_value(value: &str) -> Vec<u8> {
    if let Some(encoded) = value.strip_prefix("base64:") {
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap_or_default()
    } else {
        value.as_bytes().to_vec()
    }
}

/// Classify an LDAP entry into a directory object kind.
#[must_use]
pub fn classify_entry(attrs: &LdapAttributes) -> String {
    let classes: Vec<String> = attrs
        .get("objectclass")
        .map(|values| {
            values
                .iter()
                .map(|bytes| String::from_utf8_lossy(bytes).to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();
    let has = |name: &str| classes.iter().any(|class| class == name);
    if has("group") || has("groupofnames") || has("groupofuniquenames") {
        "group".to_string()
    } else if has("organizationalrole") {
        "role".to_string()
    } else if has("computer") {
        "computer".to_string()
    } else if has("user") || has("inetorgperson") || has("person") {
        "user".to_string()
    } else if has("organizationalunit") {
        "organizational_unit".to_string()
    } else if has("domain") || has("domaindns") || has("dcobject") {
        "domain".to_string()
    } else {
        "other".to_string()
    }
}

/// Stable object id for an entry: `objectGUID`, else `sAMAccountName`,
/// else `cn`, else the DN.
#[must_use]
pub fn entry_id(entry: &LdapEntry) -> String {
    attribute_first(&entry.attributes, "objectguid")
        .map(encode_attribute_value)
        .or_else(|| attribute_text(&entry.attributes, "samaccountname"))
        .or_else(|| attribute_text(&entry.attributes, "cn"))
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| entry.dn.clone())
}

/// Convert LDAP entries into redacted [`IdentityObject`] values plus
/// tombstone refs (`isDeleted=TRUE`) and the incremental cursor.
pub(crate) fn entries_to_fetch_result(
    entries: &[LdapEntry],
    previous_cursor: &serde_json::Value,
) -> FetchResult {
    let mut objects = Vec::new();
    let mut tombstones = Vec::new();
    let mut max_usn = previous_cursor
        .get("usn")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let mut sorted: Vec<&LdapEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.dn.cmp(&b.dn));
    for entry in sorted {
        if let Some(usn) = attribute_text(&entry.attributes, "usnchanged")
            .and_then(|text| text.trim().parse::<u64>().ok())
        {
            max_usn = max_usn.max(usn);
        }
        let kind = classify_entry(&entry.attributes);
        let id = entry_id(entry);
        let deleted = entry.attributes.get("isdeleted").is_some_and(|values| {
            values
                .iter()
                .any(|bytes| String::from_utf8_lossy(bytes).eq_ignore_ascii_case("true"))
        });
        if deleted {
            tombstones.push(ObjectRef { kind, id });
            continue;
        }
        let (attributes, redacted) = crate::identity::redact::redact_attributes(&entry.attributes);
        let object = IdentityObject {
            kind,
            id,
            dn: Some(entry.dn.clone()),
            attributes: Some(attributes),
            resource: None,
        };
        objects.push((object, redacted));
    }
    let mut redacted_fields = 0usize;
    let objects: Vec<IdentityObject> = objects
        .into_iter()
        .map(|(object, redacted)| {
            redacted_fields += redacted;
            object
        })
        .collect();
    let mut kinds: std::collections::BTreeSet<String> =
        objects.iter().map(|object| object.kind.clone()).collect();
    for tombstone in &tombstones {
        kinds.insert(tombstone.kind.clone());
    }
    let mut result = FetchResult {
        objects,
        tombstones,
        cursor: serde_json::json!({ "usn": max_usn }),
        redacted_fields,
        full_kinds: kinds.into_iter().collect(),
    };
    result
        .tombstones
        .sort_by(|a, b| (a.kind.as_str(), a.id.as_str()).cmp(&(b.kind.as_str(), b.id.as_str())));
    result
}

/// Render an `IdentityObject` LDAP attribute map as one LDIF entry.
fn ldif_line(name: &str, value: &str) -> String {
    if let Some(encoded) = value.strip_prefix("base64:") {
        return format!("{name}:: {encoded}\n");
    }
    let needs_base64 = value.is_empty()
        || value.starts_with(' ')
        || value.starts_with(':')
        || value.starts_with('<')
        || value.ends_with(' ')
        || value
            .bytes()
            .any(|byte| byte == 0 || byte == b'\n' || byte == b'\r');
    if needs_base64 {
        format!(
            "{name}:: {}\n",
            base64::engine::general_purpose::STANDARD.encode(value.as_bytes())
        )
    } else {
        format!("{name}: {value}\n")
    }
}

/// Render the directory objects as deterministic LDIF (`version: 1`,
/// entries sorted by DN, attributes sorted).
#[must_use]
pub fn render_ldif(objects: &[IdentityObject]) -> String {
    let mut entries: Vec<&IdentityObject> = objects
        .iter()
        .filter(|object| object.dn.is_some())
        .collect();
    entries.sort_by(|a, b| {
        a.dn.as_deref()
            .unwrap_or("")
            .cmp(b.dn.as_deref().unwrap_or(""))
    });
    let mut out = String::from("version: 1\n\n");
    for object in entries {
        let dn = object.dn.as_deref().unwrap_or("");
        out.push_str(&ldif_line("dn", &encode_text_or_base64(dn)));
        if let Some(attributes) = &object.attributes {
            for (name, values) in attributes {
                if name == "dn" {
                    continue;
                }
                for value in values {
                    out.push_str(&ldif_line(name, value));
                }
            }
        }
        out.push('\n');
    }
    out
}

fn encode_text_or_base64(text: &str) -> String {
    let needs_base64 = text.is_empty()
        || text.starts_with(' ')
        || text.starts_with(':')
        || text.starts_with('<')
        || text.ends_with(' ')
        || text
            .bytes()
            .any(|byte| byte == 0 || byte == b'\n' || byte == b'\r');
    if needs_base64 {
        format!(
            "base64:{}",
            base64::engine::general_purpose::STANDARD.encode(text.as_bytes())
        )
    } else {
        text.to_string()
    }
}

/// Fetch the Active Directory / LDAP directory using the supplied
/// client and cursor (`{ "usn": N }`).
///
/// # Errors
///
/// Returns an error on connection, bind, search, or parsing failure.
pub fn fetch_directory(
    client: &LdapClient,
    bind_dn: Option<&str>,
    password: Option<&[u8]>,
    base_dn: &str,
    cursor: &serde_json::Value,
) -> Result<FetchResult> {
    let since = cursor
        .get("usn")
        .and_then(serde_json::Value::as_u64)
        .filter(|usn| *usn > 0);
    let entries = client.search_entries(bind_dn, password, base_dn, since)?;
    let mut result = entries_to_fetch_result(&entries, cursor);
    if since.is_some() {
        result.full_kinds.clear();
    }
    Ok(result)
}

/// Convenience helper for tests/tools: render the LDIF of the entries
/// returned by a search.
#[must_use]
pub fn entries_ldif(entries: &[LdapEntry]) -> String {
    let result = entries_to_fetch_result(entries, &serde_json::Value::Null);
    render_ldif(&result.objects)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ber_roundtrips_bind_and_search_messages() {
        let bind = bind_request(1, "cn=admin,dc=example,dc=test", b"secret");
        // Outer sequence tag + parse back message id and op tag.
        assert_eq!(bind[0], TAG_SEQUENCE);
        let mut reader = Reader::new(&bind);
        let (_, content) = reader.read_tlv().expect("sequence");
        let mut inner = Reader::new(content);
        let (_, id) = inner.read_tlv().expect("id");
        assert_eq!(parse_integer_value(id), 1);
        let (op, _) = inner.read_tlv().expect("op");
        assert_eq!(op, TAG_BIND_REQUEST);
        let search = search_request(2, "dc=example,dc=test", Some(42));
        let mut reader = Reader::new(&search);
        let (_, content) = reader.read_tlv().expect("sequence");
        let mut inner = Reader::new(content);
        let _ = inner.read_tlv().expect("id");
        let (op, content) = inner.read_tlv().expect("op");
        assert_eq!(op, TAG_SEARCH_REQUEST);
        assert!(content
            .windows(b"uSNChanged".len())
            .any(|window| window == b"uSNChanged"));
    }

    #[test]
    fn classifies_entries_and_renders_deterministic_ldif() {
        let mut attrs = LdapAttributes::new();
        attrs.insert(
            "objectclass".to_string(),
            vec![b"top".to_vec(), b"person".to_vec(), b"user".to_vec()],
        );
        attrs.insert("samaccountname".to_string(), vec![b"alice".to_vec()]);
        attrs.insert("displayname".to_string(), vec![b"Alice Example".to_vec()]);
        attrs.insert("userpassword".to_string(), vec![b"hunter2".to_vec()]);
        attrs.insert("objectguid".to_string(), vec![vec![0xde, 0xad, 0xbe, 0xef]]);
        let entry = LdapEntry {
            dn: "CN=Alice,OU=People,DC=example,DC=test".to_string(),
            attributes: attrs,
        };
        assert_eq!(classify_entry(&entry.attributes), "user");
        assert_eq!(entry_id(&entry), "base64:3q2+7w==");
        let ldif = entries_ldif(&[entry]);
        assert!(ldif.starts_with("version: 1\n"));
        assert!(ldif.contains("dn: CN=Alice,OU=People,DC=example,DC=test\n"));
        assert!(ldif.contains("samaccountname: alice\n"));
        assert!(ldif.contains("userpassword: [REDACTED]\n"));
        assert!(ldif.contains("objectguid:: 3q2+7w==\n"));
        assert!(!ldif.contains("hunter2"), "password redacted in LDIF");
    }
}

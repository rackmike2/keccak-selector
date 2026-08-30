//! Canonical signature parsing and selector derivation.
//!
//! A selector is the first four bytes of the Keccak-256 digest of the
//! canonical signature text. Canonical here means no whitespace, no parameter
//! names, and one comma between component types.

pub mod keccak;

use std::collections::HashMap;
use std::fmt;

/// A parsed function signature such as `transfer(address,uint256)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    name: String,
    params: Vec<String>,
}

/// Reasons a signature can be rejected before hashing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Empty,
    MissingName,
    MissingParens,
    NestedParens,
    InvalidChar(char),
    EmptyParam,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Empty => write!(f, "signature is empty"),
            ParseError::MissingName => write!(f, "function name is missing"),
            ParseError::MissingParens => write!(f, "signature needs a parameter list"),
            ParseError::NestedParens => write!(f, "tuple parameters are not supported"),
            ParseError::InvalidChar(ch) => write!(f, "unexpected character '{}'", ch),
            ParseError::EmptyParam => write!(f, "empty parameter in list"),
        }
    }
}

impl std::error::Error for ParseError {}

impl Signature {
    /// Parses `input`, stripping whitespace and validating identifier shapes.
    pub fn parse(input: &str) -> Result<Self, ParseError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(ParseError::Empty);
        }
        let open = trimmed.find('(').ok_or(ParseError::MissingParens)?;
        if !trimmed.ends_with(')') {
            return Err(ParseError::MissingParens);
        }
        let name = trimmed[..open].trim();
        if name.is_empty() {
            return Err(ParseError::MissingName);
        }
        if let Some(ch) = name.chars().find(|c| !is_ident(*c)) {
            return Err(ParseError::InvalidChar(ch));
        }
        let inner = &trimmed[open + 1..trimmed.len() - 1];
        if inner.contains('(') || inner.contains(')') {
            return Err(ParseError::NestedParens);
        }

        let mut params = Vec::new();
        if !inner.trim().is_empty() {
            for raw in inner.split(',') {
                let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
                if cleaned.is_empty() {
                    return Err(ParseError::EmptyParam);
                }
                if let Some(ch) = cleaned.chars().find(|c| !is_type_char(*c)) {
                    return Err(ParseError::InvalidChar(ch));
                }
                params.push(cleaned);
            }
        }
        Ok(Signature { name: name.to_string(), params })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn params(&self) -> &[String] {
        &self.params
    }

    /// Returns the exact text that is hashed.
    pub fn canonical(&self) -> String {
        format!("{}({})", self.name, self.params.join(","))
    }
}

fn is_ident(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'
}

fn is_type_char(ch: char) -> bool {
    is_ident(ch) || ch == '[' || ch == ']'
}

/// Derives the four-byte selector for a signature string.
pub fn selector(signature: &str) -> Result<[u8; 4], ParseError> {
    let canonical = Signature::parse(signature)?.canonical();
    let digest = keccak::keccak256(canonical.as_bytes());
    let mut out = [0u8; 4];
    out.copy_from_slice(&digest[..4]);
    Ok(out)
}

/// Lowercase hex encoding without a `0x` prefix.
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

/// Derives the selector and renders it as `0x`-prefixed hex.
pub fn selector_hex(signature: &str) -> Result<String, ParseError> {
    Ok(format!("0x{}", hex(&selector(signature)?)))
}

/// Hash map backed lookup table from canonical signatures to selectors.
#[derive(Debug, Default, Clone)]
pub struct SelectorIndex {
    entries: HashMap<String, [u8; 4]>,
}

impl SelectorIndex {
    pub fn new() -> Self {
        Self { entries: HashMap::new() }
    }

    /// Inserts a signature and returns the selector that was stored.
    pub fn insert(&mut self, signature: &str) -> Result<[u8; 4], ParseError> {
        let canonical = Signature::parse(signature)?.canonical();
        let value = selector(&canonical)?;
        self.entries.insert(canonical, value);
        Ok(value)
    }

    pub fn lookup(&self, signature: &str) -> Option<[u8; 4]> {
        let canonical = Signature::parse(signature).ok()?.canonical();
        self.entries.get(&canonical).copied()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Entries ordered by canonical signature text.
    pub fn sorted(&self) -> Vec<(&str, [u8; 4])> {
        let mut items: Vec<(&str, [u8; 4])> =
            self.entries.iter().map(|(key, value)| (key.as_str(), *value)).collect();
        items.sort_by(|left, right| left.0.cmp(right.0));
        items
    }
}

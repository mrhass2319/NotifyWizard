//! Phone number validation modelled on Apprise `is_phone_no`.

use crate::services::invalid;
use crate::ParseError;

/// Longest accepted number (digits only, E.164 allows 15).
pub(super) const MAX_DIGITS: usize = 15;

/// A validated phone number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Phone {
    /// Digits only (no separators, no `+`).
    pub full: String,
    /// The number was written with a leading `+` (international format).
    pub intl: bool,
}

impl Phone {
    /// `+<digits>` (E.164) form.
    pub(super) fn e164(&self) -> String {
        format!("+{}", self.full)
    }

    /// Digits, keeping a leading `+` only when the user wrote one.
    pub(super) fn as_written(&self) -> String {
        if self.intl {
            self.e164()
        } else {
            self.full.clone()
        }
    }

    /// Apprise split: (country, area, line) where line is the last 7 digits
    /// and area the 3 before it.
    pub(super) fn parts(&self) -> (&str, &str, &str) {
        let d = self.full.as_str();
        let line_at = d.len().saturating_sub(7);
        let area_at = line_at.saturating_sub(3);
        (&d[..area_at], &d[area_at..line_at], &d[line_at..])
    }
}

/// Validate a phone number: digits with optional `+`, spaces, brackets and
/// dashes; `min..=15` digits after stripping separators.
pub(super) fn parse(s: &str, min: usize) -> Option<Phone> {
    let t = s.trim();
    if t.is_empty() || !t.chars().all(|c| c.is_ascii_digit() || matches!(c, '+' | '(' | ')' | '-' | ' ')) {
        return None;
    }
    let full: String = t.chars().filter(char::is_ascii_digit).collect();
    if full.len() < min || full.len() > MAX_DIGITS {
        return None;
    }
    let intl = t.trim_start_matches(['(', ' ']).starts_with('+');
    Some(Phone { full, intl })
}

/// Like [`parse`] but reports an error naming `field`.
pub(super) fn require(s: Option<&str>, min: usize, field: &'static str) -> Result<Phone, ParseError> {
    let s = s.map(str::trim).filter(|s| !s.is_empty()).ok_or(ParseError::Missing(field))?;
    parse(s, min).ok_or_else(|| invalid(field, format!("expected a phone number with {min}-{MAX_DIGITS} digits")))
}

/// Validate every entry; any invalid number rejects the URL.
pub(super) fn list<I, S>(items: I, min: usize) -> Result<Vec<Phone>, ParseError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    items.into_iter().map(|s| require(Some(s.as_ref()), min, "target phone")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_like_apprise() {
        let p = parse("+1 (555) 123-4567", 10).expect("valid");
        assert_eq!(p.full, "15551234567");
        assert!(p.intl);
        assert_eq!(p.parts(), ("1", "555", "1234567"));
        assert_eq!(parse("5551234567", 10).map(|p| p.as_written()), Some("5551234567".into()));
        assert!(parse("12345", 10).is_none());
        assert!(parse("1234567890123456", 10).is_none());
        assert!(parse("555-abc-4567", 10).is_none());
        assert!(parse("", 10).is_none());
        assert!(parse("12345", 5).is_some());
        assert!(list(["15551234567", "bad"], 10).is_err());
    }
}

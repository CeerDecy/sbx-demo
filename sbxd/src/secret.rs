//! Per-sandbox secrets and the rules that decide where each may go.
//!
//! A secret belongs to one sandbox and one domain: the proxy only puts it into
//! a request whose TLS name is that domain, and only for connections that came
//! from that sandbox. A sandbox can therefore never name a secret it was not
//! given, and a secret can never be sent anywhere but its own domain.
//!
//! Values live in one file the daemon writes with `0600`, separate from
//! `state.json`, which is written back on every lifecycle change.

use crate::files;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io, path::Path};

/// The marker a sandbox writes where the secret should end up, e.g.
/// `<proxy-secret-openai>`. It is replaced inside header values only; a
/// request body is forwarded untouched.
pub fn placeholder(name: &str) -> String {
    format!("<proxy-secret-{name}>")
}

/// One secret and the domain it is allowed to reach.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    /// Domain the secret may be sent to, matched case-insensitively against
    /// the TLS server name.
    pub domain: String,
    /// Name used in the placeholder.
    pub name: String,
    /// The value that replaces the placeholder.
    pub value: String,
}

/// Everything the daemon knows about secrets, as persisted.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Secrets {
    /// Sandbox id to its rules, in the order they were set.
    #[serde(default)]
    pub entries: BTreeMap<String, Vec<Rule>>,
}

impl Secrets {
    /// Reads the secrets file, treating a missing one as empty.
    pub fn load(path: &Path) -> Result<Self> {
        match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("invalid secrets file {}", path.display())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
        }
    }

    /// Writes the file back through an atomic rename.
    pub fn save(&self, path: &Path) -> Result<()> {
        files::atomic_write(path, &serde_json::to_vec_pretty(self)?)?;
        // The daemon runs with umask 0077, so the file is private already;
        // this also covers a file an earlier run created with another mode.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    /// Sets one secret, replacing a rule with the same name on the same
    /// domain.
    pub fn set(&mut self, id: &str, domain: &str, name: &str, value: &str) -> Result<()> {
        validate_domain(domain)?;
        validate_name(name)?;
        validate_value(value)?;
        let domain = domain.to_ascii_lowercase();
        let rules = self.entries.entry(id.to_owned()).or_default();
        match rules
            .iter_mut()
            .find(|rule| rule.domain == domain && rule.name == name)
        {
            Some(rule) => rule.value = value.to_owned(),
            None => rules.push(Rule {
                domain,
                name: name.to_owned(),
                value: value.to_owned(),
            }),
        }
        Ok(())
    }

    /// Removes one secret. Returns whether anything was removed.
    pub fn remove(&mut self, id: &str, domain: &str, name: &str) -> bool {
        let domain = domain.to_ascii_lowercase();
        let Some(rules) = self.entries.get_mut(id) else {
            return false;
        };
        let before = rules.len();
        rules.retain(|rule| !(rule.domain == domain && rule.name == name));
        let removed = rules.len() != before;
        if rules.is_empty() {
            self.entries.remove(id);
        }
        removed
    }

    /// Whether this sandbox has any secret at all, which is what decides
    /// whether its TLS connections are taken over.
    pub fn armed(&self, id: &str) -> bool {
        self.entries.get(id).is_some_and(|rules| !rules.is_empty())
    }

    /// Whether any sandbox at all has a secret.
    pub fn any(&self) -> bool {
        self.entries.values().any(|rules| !rules.is_empty())
    }


    /// The rules that apply to a request from this sandbox for this domain.
    pub fn rules(&self, id: &str, domain: &str) -> Vec<Rule> {
        let domain = domain.to_ascii_lowercase();
        self.entries
            .get(id)
            .map(|rules| {
                rules
                    .iter()
                    .filter(|rule| rule.domain == domain)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Drops every rule of a sandbox, which is what removal of the sandbox
    /// does.
    pub fn forget(&mut self, id: &str) {
        self.entries.remove(id);
    }
}

/// A domain is a DNS name: labels of letters, digits and dashes, separated by
/// dots. Matching is exact, so a wildcard would be a name no client asks for
/// and is rejected rather than silently never matching.
fn validate_domain(domain: &str) -> Result<()> {
    if domain.is_empty() || domain.len() > 253 {
        anyhow::bail!("domain must be 1 to 253 bytes");
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            anyhow::bail!("domain {domain:?} has an empty or oversized label");
        }
        if label.starts_with('-') || label.ends_with('-') {
            anyhow::bail!("domain {domain:?} has a label starting or ending with '-'");
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            anyhow::bail!("domain {domain:?} has a character outside [a-z0-9-]");
        }
    }
    Ok(())
}

/// A name goes inside the placeholder, so it has to be something an author can
/// type and the marker syntax can delimit.
fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 {
        anyhow::bail!("secret name must be 1 to 64 bytes");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        anyhow::bail!("secret name {name:?} has a character outside [A-Za-z0-9-_.]");
    }
    Ok(())
}

/// A value ends up in a header, so a line break in it would let whoever sets
/// the secret inject headers of their own.
fn validate_value(value: &str) -> Result<()> {
    if value.is_empty() {
        anyhow::bail!("secret value must not be empty");
    }
    if value.len() > 8192 {
        anyhow::bail!("secret value must be at most 8192 bytes");
    }
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        anyhow::bail!("secret value must not contain CR, LF or NUL");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Secrets {
        let mut secrets = Secrets::default();
        secrets
            .set("demo1", "api.openai.com", "openai", "sk-1")
            .unwrap();
        secrets
    }

    #[test]
    fn sets_and_replaces_one_rule() {
        let mut secrets = store();
        secrets
            .set("demo1", "API.OpenAI.com", "openai", "sk-2")
            .unwrap();
        assert_eq!(secrets.entries["demo1"].len(), 1);
        assert_eq!(secrets.entries["demo1"][0].value, "sk-2");
        assert_eq!(secrets.entries["demo1"][0].domain, "api.openai.com");
    }

    #[test]
    fn rules_are_scoped_to_the_sandbox_and_domain() {
        let mut secrets = store();
        secrets
            .set("demo2", "api.openai.com", "other", "sk-3")
            .unwrap();
        assert_eq!(secrets.rules("demo1", "api.openai.com").len(), 1);
        assert_eq!(secrets.rules("demo2", "api.openai.com")[0].value, "sk-3");
        assert!(secrets.rules("demo1", "api.anthropic.com").is_empty());
        assert!(secrets.rules("demo3", "api.openai.com").is_empty());
    }

    #[test]
    fn removing_the_last_rule_disarms_the_sandbox() {
        let mut secrets = store();
        assert!(secrets.armed("demo1"));
        assert!(secrets.remove("demo1", "api.openai.com", "openai"));
        assert!(!secrets.armed("demo1"));
        assert!(!secrets.remove("demo1", "api.openai.com", "openai"));
        assert!(!secrets.any());
    }

    #[test]
    fn rejects_values_that_would_break_a_header() {
        let mut secrets = Secrets::default();
        assert!(
            secrets
                .set("d", "a.example", "n", "x\r\nInjected: 1")
                .is_err()
        );
        assert!(secrets.set("d", "a.example", "n", "").is_err());
        assert!(secrets.set("d", "a.example", "bad name", "v").is_err());
        assert!(secrets.set("d", "*.example", "n", "v").is_err());
        assert!(secrets.set("d", "a.example", "n", "v").is_ok());
    }

    #[test]
    fn placeholder_names_the_rule() {
        assert_eq!(placeholder("openai"), "<proxy-secret-openai>");
    }
}

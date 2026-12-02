//! The CA the secret proxy signs with, and the leaf certificates it mints.
//!
//! A sandbox that is given a secret also trusts exactly one certificate: the
//! CA's. The proxy presents a leaf for whatever name the sandbox asked for,
//! signed on the spot, so one CA covers every domain a sandbox may reach
//! without the sandbox ever holding a key.
//!
//! The CA is generated once and kept under `--ca-dir`: sandboxes outlive the
//! daemon, and a trust store that no longer matches the signing key would
//! break every connection after a restart.

use crate::files;
use anyhow::{Context, Result};
use rcgen::{CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair};
use std::{fs, path::Path, sync::Mutex};

/// Longest name a leaf is minted for. A DNS name is at most 253 bytes.
const MAX_NAME: usize = 253;

/// The signing half of the CA; the public half is handed to sandboxes.
pub struct Ca {
    pem: String,
    params: CertificateParams,
    key: KeyPair,
}

impl Ca {
    /// Loads the CA from `dir`, generating it on first use.
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        let cert_path = dir.join("ca.crt");
        let key_path = dir.join("ca.key");
        let params = ca_params()?;
        match (
            fs::read_to_string(&cert_path),
            fs::read_to_string(&key_path),
        ) {
            (Ok(pem), Ok(key_pem)) => {
                let key = KeyPair::from_pem(&key_pem)
                    .with_context(|| format!("parse {}", key_path.display()))?;
                Ok(Self { pem, params, key })
            }
            _ => {
                let key = KeyPair::generate().context("generate the CA key")?;
                let cert = params.self_signed(&key).context("sign the CA")?;
                let pem = cert.pem();
                fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
                files::atomic_write(&cert_path, pem.as_bytes())?;
                files::atomic_write(&key_path, key.serialize_pem().as_bytes())?;
                // The key is the only thing standing between a sandbox and
                // every secret it is given; keep it to the daemon's user.
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
                Ok(Self { pem, params, key })
            }
        }
    }

    /// The certificate sandboxes are given, in PEM.
    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// Mints a leaf for `name`, returning its DER certificate and PKCS#8 key.
    pub fn mint(&self, name: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let params = leaf_params(name)?;
        let key = KeyPair::generate().context("generate a leaf key")?;
        let issuer = Issuer::from_params(&self.params, &self.key);
        let cert = params
            .signed_by(&key, &issuer)
            .with_context(|| format!("sign a certificate for {name}"))?;
        Ok((cert.der().to_vec(), key.serialize_der()))
    }
}

/// Parameters of the CA itself. `IsCa` is what makes the certificate usable as
/// a trust anchor, and the key usages are what a client checks before
/// accepting a chain through it.
fn ca_params() -> Result<CertificateParams> {
    let mut params = CertificateParams::new(Vec::new())?;
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params.distinguished_name = name("sbxd sandbox CA");
    Ok(params)
}

/// Parameters of one leaf.
///
/// The name goes into the subject alternative name only; clients match on
/// that, not on the subject. `server_auth` is the one extended key usage a
/// client requires before it accepts a server certificate.
fn leaf_params(name: &str) -> Result<CertificateParams> {
    if name.is_empty() || name.len() > MAX_NAME {
        anyhow::bail!("certificate name must be 1 to {MAX_NAME} bytes");
    }
    let mut params = CertificateParams::new(vec![name.to_owned()])?;
    params.distinguished_name = self::name(name);
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];
    Ok(params)
}

fn name(common_name: &str) -> DistinguishedName {
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, common_name);
    name
}

/// Leaf certificates minted so far, per name.
///
/// A client opens a connection per host, and the same host is reached again
/// and again; signing is cheap but not free, and a fresh key per handshake
/// would also defeat the client's session cache.
pub struct Leaves {
    ca: Ca,
    minted: Mutex<Vec<(String, Vec<u8>, Vec<u8>)>>,
}

impl Leaves {
    pub fn new(ca: Ca) -> Self {
        Self {
            ca,
            minted: Mutex::new(Vec::new()),
        }
    }

    pub fn ca_pem(&self) -> &str {
        self.ca.pem()
    }

    /// DER certificate and PKCS#8 key of a leaf for `name`.
    pub fn get(&self, name: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        if let Some((_, cert, key)) = self
            .minted
            .lock()
            .expect("leaf cache poisoned")
            .iter()
            .find(|(minted, _, _)| minted == name)
        {
            return Ok((cert.clone(), key.clone()));
        }
        let (cert, key) = self.ca.mint(name)?;
        self.minted.lock().expect("leaf cache poisoned").push((
            name.to_owned(),
            cert.clone(),
            key.clone(),
        ));
        Ok((cert, key))
    }
}

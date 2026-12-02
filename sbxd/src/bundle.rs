//! Per-sandbox copies of an OCI bundle.
//!
//! Each sandbox gets its own copy of the base bundle under `bundles/`, so the
//! shared base is never mutated and the sandbox's `config.json` can point at
//! its own network namespace.
//!
//! The copy is also where the secret proxy's CA is installed: a sandbox that
//! is meant to reach a domain through the proxy has to trust the proxy's
//! signature, and a sandbox's own copy is the one place that can be changed
//! without touching the image every sandbox is made from.

use crate::{error, files};
use anyhow::{Context, Result};
use sbx_proto::ErrorCode;
use serde_json::{Value, json};
use std::{fs, io, path::Path};

/// Where the CA goes inside the sandbox, on its own. Node appends this file to
/// its built-in bundle, so it never has to be merged with anything.
const CA_FILE: &str = "/etc/sbxd-ca.crt";
/// The bundle OpenSSL-based clients read: curl, Python's `ssl`, Go.
const CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
/// The same file under the RHEL layout, when the image has one.
const CA_BUNDLE_REDHAT: &str = "/etc/pki/tls/certs/ca-bundle.crt";
/// Where `update-ca-certificates` looks for anchors to add. A bundle rebuilt
/// inside the sandbox (say, after installing a package) drops what was only
/// appended, and picks this up instead.
const CA_LOCAL: &str = "/usr/local/share/ca-certificates/sbxd-ca.crt";

/// Ensures `private` holds a usable copy of `base` for namespace `ns` and that
/// its `config.json` is patched to match.
///
/// `ca` is the secret proxy's certificate: installed into the copy's trust
/// store when given.
pub fn prepare(base: &Path, private: &Path, ns: &str, ca: Option<&str>) -> Result<()> {
    if private.exists() {
        let marker = read_marker(private)?;
        if marker
            .as_deref()
            .is_some_and(|m| m.trim_end() != base.to_string_lossy())
        {
            return Err(error::coded(
                ErrorCode::AlreadyExists,
                format!(
                    "{} exists from a different base bundle ({})",
                    private.display(),
                    marker.as_deref().unwrap_or("").trim()
                ),
            ));
        }
    } else {
        files::copy_tree(base, private)?;
    }
    files::atomic_write(
        &private.join(".base-bundle"),
        format!("{}\n", base.display()).as_bytes(),
    )?;
    let bundle_patched = match ca {
        Some(pem) => install_ca(private, pem)?,
        None => false,
    };
    patch_config(&private.join("config.json"), ns, bundle_patched)
}

/// Installs the CA into the copy's rootfs.
///
/// Returns whether the image's own OpenSSL bundle was found and extended. When
/// it was not, the file is left alone on purpose: creating it would leave the
/// image trusting this one certificate and nothing else, and every connection
/// the proxy does not take over would fail.
fn install_ca(private: &Path, pem: &str) -> Result<bool> {
    let rootfs = private.join("rootfs");
    files::atomic_write(
        &rootfs.join(CA_FILE.trim_start_matches('/')),
        pem.as_bytes(),
    )?;
    files::atomic_write(
        &rootfs.join(CA_LOCAL.trim_start_matches('/')),
        pem.as_bytes(),
    )?;
    let mut extended = false;
    for path in [CA_BUNDLE, CA_BUNDLE_REDHAT] {
        let path = rootfs.join(path.trim_start_matches('/'));
        if !path.exists() {
            continue;
        }
        let mut contents =
            fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        if !contents.contains(pem.trim()) {
            if !contents.ends_with('\n') && !contents.is_empty() {
                contents.push('\n');
            }
            contents.push_str(pem);
            files::atomic_write(&path, contents.as_bytes())?;
        }
        extended = true;
    }
    Ok(extended)
}

/// The base bundle a private bundle was copied from, if the marker survived.
fn read_marker(private: &Path) -> Result<Option<String>> {
    match fs::read_to_string(private.join(".base-bundle")) {
        Ok(marker) => Ok(Some(marker)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Points the bundle at `ns`, replaces its init process with an idle shell, so
/// `runsc exec` can drive it later, and puts the CA where clients look for it.
fn patch_config(path: &Path, ns: &str, bundle_patched: bool) -> Result<()> {
    let mut config: Value = serde_json::from_slice(
        &fs::read(path).with_context(|| format!("read {}", path.display()))?,
    )?;
    let namespaces = config
        .pointer_mut("/linux/namespaces")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| {
            error::coded(
                ErrorCode::InvalidRequest,
                "config.json has no linux.namespaces array",
            )
        })?;
    let mut found = false;
    for namespace in namespaces {
        if namespace.get("type").and_then(Value::as_str) == Some("network") {
            *namespace = json!({"type":"network", "path":format!("/var/run/netns/{ns}")});
            found = true;
        }
    }
    if !found {
        return Err(error::coded(
            ErrorCode::InvalidRequest,
            "config.json has no network namespace entry",
        ));
    }
    if !config.get("process").is_some_and(Value::is_object) {
        return Err(error::coded(
            ErrorCode::InvalidRequest,
            "config.json has no process object",
        ));
    }
    config["process"]["args"] = json!(["/bin/sh", "-c", "while :; do sleep 3600; done"]);
    config["process"]["terminal"] = json!(false);
    set_env(&mut config, "/etc/sbxd-ca.crt", bundle_patched);
    // Replace the inode, never write through the base bundle's hardlink.
    files::atomic_write(path, &serde_json::to_vec_pretty(&config)?)
}

/// Adds the variables clients need to trust the proxy's CA.
///
/// Each program has its own idea of where the trust store is, and the three
/// below cover the ones that do not read the system bundle: Python's
/// `requests` ships its own copy, Node has to be told about extra anchors, and
/// `curl` honours the same variable OpenSSL does. The image's own roots stay
/// in place — the CA was appended to them, not substituted for them.
fn set_env(config: &mut Value, ca_file: &str, bundle_patched: bool) {
    let mut wanted: Vec<(String, String)> = vec![("NODE_EXTRA_CA_CERTS".into(), ca_file.into())];
    if bundle_patched {
        for key in ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"] {
            wanted.push((key.into(), CA_BUNDLE.into()));
        }
    }
    let env = config["process"]["env"]
        .as_array_mut()
        .map(std::mem::take)
        .unwrap_or_default();
    let mut entries: Vec<String> = env
        .into_iter()
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect();
    for (key, value) in wanted {
        entries.retain(|entry| entry.split_once('=').map(|(k, _)| k) != Some(key.as_str()));
        entries.push(format!("{key}={value}"));
    }
    config["process"]["env"] = Value::Array(entries.into_iter().map(Value::String).collect());
}

/// Removes the files a private bundle's rootfs may hold from an earlier
/// run. Only the CA the daemon installs is touched.
pub fn forget_ca(private: &Path) {
    let rootfs = private.join("rootfs");
    let _ = fs::remove_file(rootfs.join(CA_FILE.trim_start_matches('/')));
}

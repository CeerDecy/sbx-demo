//! HTTP reverse proxy from the host's network into sandboxes.
//!
//! A sandbox's host-side address only means something on this host. This
//! proxy gives every port of every sandbox a name instead: a request for
//! `<port>-<sandbox>.<domain>` is forwarded to that port of that sandbox. The
//! name is read from `X-Forwarded-Host` when a gateway in front supplies it,
//! and from `Host` otherwise. The daemon's own record of the sandbox supplies
//! the address, and the connection to it takes the host-to-sandbox path of the
//! datapath like any other connection the host opens.

mod service;

pub use service::start;

use crate::sandbox;
use hyper::{HeaderMap, header};

/// Where a request is headed: a port inside a sandbox.
#[derive(Debug, PartialEq, Eq)]
struct Target {
    sandbox: String,
    port: u16,
}

/// Carries the name the client asked for past a gateway that replaced `Host`.
const FORWARDED_HOST: &str = "x-forwarded-host";

impl Target {
    /// Reads the target out of a request's headers.
    ///
    /// A gateway in front of this proxy may send its own name for this proxy
    /// in `Host` and pass the client's along in `X-Forwarded-Host`, so that
    /// header decides whenever it is present, and `Host` is not consulted
    /// then even if the forwarded name is no target. Each gateway in a row
    /// appends to the header; the client's name is the first entry.
    fn from_headers(headers: &HeaderMap) -> Option<Self> {
        let host = match headers.get(FORWARDED_HOST) {
            Some(forwarded) => forwarded.to_str().ok()?.split(',').next()?.trim(),
            None => headers.get(header::HOST)?.to_str().ok()?,
        };
        Self::from_host(host)
    }

    /// Reads the target out of a host name of the form
    /// `<port>-<sandbox>.<domain>`, with or without a port after it.
    ///
    /// Only the first label is looked at; the domain is whatever name was
    /// pointed at this host. A sandbox id may itself contain dashes, so the
    /// port ends at the first one.
    fn from_host(host: &str) -> Option<Self> {
        let (label, _domain) = host.split_once('.')?;
        let (port, sandbox) = label.split_once('-')?;
        // `u16::from_str` alone would also take a leading plus sign.
        if !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let port: u16 = port.parse().ok().filter(|port| *port != 0)?;
        sandbox::valid_id(sandbox).then(|| Self {
            sandbox: sandbox.to_owned(),
            port,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(sandbox: &str, port: u16) -> Option<Target> {
        Some(Target {
            sandbox: sandbox.to_owned(),
            port,
        })
    }

    #[test]
    fn host_names_port_and_sandbox() {
        assert_eq!(
            Target::from_host("8080-demo1.sbx.example.com"),
            target("demo1", 8080)
        );
        assert_eq!(
            Target::from_host("8080-demo1.sbx.example.com:5017"),
            target("demo1", 8080),
            "a port after the name is the proxy's own"
        );
        assert_eq!(
            Target::from_host("3000-my-app-2.localhost"),
            target("my-app-2", 3000),
            "dashes after the first belong to the sandbox id"
        );
    }

    #[test]
    fn forwarded_host_decides_when_present() {
        let headers = |pairs: &[(&'static str, &'static str)]| {
            let mut headers = HeaderMap::new();
            for (name, value) in pairs {
                headers.insert(*name, value.parse().expect("valid header value"));
            }
            headers
        };
        assert_eq!(
            Target::from_headers(&headers(&[("host", "8080-demo1.sbx.test")])),
            target("demo1", 8080)
        );
        assert_eq!(
            Target::from_headers(&headers(&[
                ("host", "127.0.0.1:5017"),
                ("x-forwarded-host", "8080-demo1.sbx.test"),
            ])),
            target("demo1", 8080)
        );
        assert_eq!(
            Target::from_headers(&headers(&[
                ("host", "8080-demo1.sbx.test"),
                ("x-forwarded-host", "3000-demo2.sbx.test, gateway.internal"),
            ])),
            target("demo2", 3000),
            "the first entry is the client's, and it wins over Host"
        );
        assert_eq!(
            Target::from_headers(&headers(&[
                ("host", "8080-demo1.sbx.test"),
                ("x-forwarded-host", "app.example.com"),
            ])),
            None,
            "Host is not a fallback for a forwarded name that is no target"
        );
        assert_eq!(Target::from_headers(&headers(&[])), None);
    }

    #[test]
    fn malformed_hosts_have_no_target() {
        for host in [
            "",
            "demo1.example.com",
            "8080-demo1",
            "8080-demo1:5017",
            "8080-.example.com",
            "-demo1.example.com",
            "0-demo1.example.com",
            "65536-demo1.example.com",
            "+80-demo1.example.com",
            "8080-Demo1.example.com",
            "8080-demo_1.example.com",
            "127.0.0.1:5017",
        ] {
            assert_eq!(Target::from_host(host), None, "host {host:?}");
        }
    }
}

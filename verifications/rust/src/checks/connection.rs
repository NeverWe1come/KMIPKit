//! The connection itself: the versions of TLS the server accepts, and
//! whether it can be reached at an IPv6 address. The KMIP Profiles require
//! TLS 1.2 or later; the library offers nothing older.

use std::net::{IpAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};

use kmipkit::spec::QueryFunction;
use kmipkit::transport::tls::TlsVersion;

use crate::harness::{Area, Checked, Reach, Session};
use crate::options::option;

const AREA: Area = Area::Connection;

pub fn run(s: &mut Session) {
    s.check(
        AREA,
        "TLS 1.2",
        "nothing newer offered",
        "Query (Server Information), offering TLS 1.2 at most",
        |s| {
            s.reach(Reach {
                maximum_tls: Some(TlsVersion::Tls12),
                ..Reach::default()
            });
            query(s)
        },
    );
    s.check(
        AREA,
        "TLS 1.3",
        "nothing older accepted",
        "Query (Server Information), accepting TLS 1.3 only",
        |s| {
            s.reach(Reach {
                minimum_tls: Some(TlsVersion::Tls13),
                ..Reach::default()
            });
            query(s)
        },
    );
    match ipv6_address() {
        Some(address) => s.check(
            AREA,
            "IPv6",
            "an IPv6 address of the server",
            "Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one --host has)",
            |s| {
                s.reach(Reach {
                    address: Some(address.clone()),
                    ..Reach::default()
                });
                s.note(format!("address: {address}"));
                query(s)
            },
        ),
        None => {
            static SAID: AtomicBool = AtomicBool::new(false);
            if option("only").is_none_or(|only| "IPv6".contains(&only))
                && !SAID.swap(true, Ordering::Relaxed)
            {
                println!("IPv6: not tried: --host has no IPv6 address, and --ipv6-host gives none");
            }
        }
    }
}

fn query(s: &mut Session) -> Checked {
    s.go("Query", |c| {
        c.query([QueryFunction::QueryServerInformation])
    })
    .map(|_| ())
}

/// `--ipv6-host`, else `--host` if it is an IPv6 address or a name with one.
pub fn ipv6_address() -> Option<String> {
    if let Some(address) = option("ipv6-host") {
        return Some(address);
    }
    let host = option("host")?;
    if let Ok(IpAddr::V6(_)) = host.parse::<IpAddr>() {
        return Some(host);
    }
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    (host.as_str(), 0)
        .to_socket_addrs()
        .ok()?
        .find(|address| address.is_ipv6())
        .map(|address| address.ip().to_string())
}

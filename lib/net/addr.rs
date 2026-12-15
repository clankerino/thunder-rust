//! Canonical socket/peer addresses, IP family support, and DNS resolution.

use std::net::{IpAddr, SocketAddr};

use hickory_resolver::TokioResolver;
use serde::{Deserialize, Serialize};

use crate::{
    net::error,
    types::net::{PeerAddress, ResolvedPeerAddress},
};

/// A [`SocketAddr`] whose IP address has been canonicalized via
/// [`IpAddr::to_canonical`].
#[derive(
    Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(transparent)]
#[repr(transparent)]
pub(in crate::net) struct CanonicalSocketAddr(SocketAddr);

impl CanonicalSocketAddr {
    pub(in crate::net) fn new(addr: SocketAddr) -> Self {
        Self(SocketAddr::new(addr.ip().to_canonical(), addr.port()))
    }

    pub(in crate::net) fn ip(self) -> IpAddr {
        self.0.ip()
    }

    pub(in crate::net) fn port(self) -> u16 {
        self.0.port()
    }

    pub(in crate::net) fn socket_addr(self) -> SocketAddr {
        self.0
    }
}

impl<'de> Deserialize<'de> for CanonicalSocketAddr {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        SocketAddr::deserialize(deserializer).map(Self::new)
    }
}

impl std::fmt::Display for CanonicalSocketAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl From<SocketAddr> for CanonicalSocketAddr {
    fn from(addr: SocketAddr) -> Self {
        Self::new(addr)
    }
}

impl From<CanonicalSocketAddr> for SocketAddr {
    fn from(addr: CanonicalSocketAddr) -> Self {
        addr.0
    }
}

pub(in crate::net) fn canonical_peer_addr<S>(
    addr: PeerAddress<S>,
) -> PeerAddress<S> {
    let host = match addr.host {
        url::Host::Domain(domain) => url::Host::Domain(domain),
        url::Host::Ipv4(ip) => url::Host::Ipv4(ip),
        url::Host::Ipv6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => url::Host::Ipv4(v4),
            None => url::Host::Ipv6(ip),
        },
    };
    PeerAddress {
        host,
        port: addr.port,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::net) enum IpFamilies {
    DualStack,
    Ipv4Only,
    Ipv6Only,
}

impl IpFamilies {
    pub(in crate::net) fn supports(self, addr: CanonicalSocketAddr) -> bool {
        match self {
            Self::DualStack => true,
            Self::Ipv4Only => addr.ip().is_ipv4(),
            Self::Ipv6Only => addr.ip().is_ipv6(),
        }
    }
}

pub async fn resolve_peer_address<S>(
    dns_resolver: &TokioResolver,
    peer_addr: PeerAddress<S>,
) -> Result<ResolvedPeerAddress<S>, error::ResolvePeerAddress>
where
    S: std::fmt::Display,
    for<'a> &'a S: hickory_resolver::proto::rr::IntoName,
{
    match peer_addr.host {
        url::Host::Ipv4(ipv4) => Ok(ResolvedPeerAddress::Static(
            SocketAddr::new(IpAddr::V4(ipv4), peer_addr.port),
        )),
        url::Host::Ipv6(ipv6) => Ok(ResolvedPeerAddress::Static(
            CanonicalSocketAddr::new(SocketAddr::new(
                IpAddr::V6(ipv6),
                peer_addr.port,
            ))
            .socket_addr(),
        )),
        url::Host::Domain(domain) => {
            let mut addrs: Vec<_> = dns_resolver
                .lookup_ip(&domain)
                .await
                .map_err(|err| error::ResolvePeerAddress::Net(Box::new(err)))?
                .into_iter()
                .map(|ip| ip.to_canonical())
                .filter(|addr| !addr.is_unspecified())
                .collect();
            if let Some(last_addr) = addrs.pop() {
                addrs.reverse();
                let addrs = nonempty::NonEmpty {
                    head: last_addr,
                    tail: addrs,
                };
                Ok(ResolvedPeerAddress::Domain {
                    port: peer_addr.port,
                    addrs,
                    domain,
                })
            } else {
                let domain = domain.to_string();
                tracing::warn!(%domain, "unable to resolve host");
                Err(error::ResolvePeerAddress::NoIpAddrs { domain })
            }
        }
    }
}

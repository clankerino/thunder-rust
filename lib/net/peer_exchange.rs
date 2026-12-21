//! Peer discovery over established Thunder connections.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant, SystemTime},
};

use fallible_iterator::FallibleIterator;
use heed::types::SerdeBincode;
use indexmap::{IndexMap, IndexSet};
use rand::{RngExt as _, seq::SliceRandom as _};
use sneed::{DatabaseUnique, DbError, Env, EnvError, RoTxn, RwTxn, RwTxnError};

use crate::{
    net::{
        ActivePeers, CanonicalSocketAddr, ConnectionDirection, ConnectionKey,
        DialSource, Net, PeerRequest, error, peer_message::GetPeersRequest,
    },
    types::Network,
};

pub(in crate::net) const MAX_CONCURRENT_DISCOVERED_DIALS: usize = 2;

/// Rolling rate limiter and deduplicator for peer announcements on a single
/// connection in one direction. Duplicates within the window are ignored
/// without consuming quota.
#[derive(Debug, Default)]
pub(in crate::net) struct AnnouncementRateLimiter(
    VecDeque<(Instant, CanonicalSocketAddr)>,
);

impl AnnouncementRateLimiter {
    const INTERVAL: Duration = Duration::from_secs(60);
    const MAX: usize = 16;

    pub(in crate::net) fn try_allow(
        &mut self,
        addr: CanonicalSocketAddr,
        now: Instant,
    ) -> bool {
        while self.0.front().is_some_and(|(time, _)| {
            now.saturating_duration_since(*time) >= Self::INTERVAL
        }) {
            let _expired = self.0.pop_front();
        }
        if self.0.len() >= Self::MAX
            || self.0.iter().any(|(_, recent)| *recent == addr)
        {
            return false;
        }
        self.0.push_back((now, addr));
        true
    }
}

/// A [`CanonicalSocketAddr`] that may be exchanged over peer discovery.
///
/// Only public unicast addresses are allowed, except loopback addresses
/// exchanged with another loopback `exchange_peer` (or loaded locally when
/// `exchange_peer` is `None`) on regtest. `exchange_peer` is also excluded
/// from receiving its own address.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
pub(in crate::net) struct ExchangeableSocketAddr(CanonicalSocketAddr);

impl From<ExchangeableSocketAddr> for CanonicalSocketAddr {
    fn from(addr: ExchangeableSocketAddr) -> Self {
        addr.0
    }
}

impl From<ExchangeableSocketAddr> for SocketAddr {
    fn from(addr: ExchangeableSocketAddr) -> Self {
        addr.0.socket_addr()
    }
}

impl ExchangeableSocketAddr {
    fn new(
        network: Network,
        exchange_peer: Option<CanonicalSocketAddr>,
        peer_listen_addr: CanonicalSocketAddr,
    ) -> Option<Self> {
        if peer_listen_addr.port() == 0
            || exchange_peer.is_some_and(|peer| peer == peer_listen_addr)
        {
            return None;
        }
        let allowed = match peer_listen_addr.ip() {
            ip if ip.is_loopback() => {
                let allow_loopback = match network {
                    Network::Regtest => true,
                    Network::Forknet | Network::Mainnet | Network::Signet => {
                        false
                    }
                };
                allow_loopback
                    && exchange_peer.is_none_or(|peer| peer.ip().is_loopback())
            }
            IpAddr::V4(ip) => {
                // `Ipv4Addr::is_global`, `is_shared`, `is_benchmarking`, and
                // `is_reserved` are currently unstable (rust-lang/rust#27709).
                !ip.is_private()
                    && !ip.is_link_local()
                    && !ip.is_documentation()
                    && !ip.is_multicast()
                    && !ip.is_broadcast()
                    && !matches!(
                        ip.octets(),
                        [0 | 240..=255, ..] // "this network" and reserved
                            | [100, 64..=127, ..] // shared address space
                            | [192, 0, 0, _] // IETF protocol assignments
                            | [192, 88, 99, _] // 6to4 relay
                            | [198, 18 | 19, ..] // benchmarking
                    )
            }
            IpAddr::V6(ip) => {
                // `Ipv6Addr::is_global`, `is_unicast_global`,
                // `is_documentation`, and `is_benchmarking` are currently
                // unstable (rust-lang/rust#27709).
                // Global unicast (2000::/3), excluding special-purpose,
                // documentation (RFC 3849, RFC 9637), and 6to4 prefixes.
                matches!(ip.segments(), [0x2000..=0x3fff, ..])
                    && !matches!(
                        ip.segments(),
                        [0x2001, 0..=0x1ff | 0xdb8, ..]
                            | [0x2002, ..]
                            | [0x3fff, 0..=0xfff, ..]
                    )
            }
        };
        allowed.then_some(Self(peer_listen_addr))
    }

    pub(in crate::net) fn for_peer(
        network: Network,
        exchange_peer: CanonicalSocketAddr,
        peer_listen_addr: CanonicalSocketAddr,
    ) -> Option<Self> {
        Self::new(network, Some(exchange_peer), peer_listen_addr)
    }

    pub(in crate::net) fn local(
        network: Network,
        peer_listen_addr: CanonicalSocketAddr,
    ) -> Option<Self> {
        Self::new(network, None, peer_listen_addr)
    }

    pub(in crate::net) fn addr(self) -> CanonicalSocketAddr {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(in crate::net) enum NetGroup {
    Ipv4Prefix([u8; 2]),
    Ipv6Prefix([u16; 2]),
    /// Loopback addresses (regtest only) are exempt from per-subnet limits.
    Loopback,
}

impl NetGroup {
    pub(in crate::net) fn from_addr(addr: CanonicalSocketAddr) -> Self {
        let ip = addr.ip();
        if ip.is_loopback() {
            return Self::Loopback;
        }
        match ip {
            IpAddr::V4(v4) => {
                let [a, b, ..] = v4.octets();
                Self::Ipv4Prefix([a, b])
            }
            IpAddr::V6(v6) => {
                let [a, b, ..] = v6.segments();
                Self::Ipv6Prefix([a, b])
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct UntriedPeer {
    attempts: u8,
    source_group: NetGroup,
}

#[derive(Clone, Copy, Debug)]
struct CooldownEntry {
    failed_attempts: u8,
    last_attempt: Instant,
}

/// Bounded cooldown map with exponential backoff for recently attempted peer
/// addresses.
#[derive(Debug, Default)]
struct AttemptCooldown {
    attempts: HashMap<CanonicalSocketAddr, CooldownEntry>,
}

impl AttemptCooldown {
    const BASE_DURATION: Duration = Duration::from_secs(5 * 60);
    const MAX_BACKOFF_EXP: u32 = 6;
    const MAX_ENTRIES: usize = 1024;

    const fn cooldown_duration(failed_attempts: u8) -> Duration {
        let exp = failed_attempts.saturating_sub(1);
        let shift = if (exp as u32) < Self::MAX_BACKOFF_EXP {
            exp as u32
        } else {
            Self::MAX_BACKOFF_EXP
        };
        Self::BASE_DURATION.saturating_mul(1u32 << shift)
    }

    fn prune_expired(&mut self, now: Instant) {
        self.attempts.retain(|_, entry| {
            now.saturating_duration_since(entry.last_attempt)
                < Self::cooldown_duration(entry.failed_attempts)
        });
    }

    fn enforce_capacity(&mut self, now: Instant) {
        if self.attempts.len() > Self::MAX_ENTRIES {
            let () = self.prune_expired(now);
        }
        while self.attempts.len() > Self::MAX_ENTRIES {
            let oldest = self
                .attempts
                .iter()
                .min_by_key(|(_, entry)| entry.last_attempt)
                .map(|(addr, _)| *addr);
            if let Some(oldest_addr) = oldest {
                let _removed = self.attempts.remove(&oldest_addr);
            } else {
                break;
            }
        }
    }

    fn is_active(&self, addr: CanonicalSocketAddr, now: Instant) -> bool {
        self.attempts.get(&addr).is_some_and(|entry| {
            now.saturating_duration_since(entry.last_attempt)
                < Self::cooldown_duration(entry.failed_attempts)
        })
    }

    fn record(&mut self, addr: CanonicalSocketAddr, now: Instant) {
        let entry = self.attempts.entry(addr).or_insert(CooldownEntry {
            failed_attempts: 0,
            last_attempt: now,
        });
        entry.last_attempt = now;
        let () = self.enforce_capacity(now);
    }

    fn record_failure(
        &mut self,
        addr: CanonicalSocketAddr,
        now: Instant,
        count_failure: bool,
    ) -> u8 {
        let entry = self.attempts.entry(addr).or_insert(CooldownEntry {
            failed_attempts: 0,
            last_attempt: now,
        });
        entry.last_attempt = now;
        if count_failure {
            entry.failed_attempts = entry.failed_attempts.saturating_add(1);
        }
        let failed_attempts = entry.failed_attempts;
        let () = self.enforce_capacity(now);
        failed_attempts
    }

    fn clear(&mut self, addr: CanonicalSocketAddr) {
        let _removed = self.attempts.remove(&addr);
    }
}

/// Bounded, netgroup-bucketed in-memory pool of discovered untried peer
/// addresses, paired with the shared dial-attempt cooldown tracker.
#[derive(Debug, Default)]
pub(in crate::net) struct DiscoveryPool {
    by_source: HashMap<NetGroup, IndexSet<CanonicalSocketAddr>>,
    by_target: HashMap<NetGroup, IndexSet<CanonicalSocketAddr>>,
    cooldown: AttemptCooldown,
    untried: IndexMap<CanonicalSocketAddr, UntriedPeer>,
}

impl DiscoveryPool {
    const MAX_ATTEMPTS: u8 = 3;
    const MAX_PER_SOURCE_GROUP: usize = 32;
    const MAX_PER_TARGET_GROUP: usize = 4;
    const MAX_UNTRIED: usize = 512;

    fn pick_random_from_set<R>(
        set: &IndexSet<CanonicalSocketAddr>,
        rng: &mut R,
    ) -> Option<CanonicalSocketAddr>
    where
        R: rand::CryptoRng,
    {
        if set.is_empty() {
            return None;
        }
        let idx = rng.random_range(0..set.len());
        set.get_index(idx).copied()
    }

    fn pick_random_untried<R>(&self, rng: &mut R) -> Option<CanonicalSocketAddr>
    where
        R: rand::CryptoRng,
    {
        if self.untried.is_empty() {
            return None;
        }
        let idx = rng.random_range(0..self.untried.len());
        self.untried.get_index(idx).map(|(&addr, _)| addr)
    }

    pub(in crate::net) fn remove_untried(
        &mut self,
        addr: CanonicalSocketAddr,
    ) -> bool {
        let Some(entry) = self.untried.swap_remove(&addr) else {
            return false;
        };
        match entry.source_group {
            NetGroup::Loopback => {}
            source_group @ (NetGroup::Ipv4Prefix(_)
            | NetGroup::Ipv6Prefix(_)) => {
                if let Some(bucket) = self.by_source.get_mut(&source_group) {
                    let _: bool = bucket.swap_remove(&addr);
                    if bucket.is_empty() {
                        let _removed = self.by_source.remove(&source_group);
                    }
                }
            }
        }
        match NetGroup::from_addr(addr) {
            NetGroup::Loopback => {}
            target_group @ (NetGroup::Ipv4Prefix(_)
            | NetGroup::Ipv6Prefix(_)) => {
                if let Some(bucket) = self.by_target.get_mut(&target_group) {
                    let _: bool = bucket.swap_remove(&addr);
                    if bucket.is_empty() {
                        let _removed = self.by_target.remove(&target_group);
                    }
                }
            }
        }
        true
    }

    pub(in crate::net) fn is_in_cooldown(
        &self,
        addr: CanonicalSocketAddr,
        now: Instant,
    ) -> bool {
        self.cooldown.is_active(addr, now)
    }

    /// Record a cooldown timestamp for `addr` without incrementing untried
    /// attempt counts or removing `addr` from the untried pool.
    pub(in crate::net) fn record_cooldown(
        &mut self,
        addr: CanonicalSocketAddr,
        now: Instant,
    ) {
        let () = self.cooldown.record(addr, now);
    }

    /// Record a dial attempt for `addr`. Untried addresses remain in the pool
    /// across transient failures and are evicted once [`Self::MAX_ATTEMPTS`]
    /// have been made.
    pub(in crate::net) fn record_attempt(
        &mut self,
        addr: CanonicalSocketAddr,
        now: Instant,
    ) {
        let () = self.cooldown.record(addr, now);
        let evict = match self.untried.get_mut(&addr) {
            Some(entry) => {
                entry.attempts = entry.attempts.saturating_add(1);
                entry.attempts >= Self::MAX_ATTEMPTS
            }
            None => false,
        };
        if evict {
            let _: bool = self.remove_untried(addr);
        }
    }

    /// Record a pre-heartbeat dial failure for `addr`. When `count_failure` is
    /// `true`, increments the consecutive failure count for exponential
    /// backoff and returns the updated count.
    pub(in crate::net) fn record_failure(
        &mut self,
        addr: CanonicalSocketAddr,
        now: Instant,
        count_failure: bool,
    ) -> u8 {
        self.cooldown.record_failure(addr, now, count_failure)
    }

    /// Remove `addr` from the untried pool immediately and apply cooldown,
    /// e.g. after a permanent dial error.
    pub(in crate::net) fn reject_untried(
        &mut self,
        addr: CanonicalSocketAddr,
        now: Instant,
    ) {
        let _: bool = self.remove_untried(addr);
        let () = self.cooldown.record(addr, now);
    }

    fn mark_verified(&mut self, addr: CanonicalSocketAddr) {
        let _: bool = self.remove_untried(addr);
        let () = self.cooldown.clear(addr);
    }

    fn insert_untried<R>(
        &mut self,
        source: CanonicalSocketAddr,
        addr: ExchangeableSocketAddr,
        now: Instant,
        rng: &mut R,
    ) -> bool
    where
        R: rand::CryptoRng,
    {
        let addr = addr.addr();
        if self.untried.contains_key(&addr) || self.is_in_cooldown(addr, now) {
            return false;
        }
        let source_group = NetGroup::from_addr(source);
        let target_group = NetGroup::from_addr(addr);
        match source_group {
            NetGroup::Loopback => {}
            NetGroup::Ipv4Prefix(_) | NetGroup::Ipv6Prefix(_) => {
                if let Some(bucket) = self.by_source.get(&source_group)
                    && bucket.len() >= Self::MAX_PER_SOURCE_GROUP
                    && let Some(evict) = Self::pick_random_from_set(bucket, rng)
                {
                    let _: bool = self.remove_untried(evict);
                }
            }
        }
        match target_group {
            NetGroup::Loopback => {}
            NetGroup::Ipv4Prefix(_) | NetGroup::Ipv6Prefix(_) => {
                if let Some(bucket) = self.by_target.get(&target_group)
                    && bucket.len() >= Self::MAX_PER_TARGET_GROUP
                    && let Some(evict) = Self::pick_random_from_set(bucket, rng)
                {
                    let _: bool = self.remove_untried(evict);
                }
            }
        }
        while self.untried.len() >= Self::MAX_UNTRIED {
            let Some(evict) = self.pick_random_untried(rng) else {
                break;
            };
            let _: bool = self.remove_untried(evict);
        }
        let _prev = self.untried.insert(
            addr,
            UntriedPeer {
                attempts: 0,
                source_group,
            },
        );
        match source_group {
            NetGroup::Loopback => {}
            NetGroup::Ipv4Prefix(_) | NetGroup::Ipv6Prefix(_) => {
                let _: bool = self
                    .by_source
                    .entry(source_group)
                    .or_default()
                    .insert(addr);
            }
        }
        match target_group {
            NetGroup::Loopback => {}
            NetGroup::Ipv4Prefix(_) | NetGroup::Ipv6Prefix(_) => {
                let _: bool = self
                    .by_target
                    .entry(target_group)
                    .or_default()
                    .insert(addr);
            }
        }
        true
    }

    pub(in crate::net) fn eligible_untried(
        &self,
        now: Instant,
    ) -> impl Iterator<Item = CanonicalSocketAddr> + '_ {
        self.untried
            .keys()
            .copied()
            .filter(move |&addr| !self.is_in_cooldown(addr, now))
    }
}

/// Select up to [`GetPeersRequest::MAX_ADDRS_PER_RESPONSE`] addresses for a
/// `GetPeers` response. Verified outbound peers are prioritized; remaining
/// slots are filled from verified listening inbound peers, keeping at most one
/// address per non-loopback [`NetGroup`] across the combined response.
pub(in crate::net) fn select_peers<R>(
    active_peers: &ActivePeers,
    network: Network,
    requester: CanonicalSocketAddr,
    rng: &mut R,
) -> Vec<SocketAddr>
where
    R: rand::CryptoRng,
{
    let mut outbound_peers = Vec::new();
    let mut listening_inbound_peers = Vec::new();
    for (&addr, handle) in active_peers {
        let Some(exchangeable) =
            ExchangeableSocketAddr::for_peer(network, requester, addr)
        else {
            continue;
        };
        if handle.is_verified_outbound() {
            outbound_peers.push(exchangeable.addr());
        } else if handle.is_verified_listening_inbound() {
            listening_inbound_peers.push(exchangeable.addr());
        }
    }
    outbound_peers.shuffle(rng);
    listening_inbound_peers.shuffle(rng);
    let mut peers = Vec::with_capacity(GetPeersRequest::MAX_ADDRS_PER_RESPONSE);
    let mut seen_groups = HashSet::new();
    for addr in outbound_peers.into_iter().chain(listening_inbound_peers) {
        if peers.len() >= GetPeersRequest::MAX_ADDRS_PER_RESPONSE {
            break;
        }
        let keep = match NetGroup::from_addr(addr) {
            NetGroup::Loopback => true,
            group @ (NetGroup::Ipv4Prefix(_) | NetGroup::Ipv6Prefix(_)) => {
                seen_groups.insert(group)
            }
        };
        if keep {
            peers.push(addr.socket_addr());
        }
    }
    peers
}

/// Persistent LMDB store of peer addresses verified via peer exchange, bounded
/// to [`Self::MAX_PEERS`] total entries and [`Self::MAX_PER_NETGROUP`] per
/// non-loopback [`NetGroup`], evicted by oldest verification time.
#[derive(Clone)]
#[repr(transparent)]
pub(in crate::net) struct VerifiedPeers(
    DatabaseUnique<SerdeBincode<CanonicalSocketAddr>, SerdeBincode<SystemTime>>,
);

impl VerifiedPeers {
    const DB_NAME: &str = "verified_peers";
    const MAX_PEERS: u64 = 256;
    const MAX_PER_NETGROUP: usize = 4;

    pub(in crate::net) fn create(
        env: &Env<heed::WithoutTls>,
        rwtxn: &mut RwTxn,
    ) -> Result<Self, sneed::env::error::CreateDb> {
        DatabaseUnique::create(env, rwtxn, Self::DB_NAME).map(Self)
    }

    pub(in crate::net) fn put(
        &self,
        rwtxn: &mut RwTxn,
        addr: CanonicalSocketAddr,
        verified_at: SystemTime,
    ) -> Result<(), DbError> {
        self.0.put(rwtxn, &addr, &verified_at)?;
        match NetGroup::from_addr(addr) {
            NetGroup::Loopback => {}
            group @ (NetGroup::Ipv4Prefix(_) | NetGroup::Ipv6Prefix(_)) => {
                loop {
                    let mut count = 0usize;
                    let mut oldest: Option<(CanonicalSocketAddr, SystemTime)> =
                        None;
                    let mut iter = self.0.iter(rwtxn)?;
                    while let Some((peer_addr, time)) = iter.next()? {
                        if NetGroup::from_addr(peer_addr) == group {
                            count += 1;
                            if oldest.is_none_or(|(_, t)| time < t) {
                                oldest = Some((peer_addr, time));
                            }
                        }
                    }
                    drop(iter);
                    if count <= Self::MAX_PER_NETGROUP {
                        break;
                    }
                    if let Some((oldest_addr, _)) = oldest {
                        let _: bool = self.0.delete(rwtxn, &oldest_addr)?;
                    } else {
                        break;
                    }
                }
            }
        }
        while self.0.len(rwtxn)? > Self::MAX_PEERS {
            let oldest =
                self.0.iter(rwtxn)?.min_by_key(|(_, time)| Ok(*time))?;
            if let Some((oldest_addr, _)) = oldest {
                let _: bool = self.0.delete(rwtxn, &oldest_addr)?;
            } else {
                break;
            }
        }
        Ok(())
    }

    /// Delete `addr` from `verified_peers`. Returns `true` if `addr` was
    /// present and deleted.
    pub(in crate::net) fn delete(
        &self,
        rwtxn: &mut RwTxn,
        addr: CanonicalSocketAddr,
    ) -> Result<bool, DbError> {
        Ok(self.0.delete(rwtxn, &addr)?)
    }

    pub(in crate::net) fn addrs(
        &self,
        rotxn: &RoTxn,
    ) -> Result<HashSet<CanonicalSocketAddr>, DbError> {
        self.0
            .iter_keys(rotxn)
            .map_err(DbError::from)?
            .collect()
            .map_err(DbError::from)
    }

    pub(in crate::net) fn contains(
        &self,
        rotxn: &RoTxn,
        addr: CanonicalSocketAddr,
    ) -> Result<bool, DbError> {
        Ok(self.0.contains_key(rotxn, &addr)?)
    }

    pub(in crate::net) fn try_get(
        &self,
        rotxn: &RoTxn,
        addr: CanonicalSocketAddr,
    ) -> Result<Option<SystemTime>, DbError> {
        Ok(self.0.try_get(rotxn, &addr)?)
    }

    #[cfg(test)]
    fn len(&self, rotxn: &RoTxn) -> Result<u64, DbError> {
        Ok(self.0.len(rotxn)?)
    }
}

impl Net {
    pub(in crate::net) fn available_outbound_slots(
        active_peers: &ActivePeers,
        reserved_outbound_slots: usize,
    ) -> usize {
        const TARGET_OUTBOUND_PEERS: usize = 8;
        let outbound = active_peers
            .values()
            .filter(|handle| handle.is_outbound())
            .count();
        TARGET_OUTBOUND_PEERS
            .saturating_sub(outbound)
            .saturating_sub(reserved_outbound_slots)
    }

    pub(in crate::net) fn has_outbound_netgroup(
        active_peers: &ActivePeers,
        addr: CanonicalSocketAddr,
    ) -> bool {
        match NetGroup::from_addr(addr) {
            NetGroup::Loopback => false,
            target_group @ (NetGroup::Ipv4Prefix(_)
            | NetGroup::Ipv6Prefix(_)) => {
                active_peers.iter().any(|(&peer_addr, handle)| {
                    handle.is_outbound()
                        && NetGroup::from_addr(peer_addr) == target_group
                })
            }
        }
    }

    pub(in crate::net) fn is_own_listen_addr(
        &self,
        addr: CanonicalSocketAddr,
    ) -> bool {
        if self.listen_addr.ip().is_unspecified() {
            self.ip_families.supports(addr)
                && addr.ip().is_loopback()
                && addr.port() == self.listen_addr.port()
        } else {
            self.listen_addr == addr
        }
    }

    /// Remove `addr` from the untried and verified peer lists after a
    /// non-recoverable peer-exchange disconnect.
    pub(in crate::net) fn forget_discovered_peer(
        &self,
        env: &Env<heed::WithoutTls>,
        addr: CanonicalSocketAddr,
    ) -> Result<(), error::FatalError> {
        let () = self
            .discovery_pool
            .lock()
            .reject_untried(addr, Instant::now());
        let mut rwtxn = env.write_txn().map_err(EnvError::from)?;
        let _: bool = self.verified_peers.delete(&mut rwtxn, addr)?;
        rwtxn.commit().map_err(RwTxnError::from)?;
        Ok(())
    }

    /// Record a pre-heartbeat dial failure for a discovered peer. Applies
    /// exponential cooldown while we have verified connectivity, and evicts
    /// stale entries from `verified_peers` once they have failed repeatedly
    /// after being unverified for at least 7 days.
    pub(in crate::net) fn record_discovered_dial_failure(
        &self,
        env: &Env<heed::WithoutTls>,
        addr: CanonicalSocketAddr,
        now: Instant,
    ) -> Result<(), error::FatalError> {
        const MAX_VERIFIED_FAILURES: u8 = 10;
        const MIN_VERIFIED_FAIL_AGE: Duration =
            Duration::from_secs(7 * 24 * 60 * 60);
        let has_verified_peer = self
            .active_peers
            .read()
            .values()
            .any(|handle| handle.heartbeat_verified());
        let failed_attempts = self.discovery_pool.lock().record_failure(
            addr,
            now,
            has_verified_peer,
        );
        if has_verified_peer && failed_attempts >= MAX_VERIFIED_FAILURES {
            let is_stale_verified = {
                let rotxn = env.read_txn().map_err(EnvError::from)?;
                self.verified_peers.try_get(&rotxn, addr)?.is_some_and(
                    |verified_at| {
                        SystemTime::now()
                            .duration_since(verified_at)
                            .is_ok_and(|age| age >= MIN_VERIFIED_FAIL_AGE)
                    },
                )
            };
            if is_stale_verified {
                let mut rwtxn = env.write_txn().map_err(EnvError::from)?;
                let _: bool = self.verified_peers.delete(&mut rwtxn, addr)?;
                rwtxn.commit().map_err(RwTxnError::from)?;
            }
        }
        Ok(())
    }

    /// Forward `addr` to a bounded random subset (`ANNOUNCEMENT_FANOUT`) of
    /// verified active peers that support peer exchange.
    fn announce_peer<R>(&self, addr: CanonicalSocketAddr, rng: &mut R)
    where
        R: rand::CryptoRng,
    {
        const ANNOUNCEMENT_FANOUT: usize = 2;
        // Collect recipients under the read lock, then drop it before pushing
        // messages (which also acquires a read lock).
        let mut recipients: Vec<ConnectionKey> = {
            let active_peers_read = self.active_peers.read();
            active_peers_read
                .iter()
                .filter_map(|(&peer, handle)| {
                    if !handle.heartbeat_verified()
                        || !handle.supports_peer_exchange()
                    {
                        return None;
                    }
                    let _: ExchangeableSocketAddr =
                        ExchangeableSocketAddr::for_peer(
                            self.network,
                            peer,
                            addr,
                        )?;
                    Some(ConnectionKey {
                        addr: peer,
                        id: handle.id,
                    })
                })
                .collect()
        };
        recipients.shuffle(rng);
        recipients.truncate(ANNOUNCEMENT_FANOUT);
        for recipient in recipients {
            let msg = PeerRequest::AnnouncePeer(addr.socket_addr());
            let _: bool = self.push_internal_message(msg.into(), recipient);
        }
    }

    pub(in crate::net) fn on_peer_verified<R>(
        &self,
        env: &Env<heed::WithoutTls>,
        key: ConnectionKey,
        rng: &mut R,
    ) -> Result<(), error::FatalError>
    where
        R: rand::CryptoRng,
    {
        let is_discovered = {
            let active_peers_read = self.active_peers.read();
            let Some(handle) = active_peers_read.get(&key.addr) else {
                return Ok(());
            };
            if handle.id != key.id {
                return Ok(());
            }
            match &handle.direction {
                ConnectionDirection::Inbound => return Ok(()),
                ConnectionDirection::Outbound { source } => match source {
                    DialSource::Discovered => true,
                    DialSource::Known { .. } => false,
                },
            }
        };
        let () = self.discovery_pool.lock().mark_verified(key.addr);
        if is_discovered {
            let mut rwtxn = env.write_txn().map_err(EnvError::from)?;
            let () = self.verified_peers.put(
                &mut rwtxn,
                key.addr,
                SystemTime::now(),
            )?;
            rwtxn.commit().map_err(RwTxnError::from)?;
        }
        let () = self.announce_peer(key.addr, rng);
        Ok(())
    }

    /// Filter and insert discovered candidate addresses into the untried pool.
    /// Returns the number of newly inserted addresses.
    pub(in crate::net) fn add_untried_peers<R>(
        &self,
        env: &Env<heed::WithoutTls>,
        from_peer: CanonicalSocketAddr,
        candidates: HashSet<CanonicalSocketAddr>,
        now: Instant,
        rng: &mut R,
    ) -> Result<usize, error::FatalError>
    where
        R: rand::CryptoRng,
    {
        let candidate_addrs: Vec<ExchangeableSocketAddr> = {
            let active_peers_read = self.active_peers.read();
            candidates
                .into_iter()
                .filter_map(|addr| {
                    let exchangeable = ExchangeableSocketAddr::for_peer(
                        self.network,
                        from_peer,
                        addr,
                    )?;
                    let canonical = exchangeable.addr();
                    (self.ip_families.supports(canonical)
                        && !self.is_own_listen_addr(canonical)
                        && !active_peers_read.contains_key(&canonical))
                    .then_some(exchangeable)
                })
                .collect()
        };
        let valid: Vec<ExchangeableSocketAddr> = {
            let rotxn = env.read_txn().map_err(EnvError::from)?;
            let mut valid = Vec::with_capacity(candidate_addrs.len());
            for exchangeable in candidate_addrs {
                let canonical = exchangeable.addr();
                if self
                    .known_peers
                    .contains_key(&rotxn, &canonical.into())
                    .map_err(DbError::from)?
                    || self.verified_peers.contains(&rotxn, canonical)?
                {
                    continue;
                }
                valid.push(exchangeable);
            }
            valid
        };
        let mut discovery_pool = self.discovery_pool.lock();
        let mut inserted = 0;
        for addr in valid {
            if discovery_pool.insert_untried(from_peer, addr, now, rng) {
                inserted += 1;
            }
        }
        Ok(inserted)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        time::{Duration, Instant, SystemTime},
    };

    use rand::{SeedableRng as _, rngs::ChaCha20Rng};

    use crate::{
        net::{
            CanonicalSocketAddr,
            peer_exchange::{
                AnnouncementRateLimiter, AttemptCooldown, DiscoveryPool,
                ExchangeableSocketAddr, VerifiedPeers,
            },
        },
        types::Network,
    };

    #[test]
    fn announcements_share_a_rolling_quota_and_ignore_duplicates() {
        let mut limiter = AnnouncementRateLimiter::default();
        let now = Instant::now();
        let addr = |port| {
            CanonicalSocketAddr::new(SocketAddr::from((
                Ipv4Addr::LOCALHOST,
                port,
            )))
        };
        let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
        assert!(limiter.try_allow(addr(4000), now));
        assert!(
            !limiter.try_allow(
                CanonicalSocketAddr::new((mapped, 4000).into()),
                now,
            )
        );
        for port in 4001..(4000 + AnnouncementRateLimiter::MAX as u16) {
            assert!(
                limiter.try_allow(addr(port), now + Duration::from_secs(1))
            );
        }
        assert!(!limiter.try_allow(addr(5000), now + Duration::from_secs(59)));
        // Only the first slot has expired.
        assert!(limiter.try_allow(addr(4000), now + Duration::from_secs(60)));
        assert!(!limiter.try_allow(addr(5000), now + Duration::from_secs(60)));
    }

    #[test]
    fn address_scope_applies_to_mapped_ipv4_too() -> anyhow::Result<()> {
        let parse = |s: &str| -> anyhow::Result<CanonicalSocketAddr> {
            Ok(CanonicalSocketAddr::new(s.parse()?))
        };
        let public = parse("8.8.8.8:4009")?;
        let local = parse("127.0.0.1:4009")?;
        let mapped_local = parse("[::ffff:127.0.0.1]:4009")?;
        let local_peer = parse("[::1]:4010")?;
        for addr in [
            "0.0.0.0:4009",
            "8.8.8.8:0",
            "100.64.0.1:4009",
            "169.254.1.1:4009",
            "224.0.0.1:4009",
            "[::ffff:10.0.0.1]:4009",
            "[fc00::1]:4009",
            "[fe80::1]:4009",
            "[ff02::1]:4009",
        ] {
            assert_eq!(
                ExchangeableSocketAddr::for_peer(
                    Network::Regtest,
                    local_peer,
                    parse(addr)?,
                ),
                None,
                "{addr}",
            );
        }
        assert_eq!(
            ExchangeableSocketAddr::for_peer(
                Network::Mainnet,
                local_peer,
                mapped_local,
            ),
            None,
        );
        assert_eq!(
            ExchangeableSocketAddr::for_peer(Network::Regtest, public, local),
            None,
        );
        assert_eq!(
            ExchangeableSocketAddr::for_peer(
                Network::Regtest,
                local_peer,
                mapped_local,
            )
            .map(SocketAddr::from),
            Some(local.socket_addr()),
        );
        assert_eq!(
            ExchangeableSocketAddr::for_peer(
                Network::Regtest,
                local,
                mapped_local,
            ),
            None,
        );
        let v6 = parse("[2606:4700:4700::1111]:4009")?;
        assert_eq!(
            ExchangeableSocketAddr::for_peer(Network::Mainnet, public, v6)
                .map(SocketAddr::from),
            Some(v6.socket_addr()),
        );
        Ok(())
    }

    #[test]
    fn verified_peers_evict_by_last_success_and_can_be_forgotten()
    -> anyhow::Result<()> {
        let temp_dir = temp_dir::TempDir::new()?;
        let mut opts = heed::EnvOpenOptions::new().read_txn_without_tls();
        opts.max_dbs(1);
        let env = unsafe { sneed::Env::open(&opts, temp_dir.path()) }?;
        let mut rwtxn = env.write_txn()?;
        let verified_peers = VerifiedPeers::create(&env, &mut rwtxn)?;
        let addr = |port| {
            CanonicalSocketAddr::new(SocketAddr::from((
                Ipv4Addr::LOCALHOST,
                port,
            )))
        };
        let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
        let mapped_addr = CanonicalSocketAddr::new((mapped, 1).into());
        let at = |i| SystemTime::UNIX_EPOCH + Duration::from_secs(i);
        for i in 1..=VerifiedPeers::MAX_PEERS {
            let () = verified_peers.put(&mut rwtxn, addr(i as u16), at(i))?;
        }
        let () = verified_peers.put(
            &mut rwtxn,
            mapped_addr,
            at(VerifiedPeers::MAX_PEERS + 1),
        )?;
        let () = verified_peers.put(
            &mut rwtxn,
            addr(4010),
            at(VerifiedPeers::MAX_PEERS + 2),
        )?;
        rwtxn.commit()?;

        let mut rwtxn = env.write_txn()?;
        assert_eq!(verified_peers.len(&rwtxn)?, VerifiedPeers::MAX_PEERS);
        assert!(!verified_peers.contains(&rwtxn, addr(2))?);
        assert!(verified_peers.contains(&rwtxn, addr(4010))?);
        assert!(verified_peers.contains(&rwtxn, mapped_addr)?);
        assert!(verified_peers.delete(&mut rwtxn, addr(1))?);
        assert!(!verified_peers.contains(&rwtxn, addr(1))?);
        Ok(())
    }

    #[test]
    fn discovery_pool_enforces_target_netgroup_limit_and_cooldown()
    -> anyhow::Result<()> {
        let mut pool = DiscoveryPool::default();
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        let now = Instant::now();
        let source = CanonicalSocketAddr::new("8.8.8.8:4009".parse()?);
        for host in 1..=(DiscoveryPool::MAX_PER_TARGET_GROUP + 2) as u8 {
            let addr = CanonicalSocketAddr::new(SocketAddr::from((
                Ipv4Addr::new(1, 2, 0, host),
                4009,
            )));
            let exchangeable =
                ExchangeableSocketAddr::local(Network::Mainnet, addr).unwrap();
            assert!(pool.insert_untried(source, exchangeable, now, &mut rng));
        }
        assert_eq!(
            pool.eligible_untried(now).count(),
            DiscoveryPool::MAX_PER_TARGET_GROUP,
        );

        let attempted = pool.eligible_untried(now).next().unwrap();
        let exchangeable =
            ExchangeableSocketAddr::local(Network::Mainnet, attempted).unwrap();
        let mut t = now;
        for _ in 1..DiscoveryPool::MAX_ATTEMPTS {
            let () = pool.record_attempt(attempted, t);
            assert!(!pool.eligible_untried(t).any(|addr| addr == attempted));
            assert!(!pool.insert_untried(source, exchangeable, t, &mut rng));
            t += AttemptCooldown::BASE_DURATION;
            assert!(pool.eligible_untried(t).any(|addr| addr == attempted));
        }
        let () = pool.record_attempt(attempted, t);
        assert!(!pool.insert_untried(source, exchangeable, t, &mut rng));
        assert!(pool.insert_untried(
            source,
            exchangeable,
            t + AttemptCooldown::BASE_DURATION,
            &mut rng,
        ));
        Ok(())
    }
}

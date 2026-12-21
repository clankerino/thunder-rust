//! Unified outbound peer dialing: startup known peers, reconnects, DNS
//! failover, and peer-exchange slot refills.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};

use error_fatality::{Nested as _, Split};
use fallible_iterator::FallibleIterator;
use futures::{
    StreamExt as _,
    stream::{self, BoxStream},
};
use rand::{RngExt as _, rngs::ChaCha20Rng, seq::SliceRandom as _};
use sneed::{DbError, Env, EnvError};
use tokio::{
    task::AbortHandle,
    time::{MissedTickBehavior, interval},
};
use tokio_stream::wrappers::IntervalStream;

use crate::{
    net::{
        CanonicalPeerAddress, CanonicalSocketAddr, ConnectionDirection,
        ConnectionKey, DialAttempt, DialOutcome, DialSource, Net, error,
        peer::{self, error::Recoverable as _},
        peer_exchange::{
            ExchangeableSocketAddr, MAX_CONCURRENT_DISCOVERED_DIALS, NetGroup,
        },
        resolve_peer_address_for_families,
    },
    types::net::{PeerAddress, ResolvedPeerAddress},
    util::{ErrorChain, join_set},
};

/// Reconnect delays for one peer address, so that a connection that keeps
/// failing is retried less and less often instead of every 10s forever.
#[derive(Debug, Default)]
struct ReconnectBackoff {
    /// Reconnects in a row that did not stay up for [`Self::STABLE`]
    failures: u32,
    /// When the last reconnect was scheduled to happen
    last_scheduled_dial_at: Option<Instant>,
}

impl ReconnectBackoff {
    const BASE: Duration = Duration::from_secs(10);
    const MAX: Duration = Duration::from_secs(10 * 60);
    /// A connection that stayed up at least this long resets the backoff
    const STABLE: Duration = Duration::from_secs(5 * 60);

    fn is_expired(&self, now: Instant) -> bool {
        self.last_scheduled_dial_at
            .is_none_or(|at| now.saturating_duration_since(at) >= Self::STABLE)
    }

    /// Delay before the next reconnect: [`Self::BASE`], doubled for each
    /// failure in a row, capped at [`Self::MAX`], plus up to 25% jitter so
    /// that two peers do not keep retrying in step.
    fn next_delay<R>(&mut self, now: Instant, rng: &mut R) -> Duration
    where
        R: rand::CryptoRng,
    {
        if self.is_expired(now) {
            self.failures = 0;
        }
        let factor = 1u32.checked_shl(self.failures).unwrap_or(u32::MAX);
        let delay = Self::BASE.saturating_mul(factor).min(Self::MAX);
        let jitter = rng.random_range(0f64..=0.25);
        let delay = delay.mul_f64(1.0 + jitter);
        self.failures = self.failures.saturating_add(1);
        self.last_scheduled_dial_at = Some(now + delay);
        delay
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PendingDialKind {
    Reconnect,
    StartupKnown,
}

#[derive(Debug)]
struct PendingDial {
    abort_handle: AbortHandle,
    id: u64,
    kind: PendingDialKind,
}

#[derive(Debug)]
enum PendingDialTarget {
    KnownResolve {
        attempt: DialAttempt,
        kind: PendingDialKind,
        resolved: Result<ResolvedPeerAddress, error::ResolvePeerAddress>,
    },
    KnownResolved {
        attempt: DialAttempt,
        resolved: ResolvedPeerAddress,
    },
}

#[derive(Debug)]
pub(in crate::net) struct PendingDialReady {
    id: u64,
    peer_addr: CanonicalPeerAddress,
    target: PendingDialTarget,
}

#[derive(Debug)]
pub(in crate::net) enum DialerEvent {
    DialReady(PendingDialReady),
    Refill,
    TaskError(tokio::task::JoinError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DialBatchOutcome {
    CapacityReached,
    Completed { dialed: usize },
}

struct RefillCandidates {
    untried: Vec<CanonicalSocketAddr>,
    verified: Vec<CanonicalSocketAddr>,
}

pub(in crate::net) struct Dialer {
    env: Env<heed::WithoutTls>,
    net: Net,
    next_dial_id: u64,
    pending: HashMap<CanonicalPeerAddress, PendingDial>,
    pending_spawner: join_set::Spawner<PendingDialReady>,
    reconnect_backoff: HashMap<CanonicalPeerAddress, ReconnectBackoff>,
    rng: ChaCha20Rng,
}

impl Dialer {
    const MAX_RECONNECT_BACKOFFS: usize = 256;
    const OUTBOUND_REFILL_INTERVAL: Duration = Duration::from_secs(10);
    const RECONNECT_DELAY: Duration = Duration::from_secs(10);

    pub(in crate::net) fn new(
        net: Net,
        env: Env<heed::WithoutTls>,
        rng: ChaCha20Rng,
    ) -> (Self, BoxStream<'static, DialerEvent>) {
        let (pending_spawner, pending_rx) = join_set::new();
        let pending_stream = pending_rx.filter_map(async |res| match res {
            Ok(ready) => Some(DialerEvent::DialReady(ready)),
            Err(err) if err.is_cancelled() => None,
            Err(err) => Some(DialerEvent::TaskError(err)),
        });
        let refill_stream = {
            let mut ticker = interval(Self::OUTBOUND_REFILL_INTERVAL);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            IntervalStream::new(ticker).map(|_| DialerEvent::Refill)
        };
        let stream =
            stream::select_all([pending_stream.boxed(), refill_stream.boxed()])
                .boxed();
        let dialer = Self {
            env,
            net,
            next_dial_id: 0,
            pending: HashMap::new(),
            pending_spawner,
            reconnect_backoff: HashMap::new(),
            rng,
        };
        (dialer, stream)
    }

    fn reserved_outbound_slots(&self) -> usize {
        self.pending
            .values()
            .filter(|entry| match entry.kind {
                PendingDialKind::Reconnect => false,
                PendingDialKind::StartupKnown => true,
            })
            .count()
    }

    fn is_pending_dial(&self, addr: CanonicalSocketAddr) -> bool {
        self.pending.contains_key(&CanonicalPeerAddress::from(addr))
    }

    fn cancel_pending(&mut self, peer_addr: &CanonicalPeerAddress) {
        if let Some(entry) = self.pending.remove(peer_addr) {
            entry.abort_handle.abort();
        }
    }

    fn next_id(&mut self) -> u64 {
        let id = self.next_dial_id;
        self.next_dial_id = self.next_dial_id.wrapping_add(1);
        id
    }

    fn is_known_peer(
        &self,
        peer_addr: &CanonicalPeerAddress,
    ) -> Result<bool, error::FatalError> {
        let rotxn = self.env.read_txn().map_err(EnvError::from)?;
        Ok(self
            .net
            .known_peers
            .contains_key(&rotxn, peer_addr)
            .map_err(DbError::from)?)
    }

    fn schedule_known_resolve(
        &mut self,
        peer_addr: CanonicalPeerAddress,
        attempt: DialAttempt,
        kind: PendingDialKind,
        delay: Duration,
    ) {
        let () = self.cancel_pending(&peer_addr);
        let id = self.next_id();
        let dns_resolver = Arc::clone(&self.net.dns_resolver);
        let ip_families = self.net.ip_families;
        let task_peer_addr = peer_addr.clone();
        if let Some(abort_handle) = self.pending_spawner.spawn(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            tracing::trace!("resolving known peer address at {task_peer_addr}");
            let resolved = resolve_peer_address_for_families(
                &dns_resolver,
                ip_families,
                task_peer_addr.as_peer_address().clone(),
            )
            .await;
            PendingDialReady {
                id,
                peer_addr: task_peer_addr,
                target: PendingDialTarget::KnownResolve {
                    attempt,
                    kind,
                    resolved,
                },
            }
        }) {
            let _prev = self.pending.insert(
                peer_addr,
                PendingDial {
                    abort_handle,
                    id,
                    kind,
                },
            );
        }
    }

    fn schedule_known_resolved(
        &mut self,
        peer_addr: CanonicalPeerAddress,
        resolved: ResolvedPeerAddress,
        attempt: DialAttempt,
        delay: Duration,
    ) {
        let () = self.cancel_pending(&peer_addr);
        let id = self.next_id();
        let task_peer_addr = peer_addr.clone();
        if let Some(abort_handle) = self.pending_spawner.spawn(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            PendingDialReady {
                id,
                peer_addr: task_peer_addr,
                target: PendingDialTarget::KnownResolved { attempt, resolved },
            }
        }) {
            let _prev = self.pending.insert(
                peer_addr,
                PendingDial {
                    abort_handle,
                    id,
                    kind: PendingDialKind::Reconnect,
                },
            );
        }
    }

    fn next_reconnect_delay(
        &mut self,
        peer_addr: CanonicalPeerAddress,
        now: Instant,
    ) -> Duration {
        if !self.reconnect_backoff.contains_key(&peer_addr)
            && self.reconnect_backoff.len() >= Self::MAX_RECONNECT_BACKOFFS
        {
            self.reconnect_backoff
                .retain(|_, backoff| !backoff.is_expired(now));
            while self.reconnect_backoff.len() >= Self::MAX_RECONNECT_BACKOFFS {
                let oldest = self
                    .reconnect_backoff
                    .iter()
                    .min_by_key(|(_, backoff)| backoff.last_scheduled_dial_at)
                    .map(|(addr, _)| addr.clone());
                if let Some(oldest_addr) = oldest {
                    let _removed = self.reconnect_backoff.remove(&oldest_addr);
                } else {
                    break;
                }
            }
        }
        self.reconnect_backoff
            .entry(peer_addr)
            .or_default()
            .next_delay(now, &mut self.rng)
    }

    fn schedule_known_retry(
        &mut self,
        peer_addr: CanonicalPeerAddress,
        resolved: Option<ResolvedPeerAddress>,
        now: Instant,
    ) -> Result<(), error::FatalError> {
        if !self.is_known_peer(&peer_addr)? {
            return Ok(());
        }
        let delay = self.next_reconnect_delay(peer_addr.clone(), now);
        tracing::info!(
            %peer_addr,
            ?delay,
            "reconnecting to peer after delay"
        );
        match (peer_addr.host(), resolved) {
            (url::Host::Domain(_), _) | (_, None) => {
                let () = self.schedule_known_resolve(
                    peer_addr,
                    DialAttempt::Reconnect,
                    PendingDialKind::Reconnect,
                    delay,
                );
            }
            (url::Host::Ipv4(_) | url::Host::Ipv6(_), Some(resolved)) => {
                let () = self.schedule_known_resolved(
                    peer_addr,
                    resolved,
                    DialAttempt::Reconnect,
                    delay,
                );
            }
        }
        Ok(())
    }

    /// Enqueue DNS resolution tasks for all configured `known_peers`.
    pub(in crate::net) fn start(&mut self) -> Result<(), error::FatalError> {
        let known_peers: Vec<CanonicalPeerAddress> = {
            let rotxn = self.env.read_txn().map_err(EnvError::from)?;
            self.net
                .known_peers
                .iter_keys(&rotxn)
                .map_err(DbError::from)?
                .collect()
                .map_err(DbError::from)?
        };
        for peer_addr in known_peers {
            let () = self.schedule_known_resolve(
                peer_addr,
                DialAttempt::Initial,
                PendingDialKind::StartupKnown,
                Duration::ZERO,
            );
        }
        Ok(())
    }

    fn dial_from_iter(
        &mut self,
        candidates: &mut std::vec::IntoIter<CanonicalSocketAddr>,
        budget: usize,
        reserved_outbound_slots: usize,
        now: Instant,
    ) -> Result<DialBatchOutcome, error::FatalError> {
        let mut dialed = 0;
        while dialed < budget {
            let Some(addr) = candidates.next() else {
                break;
            };
            tracing::debug!(%addr, "dialing discovered peer");
            match self
                .net
                .try_dial_discovered_peer(
                    self.env.clone(),
                    addr,
                    reserved_outbound_slots,
                    now,
                )
                .into_nested()
            {
                Ok(Ok(DialOutcome::Started)) => {
                    dialed += 1;
                }
                Ok(Ok(DialOutcome::DuplicateNetGroup)) => {}
                Ok(Ok(
                    DialOutcome::ConcurrentDialLimitReached
                    | DialOutcome::OutboundSlotsFull,
                )) => {
                    return Ok(DialBatchOutcome::CapacityReached);
                }
                Ok(Err(non_fatal_err)) => {
                    let non_fatal_err: <error::DialPeer as Split>::Jfyi =
                        non_fatal_err;
                    tracing::debug!(
                        %addr,
                        "failed to dial discovered peer: {:#}",
                        ErrorChain::new(&non_fatal_err),
                    );
                    match non_fatal_err {
                        error::JfyiDialPeer::CidsExhausted => {
                            return Ok(DialBatchOutcome::CapacityReached);
                        }
                        error::JfyiDialPeer::AlreadyConnected(_)
                        | error::JfyiDialPeer::InvalidRemoteAddress(_)
                        | error::JfyiDialPeer::InvalidServerName(_)
                        | error::JfyiDialPeer::UnspecifiedPeerIp(_) => {}
                    }
                }
                Err(fatal_err) => {
                    let peer_addr = PeerAddress::from(addr);
                    return Err(error::FatalError::DialPeer {
                        peer_addr,
                        source: fatal_err.into(),
                    });
                }
            }
        }
        Ok(DialBatchOutcome::Completed { dialed })
    }

    fn collect_eligible_candidates(
        &self,
        now: Instant,
        reserved_outbound_slots: usize,
    ) -> Result<Option<RefillCandidates>, error::FatalError> {
        let rotxn = self.env.read_txn().map_err(EnvError::from)?;
        let (verified_raw, untried_raw) = {
            let discovery_pool = self.net.discovery_pool.lock();
            let mut verified = HashSet::new();
            for addr in self.net.verified_peers.addrs(&rotxn)? {
                if !discovery_pool.is_in_cooldown(addr, now) {
                    let _: bool = verified.insert(addr);
                }
            }
            let untried: HashSet<CanonicalSocketAddr> = discovery_pool
                .eligible_untried(now)
                .filter(|addr| !verified.contains(addr))
                .collect();
            (verified, untried)
        };
        let active_peers_read = self.net.active_peers.read();
        if Net::available_outbound_slots(
            &active_peers_read,
            reserved_outbound_slots,
        ) == 0
        {
            return Ok(None);
        }
        let outbound_netgroups: HashSet<NetGroup> = active_peers_read
            .iter()
            .filter_map(|(&peer_addr, handle)| {
                if !handle.is_outbound() {
                    return None;
                }
                match NetGroup::from_addr(peer_addr) {
                    NetGroup::Loopback => None,
                    group @ (NetGroup::Ipv4Prefix(_)
                    | NetGroup::Ipv6Prefix(_)) => Some(group),
                }
            })
            .collect();
        let filter_candidates = |candidates: HashSet<CanonicalSocketAddr>| -> Result<
            Vec<CanonicalSocketAddr>,
            DbError,
        > {
            let mut eligible = Vec::new();
            for addr in candidates {
                let Some(exchangeable) =
                    ExchangeableSocketAddr::local(self.net.network, addr)
                else {
                    continue;
                };
                let canonical = exchangeable.addr();
                let duplicate_netgroup = match NetGroup::from_addr(canonical) {
                    NetGroup::Loopback => false,
                    group @ (NetGroup::Ipv4Prefix(_)
                    | NetGroup::Ipv6Prefix(_)) => {
                        outbound_netgroups.contains(&group)
                    }
                };
                if duplicate_netgroup
                    || self.is_pending_dial(canonical)
                    || self
                        .net
                        .known_peers
                        .contains_key(&rotxn, &canonical.into())?
                    || !self.net.ip_families.supports(canonical)
                    || self.net.is_own_listen_addr(canonical)
                    || active_peers_read.contains_key(&canonical)
                {
                    continue;
                }
                eligible.push(canonical);
            }
            Ok(eligible)
        };
        Ok(Some(RefillCandidates {
            untried: filter_candidates(untried_raw)?,
            verified: filter_candidates(verified_raw)?,
        }))
    }

    /// Dial verified and untried candidates to fill available outbound slots.
    pub(in crate::net) fn refill(
        &mut self,
        now: Instant,
    ) -> Result<(), error::FatalError> {
        let reserved_outbound_slots = self.reserved_outbound_slots();
        let dial_budget = {
            let active_peers_read = self.net.active_peers.read();
            let available = Net::available_outbound_slots(
                &active_peers_read,
                reserved_outbound_slots,
            );
            let connecting_budget = MAX_CONCURRENT_DISCOVERED_DIALS
                .saturating_sub(Net::connecting_discovered_dials(
                    &active_peers_read,
                ));
            available.min(connecting_budget)
        };
        if dial_budget == 0 {
            return Ok(());
        }
        let Some(RefillCandidates {
            mut untried,
            mut verified,
        }) = self.collect_eligible_candidates(now, reserved_outbound_slots)?
        else {
            return Ok(());
        };
        verified.shuffle(&mut self.rng);
        untried.shuffle(&mut self.rng);
        let verified_budget = if untried.is_empty() {
            dial_budget
        } else if verified.is_empty() {
            0
        } else {
            dial_budget.div_ceil(2)
        };
        let mut verified_iter = verified.into_iter();
        let mut untried_iter = untried.into_iter();
        let mut dialed = match self.dial_from_iter(
            &mut verified_iter,
            verified_budget,
            reserved_outbound_slots,
            now,
        )? {
            DialBatchOutcome::CapacityReached => return Ok(()),
            DialBatchOutcome::Completed { dialed } => dialed,
        };
        if dialed >= dial_budget {
            return Ok(());
        }
        match self.dial_from_iter(
            &mut untried_iter,
            dial_budget.saturating_sub(dialed),
            reserved_outbound_slots,
            now,
        )? {
            DialBatchOutcome::CapacityReached => return Ok(()),
            DialBatchOutcome::Completed {
                dialed: untried_dialed,
            } => dialed += untried_dialed,
        }
        if dialed >= dial_budget {
            return Ok(());
        }
        let _outcome: DialBatchOutcome = self.dial_from_iter(
            &mut verified_iter,
            dial_budget.saturating_sub(dialed),
            reserved_outbound_slots,
            now,
        )?;
        Ok(())
    }

    fn dial_known_resolved(
        &mut self,
        peer_addr: CanonicalPeerAddress,
        resolved: ResolvedPeerAddress,
        attempt: DialAttempt,
        is_startup: bool,
        now: Instant,
    ) -> Result<(), error::FatalError> {
        if !self.is_known_peer(&peer_addr)? {
            if is_startup {
                let () = self.refill(now)?;
            }
            return Ok(());
        }
        match self
            .net
            .dial_known_peer(self.env.clone(), resolved.clone(), attempt)
            .into_nested()
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(non_fatal_err)) => {
                let non_fatal_err: <error::DialPeer as Split>::Jfyi =
                    non_fatal_err;
                match non_fatal_err {
                    error::JfyiDialPeer::AlreadyConnected(
                        error::AlreadyConnected(existing),
                    ) => {
                        let () = self.net.promote_active_peer_to_known(
                            CanonicalSocketAddr::new(existing),
                            peer_addr,
                        );
                    }
                    error::JfyiDialPeer::CidsExhausted => {
                        tracing::warn!(
                            %peer_addr,
                            "failed to dial known peer: {:#}",
                            ErrorChain::new(&non_fatal_err),
                        );
                        let () = self.schedule_known_retry(
                            peer_addr,
                            Some(resolved),
                            now,
                        )?;
                    }
                    error::JfyiDialPeer::InvalidServerName(_) => {
                        tracing::error!(
                            %peer_addr,
                            "failed to dial known peer: {:#}",
                            ErrorChain::new(&non_fatal_err),
                        );
                    }
                    error::JfyiDialPeer::InvalidRemoteAddress(_)
                    | error::JfyiDialPeer::UnspecifiedPeerIp(_) => {
                        tracing::error!(
                            %peer_addr,
                            "failed to dial known peer: {:#}",
                            ErrorChain::new(&non_fatal_err),
                        );
                        if let (_, Some(next_resolved)) =
                            resolved.pop_first_ip_addr()
                        {
                            let () = self.schedule_known_resolved(
                                peer_addr,
                                next_resolved,
                                attempt,
                                Duration::ZERO,
                            );
                        } else {
                            match peer_addr.host() {
                                url::Host::Domain(_) => {
                                    let () = self.schedule_known_retry(
                                        peer_addr, None, now,
                                    )?;
                                }
                                url::Host::Ipv4(_) | url::Host::Ipv6(_) => {}
                            }
                        }
                    }
                }
                if is_startup {
                    let () = self.refill(now)?;
                }
                Ok(())
            }
            Err(fatal_err) => Err(error::FatalError::DialPeer {
                peer_addr: peer_addr.into_peer_address(),
                source: fatal_err.into(),
            }),
        }
    }

    fn handle_dial_ready(
        &mut self,
        ready: PendingDialReady,
        now: Instant,
    ) -> Result<(), error::FatalError> {
        let PendingDialReady {
            id,
            peer_addr,
            target,
        } = ready;
        if self
            .pending
            .get(&peer_addr)
            .is_none_or(|entry| entry.id != id)
        {
            return Ok(());
        }
        let _removed = self.pending.remove(&peer_addr);
        match target {
            PendingDialTarget::KnownResolve {
                attempt,
                kind,
                resolved,
            } => {
                let is_startup = match kind {
                    PendingDialKind::Reconnect => false,
                    PendingDialKind::StartupKnown => true,
                };
                match resolved {
                    Ok(resolved) => self.dial_known_resolved(
                        peer_addr, resolved, attempt, is_startup, now,
                    ),
                    Err(dns_err) => {
                        tracing::error!(
                            %peer_addr,
                            "DNS resolution for known peer failed: {:#}",
                            ErrorChain::new(&dns_err),
                        );
                        let () =
                            self.schedule_known_retry(peer_addr, None, now)?;
                        if is_startup {
                            let () = self.refill(now)?;
                        }
                        Ok(())
                    }
                }
            }
            PendingDialTarget::KnownResolved { attempt, resolved } => self
                .dial_known_resolved(peer_addr, resolved, attempt, false, now),
        }
    }

    pub(in crate::net) fn handle_event(
        &mut self,
        event: DialerEvent,
    ) -> Result<(), error::FatalError> {
        let now = Instant::now();
        match event {
            DialerEvent::DialReady(ready) => self.handle_dial_ready(ready, now),
            DialerEvent::Refill => self.refill(now),
            DialerEvent::TaskError(err) => {
                Err(error::FatalError::DialTask(err))
            }
        }
    }

    pub(in crate::net) fn on_peer_verified(
        &mut self,
        key: ConnectionKey,
    ) -> Result<(), error::FatalError> {
        self.net.on_peer_verified(&self.env, key, &mut self.rng)
    }

    pub(in crate::net) fn on_peers_discovered(
        &mut self,
        from_peer: CanonicalSocketAddr,
        candidates: HashSet<CanonicalSocketAddr>,
    ) -> Result<(), error::FatalError> {
        let now = Instant::now();
        let inserted = self.net.add_untried_peers(
            &self.env,
            from_peer,
            candidates,
            now,
            &mut self.rng,
        )?;
        if inserted > 0 {
            let () = self.refill(now)?;
        }
        Ok(())
    }

    pub(in crate::net) fn on_peer_error(
        &mut self,
        key: ConnectionKey,
        err: peer::ConnectionError,
        resolved_peer_addr: ResolvedPeerAddress,
    ) -> Result<(), error::FatalError> {
        let err_msg = format!("{:#}", ErrorChain::new(&err));
        tracing::error!(
            %key,
            err = err_msg,
            "Peer connection error",
        );
        let Some(handle) = self.net.remove_active_peer_if(key) else {
            return Ok(());
        };
        let direction = handle.direction.clone();
        let heartbeat_verified = handle.heartbeat_verified();
        let received_msg_successfully = handle.received_msg_successfully();
        drop(handle);
        let may_reconnect = err.may_reconnect();
        let now = Instant::now();
        match direction {
            ConnectionDirection::Inbound => {
                if !may_reconnect {
                    let () =
                        self.net.forget_discovered_peer(&self.env, key.addr)?;
                }
                // Leave reconnecting to the dialer. An inbound peer's source
                // address may be a NAT mapping rather than a listening
                // endpoint.
                tracing::debug!(
                    %key,
                    "inbound peer disconnected, not reconnecting"
                );
                Ok(())
            }
            ConnectionDirection::Outbound {
                source: DialSource::Discovered,
            } => {
                let fallback = CanonicalPeerAddress::from(key.addr);
                if self.is_known_peer(&fallback)? {
                    if !may_reconnect {
                        let () = self
                            .net
                            .forget_discovered_peer(&self.env, key.addr)?;
                        let () = self.cancel_pending(&fallback);
                        let _removed = self.reconnect_backoff.remove(&fallback);
                    } else {
                        let () =
                            self.schedule_known_retry(fallback, None, now)?;
                    }
                } else if !may_reconnect {
                    let () =
                        self.net.forget_discovered_peer(&self.env, key.addr)?;
                } else if !heartbeat_verified {
                    let () = self.net.record_discovered_dial_failure(
                        &self.env, key.addr, now,
                    )?;
                } else {
                    let () = self
                        .net
                        .discovery_pool
                        .lock()
                        .record_cooldown(key.addr, now);
                }
                let () = self.refill(now)?;
                Ok(())
            }
            ConnectionDirection::Outbound {
                source: DialSource::Known { peer_addr, .. },
            } => {
                if !may_reconnect {
                    let () = self.cancel_pending(&peer_addr);
                    let _removed = self.reconnect_backoff.remove(&peer_addr);
                } else if !received_msg_successfully
                    && let (_, Some(next_resolved_addr)) =
                        resolved_peer_addr.clone().pop_first_ip_addr()
                {
                    if self.is_known_peer(&peer_addr)? {
                        let () = self.schedule_known_resolved(
                            peer_addr,
                            next_resolved_addr,
                            DialAttempt::Initial,
                            Self::RECONNECT_DELAY,
                        );
                    }
                } else {
                    let () = self.schedule_known_retry(
                        peer_addr,
                        Some(resolved_peer_addr),
                        now,
                    )?;
                }
                let () = self.refill(now)?;
                Ok(())
            }
        }
    }

    pub(in crate::net) fn on_peer_closed(
        &mut self,
        key: ConnectionKey,
    ) -> Result<(), error::FatalError> {
        let Some(handle) = self.net.remove_active_peer_if(key) else {
            return Ok(());
        };
        let direction = handle.direction.clone();
        let heartbeat_verified = handle.heartbeat_verified();
        drop(handle);
        let now = Instant::now();
        match direction {
            ConnectionDirection::Inbound => Ok(()),
            ConnectionDirection::Outbound {
                source: DialSource::Discovered,
            } => {
                let fallback = CanonicalPeerAddress::from(key.addr);
                if self.is_known_peer(&fallback)? {
                    let () = self.schedule_known_retry(fallback, None, now)?;
                } else if !heartbeat_verified {
                    let () = self.net.record_discovered_dial_failure(
                        &self.env, key.addr, now,
                    )?;
                } else {
                    let () = self
                        .net
                        .discovery_pool
                        .lock()
                        .record_cooldown(key.addr, now);
                }
                let () = self.refill(now)?;
                Ok(())
            }
            ConnectionDirection::Outbound {
                source: DialSource::Known { peer_addr, .. },
            } => {
                let () = self.schedule_known_retry(peer_addr, None, now)?;
                let () = self.refill(now)?;
                Ok(())
            }
        }
    }

    pub(in crate::net) fn on_peer_connected(
        &mut self,
        peer_addr: CanonicalPeerAddress,
    ) {
        let () = self.cancel_pending(&peer_addr);
        let _removed = self.reconnect_backoff.remove(&peer_addr);
    }

    pub(in crate::net) fn on_peer_disconnected(
        &mut self,
        was_outbound: bool,
    ) -> Result<(), error::FatalError> {
        if was_outbound {
            let () = self.refill(Instant::now())?;
        }
        Ok(())
    }

    pub(in crate::net) fn on_peer_forgotten(
        &mut self,
        peer_addr: CanonicalPeerAddress,
    ) {
        let () = self.cancel_pending(&peer_addr);
        let _removed = self.reconnect_backoff.remove(&peer_addr);
    }

    pub(in crate::net) fn on_peer_rejected(
        &mut self,
        peer_addr: CanonicalPeerAddress,
        was_outbound: bool,
    ) -> Result<(), error::FatalError> {
        let () = self.cancel_pending(&peer_addr);
        let _removed = self.reconnect_backoff.remove(&peer_addr);
        if was_outbound {
            let () = self.refill(Instant::now())?;
        }
        Ok(())
    }
}

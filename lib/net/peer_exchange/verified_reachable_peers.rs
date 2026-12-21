//! Persistent LMDB store of peer addresses verified reachable via peer
//! exchange (outbound connect + accepted initial heartbeat; does not
//! authenticate peer identity).

use std::{collections::HashSet, time::SystemTime};

use fallible_iterator::FallibleIterator;
use heed::types::SerdeBincode;
use sneed::{DatabaseUnique, DbError, Env, RoTxn, RwTxn};

use crate::net::{CanonicalSocketAddr, peer_exchange::NetGroup};

/// Persistent LMDB store of peer addresses verified reachable via peer
/// exchange (outbound connect + accepted initial heartbeat), bounded to
/// [`Self::MAX_PEERS`] total entries and [`Self::MAX_PER_NETGROUP`] per
/// non-loopback [`NetGroup`], evicted by oldest last-reachable time.
#[derive(Clone)]
#[repr(transparent)]
pub(in crate::net) struct VerifiedReachablePeers(
    DatabaseUnique<SerdeBincode<CanonicalSocketAddr>, SerdeBincode<SystemTime>>,
);

impl VerifiedReachablePeers {
    const DB_NAME: &str = "verified_reachable_peers";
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
        last_reachable_at: SystemTime,
    ) -> Result<(), DbError> {
        self.0.put(rwtxn, &addr, &last_reachable_at)?;
        if let Some(group) = NetGroup::from_addr(addr) {
            loop {
                let mut count = 0usize;
                let mut oldest: Option<(CanonicalSocketAddr, SystemTime)> =
                    None;
                let mut iter = self.0.iter(rwtxn)?;
                while let Some((peer_addr, time)) = iter.next()? {
                    if NetGroup::from_addr(peer_addr) == Some(group) {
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

    /// Delete `addr` from `verified_reachable_peers`. Returns `true` if `addr`
    /// was present and deleted.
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
}

//! Network driver loop combining incoming handshakes, outbound dialing, and
//! peer connection lifecycle events into a stream of domain-level peer events.

use std::{collections::HashSet, net::SocketAddr};

use error_fatality::{Nested as _, Split};
use futures::{
    Stream, StreamExt as _,
    channel::mpsc,
    stream::{self, BoxStream},
};
use rand::rngs::ChaCha20Rng;
use sneed::Env;
use tokio_stream::StreamNotifyClose;

use crate::{
    net::{
        CanonicalPeerAddress, CanonicalSocketAddr, ConnectionKey,
        MAX_CONCURRENT_HANDSHAKES, Net, PeerRequest, PeerResponse,
        dialer::{Dialer, DialerEvent},
        error, peer,
    },
    types::{AuthorizedTransaction, Tip},
    util::ErrorChain,
};

/// Domain-level peer events forwarded from [`crate::net`] to the node.
#[derive(Debug)]
pub enum Event {
    NewTipReady {
        key: ConnectionKey,
        tip: Tip,
    },
    NewTransaction {
        key: ConnectionKey,
        tx: Box<AuthorizedTransaction>,
    },
    Response {
        key: ConnectionKey,
        inner: Box<(PeerResponse, PeerRequest)>,
    },
}

/// Internal commands sent from [`Net`] methods to [`Driver`].
#[derive(Debug)]
pub(in crate::net) enum DriverCommand {
    Connected(CanonicalPeerAddress),
    Disconnected {
        was_outbound: bool,
    },
    Forgotten(CanonicalPeerAddress),
    Rejected {
        peer_addr: CanonicalPeerAddress,
        was_outbound: bool,
    },
}

#[derive(Debug)]
enum DriverItem {
    AcceptConnection(
        Result<Option<SocketAddr>, <error::AcceptConnection as Split>::Fatal>,
    ),
    Command(DriverCommand),
    Dialer(DialerEvent),
    PeerInfo(Option<(ConnectionKey, Option<peer::Info>)>),
}

fn accept_connections(
    env: Env<heed::WithoutTls>,
    net: Net,
) -> BoxStream<'static, DriverItem> {
    // Handshakes run concurrently: a peer that abandons one must not keep the
    // others waiting until it times out.
    stream::unfold(Some(net), |net| async move {
        let net = net?;
        match net.next_incoming().await {
            Ok(incoming) => Some((Ok((net.clone(), incoming)), Some(net))),
            // The endpoint is gone: report it once, then end.
            Err(err) => Some((Err(err), None)),
        }
    })
    .map(move |next| {
        let env = env.clone();
        async move {
            match next {
                Ok((net, incoming)) => net.accept_incoming(env, incoming).await,
                Err(err) => Err(err),
            }
            .into_nested()
        }
    })
    .buffer_unordered(MAX_CONCURRENT_HANDSHAKES)
    .filter_map(async |item| match item {
        Ok(Ok(maybe_socket_addr)) => Some(Ok(maybe_socket_addr)),
        Ok(Err(non_fatal_err)) => {
            let non_fatal_err: <error::AcceptConnection as Split>::Jfyi =
                non_fatal_err;
            tracing::error!(
                "Failed to accept connection: {:#}",
                ErrorChain::new(&non_fatal_err)
            );
            None
        }
        Err(fatal_err) => Some(Err(fatal_err)),
    })
    .map(DriverItem::AcceptConnection)
    .boxed()
}

struct DriverState {
    dialer: Dialer,
    env: Env<heed::WithoutTls>,
    net: Net,
    started: bool,
}

impl DriverState {
    fn handle_peer_response(
        &mut self,
        key: ConnectionKey,
        request: PeerRequest,
        response: PeerResponse,
    ) -> Result<Option<Event>, error::FatalError> {
        match (request, response) {
            (PeerRequest::GetPeers(_), PeerResponse::Peers(peers)) => {
                let () = self.dialer.on_peers_discovered(
                    key.addr,
                    peers.into_iter().map(CanonicalSocketAddr::new).collect(),
                )?;
                Ok(None)
            }
            (
                request @ (PeerRequest::AnnounceListening
                | PeerRequest::AnnouncePeer(_)
                | PeerRequest::GetPeers(_)),
                response,
            )
            | (request, response @ PeerResponse::Peers(_)) => {
                tracing::warn!(
                    %key,
                    ?request,
                    ?response,
                    "Invalid peer-exchange response from peer"
                );
                if let Some((peer_addr, was_outbound)) =
                    self.net.remove_invalid_peer(&self.env, key)?
                {
                    let () = self
                        .dialer
                        .on_peer_rejected(peer_addr, was_outbound)?;
                }
                Ok(None)
            }
            (
                request @ (PeerRequest::GetBlock(_)
                | PeerRequest::GetHeaders(_)
                | PeerRequest::PushTransaction(_)),
                response @ (PeerResponse::Block(_)
                | PeerResponse::Headers(_)
                | PeerResponse::NoBlock { .. }
                | PeerResponse::NoHeader { .. }
                | PeerResponse::TransactionAccepted(_)
                | PeerResponse::TransactionRejected(_)),
            ) => Ok(Some(Event::Response {
                key,
                inner: Box::new((response, request)),
            })),
        }
    }

    fn handle_peer_info(
        &mut self,
        key: ConnectionKey,
        peer_info: peer::Info,
    ) -> Result<Option<Event>, error::FatalError> {
        tracing::trace!(%key, ?peer_info, "driver item: received peer info");
        match peer_info {
            peer::Info::Error {
                err,
                resolved_peer_addr,
            } => {
                let () =
                    self.dialer.on_peer_error(key, err, resolved_peer_addr)?;
                Ok(None)
            }
            peer::Info::HeartbeatVerified => {
                let () = self.dialer.on_peer_verified(key)?;
                Ok(None)
            }
            peer::Info::NewTipReady(tip) => {
                if !self.net.has_active_connection(key) {
                    return Ok(None);
                }
                Ok(Some(Event::NewTipReady { key, tip }))
            }
            peer::Info::NewTransaction(tx) => {
                if !self.net.has_active_connection(key) {
                    return Ok(None);
                }
                Ok(Some(Event::NewTransaction {
                    key,
                    tx: Box::new(tx),
                }))
            }
            peer::Info::PeerAnnounced(announced_addr) => {
                if !self.net.has_active_connection(key) {
                    return Ok(None);
                }
                let () = self.dialer.on_peers_discovered(
                    key.addr,
                    HashSet::from([announced_addr]),
                )?;
                Ok(None)
            }
            peer::Info::Response(boxed) => {
                if !self.net.has_active_connection(key) {
                    return Ok(None);
                }
                let (response, request) = *boxed;
                self.handle_peer_response(key, request, response)
            }
        }
    }

    fn handle_item(
        &mut self,
        item: DriverItem,
    ) -> Result<Option<Event>, error::FatalError> {
        match item {
            DriverItem::AcceptConnection(res) => {
                match res {
                    Ok(None) => {}
                    Ok(Some(addr)) => {
                        tracing::trace!(
                            %addr,
                            "accepted new incoming connection"
                        );
                    }
                    Err(fatal_err) => {
                        return Err(error::FatalError::AcceptConnection(
                            fatal_err,
                        ));
                    }
                }
                Ok(None)
            }
            DriverItem::Command(cmd) => {
                match cmd {
                    DriverCommand::Connected(peer_addr) => {
                        let () = self.dialer.on_peer_connected(peer_addr);
                    }
                    DriverCommand::Disconnected { was_outbound } => {
                        let () =
                            self.dialer.on_peer_disconnected(was_outbound)?;
                    }
                    DriverCommand::Forgotten(peer_addr) => {
                        let () = self.dialer.on_peer_forgotten(peer_addr);
                    }
                    DriverCommand::Rejected {
                        peer_addr,
                        was_outbound,
                    } => {
                        let () = self
                            .dialer
                            .on_peer_rejected(peer_addr, was_outbound)?;
                    }
                }
                Ok(None)
            }
            DriverItem::Dialer(event) => {
                let () = self.dialer.handle_event(event)?;
                Ok(None)
            }
            DriverItem::PeerInfo(None) => {
                Err(error::FatalError::PeerInfoRxClosed)
            }
            DriverItem::PeerInfo(Some((key, None))) => {
                tracing::warn!(%key, "Connection to peer closed");
                let () = self.dialer.on_peer_closed(key)?;
                Ok(None)
            }
            DriverItem::PeerInfo(Some((key, Some(peer_info)))) => {
                self.handle_peer_info(key, peer_info)
            }
        }
    }
}

/// Drives incoming handshakes, outbound dialing, and peer-exchange state for a
/// [`Net`] instance. Must be polled via [`Self::into_stream`] to make progress.
#[must_use]
pub struct Driver {
    driver_cmd_rx: mpsc::UnboundedReceiver<DriverCommand>,
    net: Net,
    peer_info_rx: mpsc::UnboundedReceiver<(ConnectionKey, Option<peer::Info>)>,
    rng: ChaCha20Rng,
}

impl Driver {
    pub(in crate::net) fn new(
        net: Net,
        peer_info_rx: mpsc::UnboundedReceiver<(
            ConnectionKey,
            Option<peer::Info>,
        )>,
        driver_cmd_rx: mpsc::UnboundedReceiver<DriverCommand>,
        rng: ChaCha20Rng,
    ) -> Self {
        Self {
            driver_cmd_rx,
            net,
            peer_info_rx,
            rng,
        }
    }

    pub fn into_stream(
        self,
        env: Env<heed::WithoutTls>,
    ) -> impl Stream<Item = Result<Event, error::FatalError>> {
        let Self {
            driver_cmd_rx,
            net,
            peer_info_rx,
            rng,
        } = self;
        let (dialer, dialer_stream) =
            Dialer::new(net.clone(), env.clone(), rng);
        let accept_stream = accept_connections(env.clone(), net.clone());
        let peer_info_stream =
            StreamNotifyClose::new(peer_info_rx).map(DriverItem::PeerInfo);
        let cmd_stream = driver_cmd_rx.map(DriverItem::Command);
        let internal_stream = stream::select_all([
            accept_stream,
            dialer_stream.map(DriverItem::Dialer).boxed(),
            peer_info_stream.boxed(),
            cmd_stream.boxed(),
        ]);
        let state = DriverState {
            dialer,
            env,
            net,
            started: false,
        };
        stream::try_unfold(
            (state, internal_stream),
            |(mut state, mut internal_stream)| async move {
                if !state.started {
                    state.started = true;
                    let () =
                        tokio::task::block_in_place(|| state.dialer.start())?;
                }
                while let Some(item) = internal_stream.next().await {
                    if let Some(event) =
                        tokio::task::block_in_place(|| state.handle_item(item))?
                    {
                        return Ok(Some((event, (state, internal_stream))));
                    }
                }
                Ok(None)
            },
        )
    }
}

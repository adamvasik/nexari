//! `libp2p` swarm driver managing `GossipSub`, `Kademlia`, `Identify`, `Ping`, and sync streams.

use futures::StreamExt;
use libp2p::gossipsub::{self, IdentTopic, TopicHash};
use libp2p::identity::Keypair;
use libp2p::kad::{self, store::MemoryStore};
use libp2p::request_response::{self, OutboundRequestId, ProtocolSupport, ResponseChannel};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{Multiaddr, PeerId, StreamProtocol, SwarmBuilder, identify, noise, ping, tcp, yamux};
use nexari_primitives::{Decode, Encode, Transaction};
use std::collections::HashSet;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::protocol::{CompactBlock, NexariSyncCodec, SyncRequest, SyncResponse};
use crate::scoring::PeerScorer;
use crate::{MAX_P2P_MESSAGE_BYTES, P2pConfig, PROTOCOL_BLOCKS, PROTOCOL_SYNC, PROTOCOL_TXS};

/// Errors produced while configuring or driving the `libp2p` swarm.
#[derive(Debug, Error)]
pub enum P2pError {
    /// Failed to construct swarm transport or sub-behaviour.
    #[error("libp2p swarm initialization error: {0}")]
    SwarmInit(String),
    /// Invalid multiaddress in listen address or bootstrap list.
    #[error("invalid multiaddress '{0}': {1}")]
    InvalidMultiaddr(String, String),
    /// Swarm channel closed unexpectedly.
    #[error("P2P swarm event loop has shut down")]
    ChannelClosed,
}

#[derive(NetworkBehaviour)]
struct NexariBehaviour {
    gossipsub: gossipsub::Behaviour,
    kademlia: kad::Behaviour<MemoryStore>,
    identify: identify::Behaviour,
    ping: ping::Behaviour,
    sync: request_response::Behaviour<NexariSyncCodec>,
}

/// Commands sent from the node orchestrator to the `P2pNode` background task.
#[derive(Debug)]
pub enum P2pCommand {
    /// Dial an external peer multiaddress.
    Dial(Multiaddr),
    /// Publish a [`CompactBlock`] on `/nexari/blocks/1.0.0`.
    BroadcastCompactBlock(Box<CompactBlock>),
    /// Publish a signed [`Transaction`] on `/nexari/txs/1.0.0`.
    BroadcastTransaction(Transaction),
    /// Issue a `/nexari/sync/1.0.0` request to `peer`.
    SendSyncRequest {
        /// Target peer identifier.
        peer: PeerId,
        /// Sync request payload.
        request: SyncRequest,
    },
    /// Send a `/nexari/sync/1.0.0` response on `channel`.
    SendSyncResponse {
        /// Inbound request channel.
        channel: ResponseChannel<SyncResponse>,
        /// Sync response payload.
        response: SyncResponse,
    },
    /// Record peer reputation adjustment and disconnect if banned.
    AdjustPeerScore {
        /// Target peer.
        peer: PeerId,
        /// Score delta (negative penalizes, positive rewards).
        delta: i32,
    },
    /// Gracefully shut down the swarm event loop.
    Shutdown,
}

/// Events emitted by the `P2pNode` background task toward the node controller.
#[derive(Debug)]
pub enum P2pEvent {
    /// Swarm began listening on a concrete multiaddress (including peer ID).
    Listening(Multiaddr),
    /// A new connection was established with `peer`.
    PeerConnected(PeerId),
    /// A peer disconnected.
    PeerDisconnected(PeerId),
    /// Received and decoded a [`CompactBlock`] over `GossipSub`.
    CompactBlockReceived {
        /// Forwarding peer ID.
        from: PeerId,
        /// Decoded compact block payload.
        compact_block: Box<CompactBlock>,
    },
    /// Received and decoded a [`Transaction`] over `GossipSub`.
    TransactionReceived {
        /// Forwarding peer ID.
        from: PeerId,
        /// Decoded transaction payload.
        tx: Transaction,
    },
    /// Inbound `/nexari/sync/1.0.0` request awaiting response on `channel`.
    SyncRequestReceived {
        /// Requesting peer ID.
        peer: PeerId,
        /// Decoded request payload.
        request: SyncRequest,
        /// Channel to respond on via [`P2pCommand::SendSyncResponse`].
        channel: ResponseChannel<SyncResponse>,
    },
    /// Response received for an outbound `/nexari/sync/1.0.0` request.
    SyncResponseReceived {
        /// Responding peer ID.
        peer: PeerId,
        /// Original request ID.
        request_id: OutboundRequestId,
        /// Decoded response payload.
        response: SyncResponse,
    },
}

/// Handle to interact with a running [`P2pNode`] swarm task.
#[derive(Debug)]
pub struct P2pHandle {
    local_peer_id: PeerId,
    cmd_tx: mpsc::Sender<P2pCommand>,
    event_rx: mpsc::Receiver<P2pEvent>,
}

impl P2pHandle {
    /// Returns the local `libp2p` [`PeerId`].
    #[must_use]
    pub fn local_peer_id(&self) -> PeerId {
        self.local_peer_id
    }

    /// Returns a clone of the command sender channel.
    #[must_use]
    pub fn command_sender(&self) -> mpsc::Sender<P2pCommand> {
        self.cmd_tx.clone()
    }

    /// Receives the next [`P2pEvent`] from the swarm loop (`None` once shut down).
    pub async fn next_event(&mut self) -> Option<P2pEvent> {
        self.event_rx.recv().await
    }

    /// Sends a [`P2pCommand`] into the swarm event loop.
    pub async fn send(&self, cmd: P2pCommand) -> Result<(), P2pError> {
        self.cmd_tx
            .send(cmd)
            .await
            .map_err(|_| P2pError::ChannelClosed)
    }

    /// Broadcasts a [`CompactBlock`] on `/nexari/blocks/1.0.0`.
    pub async fn broadcast_compact_block(&self, block: CompactBlock) -> Result<(), P2pError> {
        self.send(P2pCommand::BroadcastCompactBlock(Box::new(block)))
            .await
    }

    /// Broadcasts a [`Transaction`] on `/nexari/txs/1.0.0`.
    pub async fn broadcast_transaction(&self, tx: Transaction) -> Result<(), P2pError> {
        self.send(P2pCommand::BroadcastTransaction(tx)).await
    }

    /// Signals the swarm loop to exit cleanly.
    pub async fn shutdown(&self) -> Result<(), P2pError> {
        self.send(P2pCommand::Shutdown).await
    }
}

/// Spawns and drives the `libp2p` TCP+Noise+Yamux swarm for Nexari v2.
#[derive(Debug, Clone, Copy)]
pub struct P2pNode;

impl P2pNode {
    /// Initializes a `libp2p` swarm using `config` (generating an ephemeral keypair if `keypair` is `None`).
    pub fn spawn(config: &P2pConfig, keypair: Option<Keypair>) -> Result<P2pHandle, P2pError> {
        let local_key = keypair.unwrap_or_else(Keypair::generate_ed25519);
        let local_peer_id = local_key.public().to_peer_id();
        let network_name = config.network.to_string();

        let blocks_topic = IdentTopic::new(PROTOCOL_BLOCKS);
        let txs_topic = IdentTopic::new(PROTOCOL_TXS);

        let mut swarm = SwarmBuilder::with_existing_identity(local_key)
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .map_err(|e| P2pError::SwarmInit(e.to_string()))?
            .with_behaviour(|key| {
                let message_id_fn = |message: &gossipsub::Message| {
                    let digest = blake3::hash(&message.data);
                    gossipsub::MessageId::from(digest.as_bytes().to_vec())
                };
                let gossipsub_cfg = gossipsub::ConfigBuilder::default()
                    .heartbeat_interval(Duration::from_secs(1))
                    .validation_mode(gossipsub::ValidationMode::Strict)
                    .max_transmit_size(MAX_P2P_MESSAGE_BYTES)
                    .message_id_fn(message_id_fn)
                    .build()
                    .map_err(std::io::Error::other)?;
                let mut gossipsub = gossipsub::Behaviour::new(
                    gossipsub::MessageAuthenticity::Signed(key.clone()),
                    gossipsub_cfg,
                )
                .map_err(std::io::Error::other)?;
                gossipsub
                    .subscribe(&blocks_topic)
                    .map_err(std::io::Error::other)?;
                gossipsub
                    .subscribe(&txs_topic)
                    .map_err(std::io::Error::other)?;

                let peer_id = key.public().to_peer_id();
                let mut kademlia = kad::Behaviour::new(peer_id, MemoryStore::new(peer_id));
                kademlia.set_mode(Some(kad::Mode::Server));

                let identify_cfg =
                    identify::Config::new(format!("/nexari/{network_name}/1.0.0"), key.public());
                let identify = identify::Behaviour::new(identify_cfg);
                let ping = ping::Behaviour::default();
                let sync = request_response::Behaviour::new(
                    [(StreamProtocol::new(PROTOCOL_SYNC), ProtocolSupport::Full)],
                    request_response::Config::default(),
                );

                Ok(NexariBehaviour {
                    gossipsub,
                    kademlia,
                    identify,
                    ping,
                    sync,
                })
            })
            .map_err(|e| P2pError::SwarmInit(e.to_string()))?
            .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();

        let listen_addr_str = if config.listen_addr.is_empty() {
            format!("/ip4/0.0.0.0/tcp/{}", config.listen_port)
        } else {
            config.listen_addr.clone()
        };
        let listen_ma: Multiaddr =
            listen_addr_str
                .parse()
                .map_err(|e: libp2p::multiaddr::Error| {
                    P2pError::InvalidMultiaddr(listen_addr_str.clone(), e.to_string())
                })?;
        swarm
            .listen_on(listen_ma)
            .map_err(|e| P2pError::SwarmInit(e.to_string()))?;

        let mut dial_addrs = Vec::with_capacity(config.bootstrap_peers.len());
        for addr in &config.bootstrap_peers {
            let ma: Multiaddr = addr.parse().map_err(|e: libp2p::multiaddr::Error| {
                P2pError::InvalidMultiaddr(addr.clone(), e.to_string())
            })?;
            dial_addrs.push(ma);
        }

        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let (event_tx, event_rx) = mpsc::channel(256);

        tokio::spawn(run_swarm_loop(
            swarm,
            local_peer_id,
            blocks_topic,
            txs_topic,
            dial_addrs,
            cmd_rx,
            event_tx,
        ));

        Ok(P2pHandle {
            local_peer_id,
            cmd_tx,
            event_rx,
        })
    }
}

async fn run_swarm_loop(
    mut swarm: libp2p::Swarm<NexariBehaviour>,
    local_peer_id: PeerId,
    blocks_topic: IdentTopic,
    txs_topic: IdentTopic,
    bootstrap_addrs: Vec<Multiaddr>,
    mut cmd_rx: mpsc::Receiver<P2pCommand>,
    event_tx: mpsc::Sender<P2pEvent>,
) {
    let mut scorer = PeerScorer::new();
    let mut connected_peers: HashSet<PeerId> = HashSet::new();

    for addr in bootstrap_addrs {
        if let Err(err) = swarm.dial(addr.clone()) {
            warn!(%addr, %err, "failed to dial bootstrap peer");
        }
    }

    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break };
                if !handle_command(
                    &mut swarm,
                    &mut scorer,
                    &blocks_topic,
                    &txs_topic,
                    cmd,
                ) {
                    break;
                }
            }
            event = swarm.select_next_some() => {
                handle_swarm_event(
                    &mut swarm,
                    local_peer_id,
                    &blocks_topic.hash(),
                    &txs_topic.hash(),
                    &mut scorer,
                    &mut connected_peers,
                    &event_tx,
                    event,
                ).await;
            }
        }
    }
}

fn handle_command(
    swarm: &mut libp2p::Swarm<NexariBehaviour>,
    scorer: &mut PeerScorer,
    blocks_topic: &IdentTopic,
    txs_topic: &IdentTopic,
    cmd: P2pCommand,
) -> bool {
    match cmd {
        P2pCommand::Dial(addr) => {
            if let Err(err) = swarm.dial(addr.clone()) {
                warn!(%addr, %err, "dial failed");
            }
        }
        P2pCommand::BroadcastCompactBlock(cb) => {
            let bytes = cb.encode_to_vec();
            if let Err(err) = swarm
                .behaviour_mut()
                .gossipsub
                .publish(blocks_topic.clone(), bytes)
            {
                debug!(%err, "compact block gossipsub publish skipped");
            }
        }
        P2pCommand::BroadcastTransaction(tx) => {
            let bytes = tx.encode_to_vec();
            if let Err(err) = swarm
                .behaviour_mut()
                .gossipsub
                .publish(txs_topic.clone(), bytes)
            {
                debug!(%err, "tx gossipsub publish skipped");
            }
        }
        P2pCommand::SendSyncRequest { peer, request } => {
            swarm.behaviour_mut().sync.send_request(&peer, request);
        }
        P2pCommand::SendSyncResponse { channel, response } => {
            if swarm
                .behaviour_mut()
                .sync
                .send_response(channel, response)
                .is_err()
            {
                debug!("failed to send sync response (channel closed)");
            }
        }
        P2pCommand::AdjustPeerScore { peer, delta } => {
            let (new_score, banned) = scorer.record(peer, delta);
            if banned {
                warn!(%peer, new_score, "disconnecting banned peer");
                let _ = swarm.disconnect_peer_id(peer);
            }
        }
        P2pCommand::Shutdown => {
            info!("shutting down libp2p swarm");
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
async fn handle_swarm_event(
    swarm: &mut libp2p::Swarm<NexariBehaviour>,
    local_peer_id: PeerId,
    blocks_topic_hash: &TopicHash,
    txs_topic_hash: &TopicHash,
    scorer: &mut PeerScorer,
    connected_peers: &mut HashSet<PeerId>,
    event_tx: &mpsc::Sender<P2pEvent>,
    event: SwarmEvent<NexariBehaviourEvent>,
) {
    match event {
        SwarmEvent::NewListenAddr { mut address, .. } => {
            address.push(libp2p::multiaddr::Protocol::P2p(local_peer_id));
            let _ = event_tx.send(P2pEvent::Listening(address)).await;
        }
        SwarmEvent::ConnectionEstablished { peer_id, .. } => {
            if scorer.is_banned(&peer_id) {
                warn!(%peer_id, "rejecting connection from banned peer");
                let _ = swarm.disconnect_peer_id(peer_id);
                return;
            }
            if connected_peers.insert(peer_id) {
                let _ = event_tx.send(P2pEvent::PeerConnected(peer_id)).await;
            }
        }
        SwarmEvent::ConnectionClosed { peer_id, .. } => {
            if connected_peers.remove(&peer_id) {
                let _ = event_tx.send(P2pEvent::PeerDisconnected(peer_id)).await;
            }
        }
        SwarmEvent::Behaviour(NexariBehaviourEvent::Identify(identify::Event::Received {
            peer_id,
            info,
            ..
        })) => {
            for addr in info.listen_addrs {
                swarm.behaviour_mut().kademlia.add_address(&peer_id, addr);
            }
        }
        SwarmEvent::Behaviour(NexariBehaviourEvent::Gossipsub(gossipsub::Event::Message {
            propagation_source,
            message,
            ..
        })) => {
            handle_gossipsub_message(
                swarm,
                blocks_topic_hash,
                txs_topic_hash,
                scorer,
                event_tx,
                propagation_source,
                message,
            )
            .await;
        }
        SwarmEvent::Behaviour(NexariBehaviourEvent::Sync(request_response::Event::Message {
            peer,
            message,
            ..
        })) => match message {
            request_response::Message::Request {
                request, channel, ..
            } => {
                let _ = event_tx
                    .send(P2pEvent::SyncRequestReceived {
                        peer,
                        request,
                        channel,
                    })
                    .await;
            }
            request_response::Message::Response {
                request_id,
                response,
            } => {
                let _ = event_tx
                    .send(P2pEvent::SyncResponseReceived {
                        peer,
                        request_id,
                        response,
                    })
                    .await;
            }
        },
        _ => {}
    }
}

async fn handle_gossipsub_message(
    swarm: &mut libp2p::Swarm<NexariBehaviour>,
    blocks_topic_hash: &TopicHash,
    txs_topic_hash: &TopicHash,
    scorer: &mut PeerScorer,
    event_tx: &mpsc::Sender<P2pEvent>,
    propagation_source: PeerId,
    message: gossipsub::Message,
) {
    if &message.topic == blocks_topic_hash {
        match CompactBlock::decode_exact(&message.data) {
            Ok(compact_block) => {
                let _ = event_tx
                    .send(P2pEvent::CompactBlockReceived {
                        from: propagation_source,
                        compact_block: Box::new(compact_block),
                    })
                    .await;
            }
            Err(err) => {
                warn!(%propagation_source, %err, "malformed compact block gossip payload");
                let (_, banned) = scorer.record(propagation_source, -25);
                if banned {
                    let _ = swarm.disconnect_peer_id(propagation_source);
                }
            }
        }
    } else if &message.topic == txs_topic_hash {
        match Transaction::decode_exact(&message.data) {
            Ok(tx) => {
                let _ = event_tx
                    .send(P2pEvent::TransactionReceived {
                        from: propagation_source,
                        tx,
                    })
                    .await;
            }
            Err(err) => {
                warn!(%propagation_source, %err, "malformed tx gossip payload");
                let (_, banned) = scorer.record(propagation_source, -25);
                if banned {
                    let _ = swarm.disconnect_peer_id(propagation_source);
                }
            }
        }
    }
}

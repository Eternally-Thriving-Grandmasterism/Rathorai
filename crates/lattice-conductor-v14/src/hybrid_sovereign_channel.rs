//! Hybrid channel registry for the distributed mercy mesh.
//!
//! This module records channel endpoints and lifecycle state only.
//! It does not generate, exchange, or verify cryptographic keys.

use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq)]
pub enum ChannelStatus {
    Pending,
    Active,
    Closed,
}

#[derive(Debug, Clone)]
pub struct HybridSovereignChannel {
    pub id: String,
    pub from_organism: String,
    pub to_organism: String,
    pub status: ChannelStatus,
}

impl HybridSovereignChannel {
    pub fn new(from: &str, to: &str) -> Self {
        Self {
            id: format!("hybrid_channel_{}_{}", from, to),
            from_organism: from.into(),
            to_organism: to.into(),
            status: ChannelStatus::Pending,
        }
    }

    pub fn is_active(&self) -> bool {
        self.status == ChannelStatus::Active
    }
}

pub struct HybridSovereignChannelManager {
    channels: HashMap<String, HybridSovereignChannel>,
}

impl HybridSovereignChannelManager {
    pub fn new() -> Self {
        Self {
            channels: HashMap::new(),
        }
    }

    pub fn create_channel(&mut self, from: &str, to: &str) -> &mut HybridSovereignChannel {
        let channel = HybridSovereignChannel::new(from, to);
        let id = channel.id.clone();
        self.channels.insert(id.clone(), channel);
        self.channels.get_mut(&id).expect("just inserted")
    }

    pub fn get_active_channels(&self) -> Vec<&HybridSovereignChannel> {
        self.channels.values().filter(|c| c.is_active()).collect()
    }
}

impl Default for HybridSovereignChannelManager {
    fn default() -> Self {
        Self::new()
    }
}

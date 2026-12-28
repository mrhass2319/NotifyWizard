//! Tier 2 services: proto batch (non-HTTP protocols).

use super::{NativeFn, ParseFn};
use crate::ServiceInfo;

mod amqp;
mod aprs;
mod growl;
mod irc;
mod mqtt;
mod net;
mod rsyslog;
mod smpp;
#[cfg(test)]
mod tests;
mod xmpp;

pub(crate) const REGISTRY: &[(&ServiceInfo, ParseFn)] = &[
    (&amqp::INFO, amqp::parse),
    (&aprs::INFO, aprs::parse),
    (&growl::INFO, growl::parse),
    (&irc::INFO, irc::parse),
    (&mqtt::INFO, mqtt::parse),
    (&rsyslog::INFO, rsyslog::parse),
    (&smpp::INFO, smpp::parse),
    (&xmpp::INFO, xmpp::parse),
];

pub(crate) const NATIVE: &[NativeFn] = &[];

//! Tier 2 services: sms_b batch (SMS gateways and related messaging APIs).

use super::{NativeFn, ParseFn};
use crate::ServiceInfo;

mod common;
mod phone;

mod notifyre;
mod octopush;
mod plivo;
mod sequenzy;
mod serwersms;
mod seven;
mod sfr;
mod sinch;
mod smsc;
mod smseagle;
mod smsmanager;
mod smstunnel;
mod sparetext;
mod supabird;
mod tdcomms;
mod telesign;
mod telnyx;
mod teltonika;
mod textbee;
mod twilio;
mod unlimitedmessaging;
mod voipms;
mod vonage;

pub(crate) const REGISTRY: &[(&ServiceInfo, ParseFn)] = &[
    (&notifyre::INFO, notifyre::parse),
    (&octopush::INFO, octopush::parse),
    (&plivo::INFO, plivo::parse),
    (&seven::INFO, seven::parse),
    (&sfr::INFO, sfr::parse),
    (&sinch::INFO, sinch::parse),
    (&smsc::INFO, smsc::parse),
    (&smseagle::INFO, smseagle::parse),
    (&smsmanager::INFO, smsmanager::parse),
    (&smstunnel::INFO, smstunnel::parse),
    (&sparetext::INFO, sparetext::parse),
    (&telesign::INFO, telesign::parse),
    (&telnyx::INFO, telnyx::parse),
    (&teltonika::INFO, teltonika::parse),
    (&textbee::INFO, textbee::parse),
    (&twilio::INFO, twilio::parse),
    (&unlimitedmessaging::INFO, unlimitedmessaging::parse),
    (&voipms::INFO, voipms::parse),
    (&vonage::INFO, vonage::parse),
    (&serwersms::INFO, serwersms::parse),
    (&supabird::INFO, supabird::parse),
    (&tdcomms::INFO, tdcomms::parse),
    (&sequenzy::INFO, sequenzy::parse),
];

pub(crate) const NATIVE: &[NativeFn] = &[];

#[cfg(test)]
mod tests;

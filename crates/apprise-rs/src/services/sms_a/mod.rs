//! Tier 2 services: sms_a batch.

use super::{NativeFn, ParseFn};
use crate::ServiceInfo;

mod acs;
mod africas_talking;
mod arabybot;
mod bulksms;
mod bulkvs;
mod burstsms;
mod clawdcall;
mod clickatell;
mod clicksend;
mod cm;
mod common;
mod d7networks;
mod easysendsms;
mod eight00com;
mod exotel;
mod farazsms;
mod fortysixelks;
mod freemobile;
mod gupshup;
mod httpsms;
mod infobip;
mod kaleyra;
mod kavenegar;
mod messagebird;
mod mobilemessage;
mod msg91;
#[cfg(test)]
mod tests;

pub(crate) const REGISTRY: &[(&ServiceInfo, ParseFn)] = &[
    (&acs::INFO, acs::parse),
    (&africas_talking::INFO, africas_talking::parse),
    (&arabybot::INFO, arabybot::parse),
    (&bulksms::INFO, bulksms::parse),
    (&bulkvs::INFO, bulkvs::parse),
    (&burstsms::INFO, burstsms::parse),
    (&clawdcall::INFO, clawdcall::parse),
    (&clickatell::INFO, clickatell::parse),
    (&clicksend::INFO, clicksend::parse),
    (&cm::INFO, cm::parse),
    (&d7networks::INFO, d7networks::parse),
    (&easysendsms::INFO, easysendsms::parse),
    (&eight00com::INFO, eight00com::parse),
    (&exotel::INFO, exotel::parse),
    (&farazsms::INFO, farazsms::parse),
    (&fortysixelks::INFO, fortysixelks::parse),
    (&freemobile::INFO, freemobile::parse),
    (&gupshup::INFO, gupshup::parse),
    (&httpsms::INFO, httpsms::parse),
    (&infobip::INFO, infobip::parse),
    (&kaleyra::INFO, kaleyra::parse),
    (&kavenegar::INFO, kavenegar::parse),
    (&messagebird::INFO, messagebird::parse),
    (&mobilemessage::INFO, mobilemessage::parse),
    (&msg91::INFO, msg91::parse),
];

pub(crate) const NATIVE: &[NativeFn] = &[fortysixelks::parse_native];

//! Tier 2 services: ops batch.

use super::{NativeFn, ParseFn};
use crate::ServiceInfo;

mod amonit;
mod betterstack;
mod callmemcp;
mod common;
mod dapnet;
mod dot;
mod firehydrant;
mod flowtriq;
mod genie;
mod github;
mod goalert;
mod ifttt;
mod ilert;
mod incidentio;
mod jira;
mod lauther;
mod lfgalarm;
mod nextmsg;
mod nowlark;
mod opsgenie;
mod opsimate;
mod pagertree;
mod pingaling;
mod selfping;
mod signalgrid;
mod signl4;
mod spike;
mod splunk;
mod squadcast;
mod taskade;
mod teampager;
mod trigv;
mod vikunja;
mod xmatters;

#[cfg(test)]
mod tests;

pub(crate) const REGISTRY: &[(&ServiceInfo, ParseFn)] = &[
    (&amonit::INFO, amonit::parse),
    (&betterstack::INFO, betterstack::parse),
    (&callmemcp::INFO, callmemcp::parse),
    (&dapnet::INFO, dapnet::parse),
    (&dot::INFO, dot::parse),
    (&firehydrant::INFO, firehydrant::parse),
    (&flowtriq::INFO, flowtriq::parse),
    (&github::INFO, github::parse),
    (&goalert::INFO, goalert::parse),
    (&ifttt::INFO, ifttt::parse),
    (&ilert::INFO, ilert::parse),
    (&incidentio::INFO, incidentio::parse),
    (&jira::INFO, jira::parse),
    (&lauther::INFO, lauther::parse),
    (&lfgalarm::INFO, lfgalarm::parse),
    (&nextmsg::INFO, nextmsg::parse),
    (&nowlark::INFO, nowlark::parse),
    (&opsgenie::INFO, opsgenie::parse),
    (&opsimate::INFO, opsimate::parse),
    (&pagertree::INFO, pagertree::parse),
    (&pingaling::INFO, pingaling::parse),
    (&selfping::INFO, selfping::parse),
    (&signalgrid::INFO, signalgrid::parse),
    (&signl4::INFO, signl4::parse),
    (&spike::INFO, spike::parse),
    (&splunk::INFO, splunk::parse),
    (&squadcast::INFO, squadcast::parse),
    (&taskade::INFO, taskade::parse),
    (&teampager::INFO, teampager::parse),
    (&trigv::INFO, trigv::parse),
    (&vikunja::INFO, vikunja::parse),
    (&xmatters::INFO, xmatters::parse),
];

pub(crate) const NATIVE: &[NativeFn] = &[
    amonit::parse_native,
    firehydrant::parse_native,
    ifttt::parse_native,
    incidentio::parse_native,
    lfgalarm::parse_native,
    nextmsg::parse_native,
    spike::parse_native,
    splunk::parse_native,
    squadcast::parse_native,
    xmatters::parse_native,
];

//! Tier 2 services: chat batch.

use super::{NativeFn, ParseFn};
use crate::ServiceInfo;

mod bale;
mod beepo;
mod cliq;
mod common;
mod deltachat;
mod dingtalk;
mod feishu;
mod flock;
mod fluxer;
mod groupme;
mod guilded;
mod humhub;
mod kook;
mod lark;
mod line;
mod max;
mod nextcloud;
mod nextcloudtalk;
mod onebot;
mod qq;
mod revolt;
mod ringcentral;
mod ryver;
mod sogs;
mod stackfield;
#[cfg(test)]
mod tests;
mod twist;
mod webexteams;
mod wechat;
mod wecombot;
mod zoom;

pub(crate) const REGISTRY: &[(&ServiceInfo, ParseFn)] = &[
    (&bale::INFO, bale::parse),
    (&beepo::INFO, beepo::parse),
    (&cliq::INFO, cliq::parse),
    (&deltachat::INFO, deltachat::parse),
    (&dingtalk::INFO, dingtalk::parse),
    (&feishu::INFO, feishu::parse),
    (&flock::INFO, flock::parse),
    (&fluxer::INFO, fluxer::parse),
    (&groupme::INFO, groupme::parse),
    (&guilded::INFO, guilded::parse),
    (&humhub::INFO, humhub::parse),
    (&kook::INFO, kook::parse),
    (&lark::INFO, lark::parse),
    (&line::INFO, line::parse),
    (&max::INFO, max::parse),
    (&nextcloud::INFO, nextcloud::parse),
    (&nextcloudtalk::INFO, nextcloudtalk::parse),
    (&onebot::INFO, onebot::parse),
    (&qq::INFO, qq::parse),
    (&revolt::INFO, revolt::parse),
    (&ringcentral::INFO, ringcentral::parse),
    (&ryver::INFO, ryver::parse),
    (&sogs::INFO, sogs::parse),
    (&stackfield::INFO, stackfield::parse),
    (&twist::INFO, twist::parse),
    (&webexteams::INFO, webexteams::parse),
    (&wechat::INFO, wechat::parse),
    (&wecombot::INFO, wecombot::parse),
    (&zoom::INFO, zoom::parse),
];

pub(crate) const NATIVE: &[NativeFn] = &[
    beepo::parse_native,
    cliq::parse_native,
    flock::parse_native,
    fluxer::parse_native,
    guilded::parse_native,
    kook::parse_native,
    lark::parse_native,
    qq::parse_native,
    ryver::parse_native,
    stackfield::parse_native,
    webexteams::parse_native,
    wecombot::parse_native,
    zoom::parse_native,
];

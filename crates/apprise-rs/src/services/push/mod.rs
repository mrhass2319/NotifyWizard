//! Tier 2 services: push batch.

use super::{NativeFn, ParseFn};
use crate::ServiceInfo;

mod common;
#[cfg(test)]
mod tests;

mod anypush;
mod apprise_api;
mod chanify;
mod echonotify;
mod gorush;
mod hook2push;
mod join;
mod kumulos;
mod notica;
mod notifiarr;
mod notifico;
mod notifly;
mod notifyapp;
mod one_signal;
mod opush;
mod parseplatform;
mod pinglet;
mod pingram;
mod prowl;
mod pushdeer;
mod pushed;
mod pushjet;
mod pushme;
mod pushplus;
mod pushsafer;
mod pushward;
mod pushy;
mod serverchan;
mod simplepush;
mod spugpush;
mod streamlabs;
mod techuluspush;
mod wirepusher;
mod wpush;

pub(crate) const REGISTRY: &[(&ServiceInfo, ParseFn)] = &[
    (&anypush::INFO, anypush::parse),
    (&apprise_api::INFO, apprise_api::parse),
    (&chanify::INFO, chanify::parse),
    (&echonotify::INFO, echonotify::parse),
    (&gorush::INFO, gorush::parse),
    (&hook2push::INFO, hook2push::parse),
    (&join::INFO, join::parse),
    (&kumulos::INFO, kumulos::parse),
    (&notica::INFO, notica::parse),
    (&notifiarr::INFO, notifiarr::parse),
    (&notifico::INFO, notifico::parse),
    (&notifly::INFO, notifly::parse),
    (&notifyapp::INFO, notifyapp::parse),
    (&one_signal::INFO, one_signal::parse),
    (&opush::INFO, opush::parse),
    (&parseplatform::INFO, parseplatform::parse),
    (&pinglet::INFO, pinglet::parse),
    (&pingram::INFO, pingram::parse),
    (&prowl::INFO, prowl::parse),
    (&pushdeer::INFO, pushdeer::parse),
    (&pushed::INFO, pushed::parse),
    (&pushjet::INFO, pushjet::parse),
    (&pushme::INFO, pushme::parse),
    (&pushplus::INFO, pushplus::parse),
    (&pushsafer::INFO, pushsafer::parse),
    (&pushward::INFO, pushward::parse),
    (&pushy::INFO, pushy::parse),
    (&serverchan::INFO, serverchan::parse),
    (&simplepush::INFO, simplepush::parse),
    (&spugpush::INFO, spugpush::parse),
    (&streamlabs::INFO, streamlabs::parse),
    (&techuluspush::INFO, techuluspush::parse),
    (&wirepusher::INFO, wirepusher::parse),
    (&wpush::INFO, wpush::parse),
];

pub(crate) const NATIVE: &[NativeFn] = &[
    anypush::parse_native,
    hook2push::parse_native,
    notica::parse_native,
    notifico::parse_native,
    notifyapp::parse_native,
    opush::parse_native,
    pushplus::parse_native,
    spugpush::parse_native,
    wpush::parse_native,
];

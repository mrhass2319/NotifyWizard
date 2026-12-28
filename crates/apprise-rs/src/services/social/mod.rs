//! Tier 2 services: social batch.

use super::{NativeFn, ParseFn};
use crate::ServiceInfo;

mod bluesky;
mod callmebot;
mod common;
mod emby;
mod enigma2;
mod evolution;
mod instagram;
mod jellyfin;
mod kakaotalk;
mod kodi;
mod lametric;
mod mastodon;
mod misskey;
mod nip44;
mod nostr;
mod reddit;
mod synology;
mod threema;
mod twitter;
mod viber;
mod vk;
mod waha;
mod wayvz;
mod whapi;
mod whatsapp;
mod ws;
mod wxpusher;
mod youlmk;
mod zalo;

pub(crate) const REGISTRY: &[(&ServiceInfo, ParseFn)] = &[
    (&nostr::INFO, nostr::parse),
    (&lametric::INFO, lametric::parse),
    (&callmebot::INFO, callmebot::parse),
    (&vk::INFO, vk::parse),
    (&instagram::INFO, instagram::parse),
    (&twitter::INFO, twitter::parse),
    (&reddit::INFO, reddit::parse),
    (&bluesky::INFO, bluesky::parse),
    (&mastodon::INFO, mastodon::parse),
    (&misskey::INFO, misskey::parse),
    (&synology::INFO, synology::parse),
    (&kodi::INFO, kodi::parse),
    (&kakaotalk::INFO, kakaotalk::parse),
    (&jellyfin::INFO, jellyfin::parse),
    (&enigma2::INFO, enigma2::parse),
    (&emby::INFO, emby::parse),
    (&evolution::INFO, evolution::parse),
    (&threema::INFO, threema::parse),
    (&viber::INFO, viber::parse),
    (&waha::INFO, waha::parse),
    (&wayvz::INFO, wayvz::parse),
    (&whapi::INFO, whapi::parse),
    (&whatsapp::INFO, whatsapp::parse),
    (&wxpusher::INFO, wxpusher::parse),
    (&youlmk::INFO, youlmk::parse),
    (&zalo::INFO, zalo::parse),
];

pub(crate) const NATIVE: &[NativeFn] = &[youlmk::parse_native, callmebot::parse_native, lametric::parse_native];

#[cfg(test)]
mod tests;

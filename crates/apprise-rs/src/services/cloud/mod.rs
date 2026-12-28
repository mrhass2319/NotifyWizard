//! Tier 2 services: cloud batch (email APIs, AWS, Microsoft 365, FCM, Web Push).

use super::{NativeFn, ParseFn};
use crate::ServiceInfo;

mod common;
mod sigv4;

mod awswhatsapp;
mod ses;
mod sns;

mod brevo;
mod fcm;
mod groundmail;
mod mailersend;
mod mailgun;
mod office365;
mod postmark;
mod resend;
mod sendgrid;
mod sendpulse;
mod smtp2go;
mod sparkpost;
mod vapid;

#[cfg(test)]
mod tests;

pub(crate) const REGISTRY: &[(&ServiceInfo, ParseFn)] = &[
    (&awswhatsapp::INFO, awswhatsapp::parse),
    (&brevo::INFO, brevo::parse),
    (&mailgun::INFO, mailgun::parse),
    (&smtp2go::INFO, smtp2go::parse),
    (&ses::INFO, ses::parse),
    (&sns::INFO, sns::parse),
    (&sparkpost::INFO, sparkpost::parse),
    (&fcm::INFO, fcm::parse),
    (&groundmail::INFO, groundmail::parse),
    (&mailersend::INFO, mailersend::parse),
    (&office365::INFO, office365::parse),
    (&postmark::INFO, postmark::parse),
    (&resend::INFO, resend::parse),
    (&sendgrid::INFO, sendgrid::parse),
    (&sendpulse::INFO, sendpulse::parse),
    (&vapid::INFO, vapid::parse),
];

pub(crate) const NATIVE: &[NativeFn] = &[];

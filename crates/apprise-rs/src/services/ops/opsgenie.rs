//! Opsgenie alerts. Ported from Apprise `opsgenie.py`.

use async_trait::async_trait;

use super::super::*;
use super::genie::Genie;
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "opsgenie",
    name: "Opsgenie",
    schemas: &["opsgenie"],
    docs_url: "https://appriseit.com/services/opsgenie/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(15000),
    example: "opsgenie://{apikey}/{target}",
};

pub(crate) struct Opsgenie(pub(crate) Genie);

impl Opsgenie {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        Genie::from_url(url, "opsgenie", "https://api.opsgenie.com/v2/alerts", "https://api.eu.opsgenie.com/v2/alerts")
            .map(Self)
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Opsgenie::from_url(url)?))
}

#[async_trait]
impl Notifier for Opsgenie {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        self.0.redacted_url()
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![self.0.host()]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        self.0.send(transport, message).await
    }
}

//! Jira (JSM Ops) alerts. Ported from Apprise `jira.py`.

use async_trait::async_trait;

use super::super::*;
use super::genie::Genie;
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "jira",
    name: "Jira (JSM Ops)",
    schemas: &["jira"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_jira",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(15000),
    example: "jira://{apikey}/{target}",
};

pub(crate) struct Jira(pub(crate) Genie);

impl Jira {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        Genie::from_url(
            url,
            "jira",
            "https://api.atlassian.com/jsm/ops/integration/v2/alerts",
            "https://api.atlassian.com/jsm/ops/integration/v2/alerts",
        )
        .map(Self)
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Jira::from_url(url)?))
}

#[async_trait]
impl Notifier for Jira {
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

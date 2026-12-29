//! Executes newsletter data-collection jobs handed out by the hub.
//!
//! Each job runs at most once per connector: completed job ids are persisted
//! (bounded) and jobs already in flight are skipped. Delivery failures are
//! retried with backoff and, after a cooldown, on a later config refresh.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shared_types::{NewsletterJob, NewsletterReport};

use crate::config::{ActiveSource, SourceMap};
use crate::hub_client::{HubClient, HubError};
use crate::poller::{build_client, spec_for};

pub const DONE_COLLECTION: &str = "connector/newsletter_done";
const DONE_ID: &str = "done";
const DONE_MAX: usize = 500;
const JOB_ID_MAX: usize = 200;
const JOB_TIMEOUT: Duration = Duration::from_secs(120);
const DELIVERY_ATTEMPTS: u32 = 4;
const RETRY_COOLDOWN: Duration = Duration::from_secs(600);

/// Persistence for completed job ids.
#[async_trait::async_trait]
pub trait DoneStore: Send + Sync {
    async fn load(&self) -> anyhow::Result<Vec<String>>;
    async fn save(&self, ids: &[String]) -> anyhow::Result<()>;
}

#[async_trait::async_trait]
impl DoneStore for objstore::Store {
    async fn load(&self) -> anyhow::Result<Vec<String>> {
        Ok(self.get::<Vec<String>>(DONE_COLLECTION, DONE_ID).await?.map(|v| v.value).unwrap_or_default())
    }
    async fn save(&self, ids: &[String]) -> anyhow::Result<()> {
        self.put(DONE_COLLECTION, DONE_ID, &ids.to_vec()).await?;
        Ok(())
    }
}

/// Where reports go (the hub in production).
#[async_trait::async_trait]
pub trait ReportSink: Send + Sync {
    async fn deliver(&self, report: &NewsletterReport) -> Result<(), HubError>;
}

#[async_trait::async_trait]
impl ReportSink for HubClient {
    async fn deliver(&self, report: &NewsletterReport) -> Result<(), HubError> {
        self.post_newsletter(report).await
    }
}

/// Error text safe to show in the hub UI (no URLs, keys or upstream bodies).
pub fn sanitize_error(e: &adapters::AdapterError) -> String {
    use adapters::AdapterError::*;
    match e {
        Unsupported(_) => "not supported for this app".into(),
        Malformed(_) => "upstream returned an unexpected response".into(),
        // These Display texts are fixed or carry an already-sanitized upstream reason.
        Unauthorized | Forbidden(_) | LoginBackoff { .. } | ApiKeyExpired => e.to_string(),
        Unreachable(_) => "upstream unreachable".into(),
        Status(code) => format!("upstream returned status {code}"),
    }
}

/// Collect one job's data. Never fails: errors become `report.error`.
pub async fn collect(src: &ActiveSource, job: &NewsletterJob, timeout: Duration) -> NewsletterReport {
    let mut report = NewsletterReport {
        job_id: job.job_id.clone(),
        source_id: job.source_id.clone(),
        app: src.cfg.app,
        sections: Vec::new(),
        error: None,
    };
    let (client, spec) = match build_client(src.cfg.tls_insecure).and_then(|c| Ok((c, spec_for(src)?))) {
        Ok(v) => v,
        Err(_) => {
            report.error = Some("invalid source configuration".into());
            return report;
        }
    };
    match tokio::time::timeout(timeout, adapters::newsletter(&client, &spec, job)).await {
        Ok(Ok(sections)) => report.sections = sections,
        Ok(Err(e)) => {
            tracing::warn!(source_id = %spec.id, job_id = %job.job_id, error = %e, "newsletter collection failed");
            report.error = Some(sanitize_error(&e));
        }
        Err(_) => {
            tracing::warn!(source_id = %spec.id, job_id = %job.job_id, "newsletter collection timed out");
            report.error = Some("timed out".into());
        }
    }
    report
}

#[derive(Default)]
struct RunnerState {
    done: VecDeque<String>,
    in_flight: HashSet<String>,
    failed_at: HashMap<String, Instant>,
}

pub struct NewsletterRunner {
    state: Mutex<RunnerState>,
    store: Arc<dyn DoneStore>,
    sink: Arc<dyn ReportSink>,
    backoff: Duration,
    timeout: Duration,
}

impl NewsletterRunner {
    pub async fn new(store: Arc<dyn DoneStore>, sink: Arc<dyn ReportSink>) -> Arc<Self> {
        Self::with_timing(store, sink, Duration::from_secs(2), JOB_TIMEOUT).await
    }

    pub async fn with_timing(
        store: Arc<dyn DoneStore>,
        sink: Arc<dyn ReportSink>,
        backoff: Duration,
        timeout: Duration,
    ) -> Arc<Self> {
        let mut done: VecDeque<String> = match store.load().await {
            Ok(ids) => ids.into(),
            Err(e) => {
                tracing::warn!(error = %e, "could not load completed newsletter jobs");
                VecDeque::new()
            }
        };
        while done.len() > DONE_MAX {
            done.pop_front();
        }
        Arc::new(Self { state: Mutex::new(RunnerState { done, ..Default::default() }), store, sink, backoff, timeout })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RunnerState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    pub fn is_done(&self, job_id: &str) -> bool {
        self.lock().done.iter().any(|d| d == job_id)
    }

    /// Start every pending job whose source is enabled on this connector.
    pub fn dispatch(
        self: &Arc<Self>,
        jobs: Vec<NewsletterJob>,
        sources: &SourceMap,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        let mut handles = Vec::new();
        for job in jobs {
            if job.job_id.is_empty() || job.job_id.len() > JOB_ID_MAX {
                continue;
            }
            let Some(src) = sources.get(&job.source_id).filter(|s| s.cfg.enabled).cloned() else { continue };
            {
                let mut st = self.lock();
                if st.done.contains(&job.job_id) || st.in_flight.contains(&job.job_id) {
                    continue;
                }
                if st.failed_at.get(&job.job_id).is_some_and(|t| t.elapsed() < RETRY_COOLDOWN) {
                    continue;
                }
                st.in_flight.insert(job.job_id.clone());
            }
            let this = self.clone();
            handles.push(tokio::spawn(async move { this.run(src, job).await }));
        }
        handles
    }

    async fn run(self: Arc<Self>, src: Arc<ActiveSource>, job: NewsletterJob) {
        let report = collect(&src, &job, self.timeout).await;
        let delivered = self.deliver(&report).await;
        let snapshot = {
            let mut st = self.lock();
            st.in_flight.remove(&job.job_id);
            if delivered {
                st.failed_at.remove(&job.job_id);
                st.done.push_back(job.job_id.clone());
                while st.done.len() > DONE_MAX {
                    st.done.pop_front();
                }
                Some(st.done.iter().cloned().collect::<Vec<_>>())
            } else {
                if st.failed_at.len() >= DONE_MAX {
                    st.failed_at.retain(|_, t| t.elapsed() < RETRY_COOLDOWN);
                }
                st.failed_at.insert(job.job_id.clone(), Instant::now());
                None
            }
        };
        if let Some(ids) = snapshot {
            if let Err(e) = self.store.save(&ids).await {
                tracing::warn!(error = %e, "could not persist completed newsletter jobs");
            }
        }
    }

    /// True when the job should be considered finished (delivered or permanently rejected).
    async fn deliver(&self, report: &NewsletterReport) -> bool {
        let mut wait = self.backoff;
        for attempt in 1..=DELIVERY_ATTEMPTS {
            match self.sink.deliver(report).await {
                Ok(()) => {
                    tracing::info!(job_id = %report.job_id, source_id = %report.source_id, "newsletter report delivered");
                    return true;
                }
                Err(HubError::Rejected(code)) => {
                    tracing::warn!(job_id = %report.job_id, status = code, "hub rejected newsletter report; not retrying");
                    return true;
                }
                Err(e) => {
                    tracing::warn!(job_id = %report.job_id, attempt, error = %e, "newsletter report delivery failed");
                    if attempt < DELIVERY_ATTEMPTS {
                        tokio::time::sleep(wait).await;
                        wait = wait.saturating_mul(2);
                    }
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::LocalSecrets;
    use secrecy::SecretString;
    use shared_types::{AppKind, NewsletterDetail, NewsletterSection, SourceConfig};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[derive(Default)]
    struct MemDone(Mutex<Vec<String>>);

    #[async_trait::async_trait]
    impl DoneStore for MemDone {
        async fn load(&self) -> anyhow::Result<Vec<String>> {
            Ok(self.0.lock().unwrap_or_else(|e| e.into_inner()).clone())
        }
        async fn save(&self, ids: &[String]) -> anyhow::Result<()> {
            *self.0.lock().unwrap_or_else(|e| e.into_inner()) = ids.to_vec();
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemSink {
        reports: Mutex<Vec<NewsletterReport>>,
        fail_first: Mutex<u32>,
    }

    #[async_trait::async_trait]
    impl ReportSink for MemSink {
        async fn deliver(&self, report: &NewsletterReport) -> Result<(), HubError> {
            {
                let mut f = self.fail_first.lock().unwrap_or_else(|e| e.into_inner());
                if *f > 0 {
                    *f -= 1;
                    return Err(HubError::Transient("status 503".into()));
                }
            }
            self.reports.lock().unwrap_or_else(|e| e.into_inner()).push(report.clone());
            Ok(())
        }
    }

    fn source(base: &str, app: AppKind) -> SourceMap {
        let cfg = SourceConfig {
            id: "s1".into(),
            name: "s1".into(),
            app,
            base_url: base.into(),
            enabled: true,
            webhook_enabled: false,
            poll_enabled: false,
            apprise_ingest_enabled: false,
            poll_interval_secs: 60,
            tls_insecure: false,
            ntfy_ingest_enabled: false,
            sealed_secrets: None,
            revision: 1,
        };
        let secrets = LocalSecrets { api_key: Some(SecretString::from("k".repeat(32))), ..Default::default() };
        [("s1".to_owned(), Arc::new(ActiveSource { cfg, secrets }))].into_iter().collect()
    }

    fn job(id: &str, source: &str) -> NewsletterJob {
        NewsletterJob {
            job_id: id.into(),
            source_id: source.into(),
            sections: vec![NewsletterSection::NewMovies],
            details: NewsletterDetail::ALL.to_vec(),
            since: "2025-03-01T00:00:00Z".parse().unwrap_or_default(),
            until: "2025-03-08T00:00:00Z".parse().unwrap_or_default(),
            lookahead_days: 7,
            max_items: 10,
            categories: vec![],
        }
    }

    #[tokio::test]
    async fn runs_once_retries_delivery_and_persists() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v3/history/since"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([{
                "movieId": 1, "eventType": "downloadFolderImported", "date": "2025-03-02T00:00:00Z",
                "movie": {"title": "Dune", "tmdbId": 438631}
            }])))
            .mount(&server)
            .await;
        let store = Arc::new(MemDone::default());
        let sink = Arc::new(MemSink { fail_first: Mutex::new(2), ..Default::default() });
        let runner = NewsletterRunner::with_timing(
            store.clone(),
            sink.clone(),
            Duration::from_millis(1),
            Duration::from_secs(10),
        )
        .await;
        let sources = source(&server.uri(), AppKind::Radarr);
        let jobs = vec![job("n1:w10", "s1"), job("n1:w10", "s1"), job("other", "elsewhere")];
        let handles = runner.dispatch(jobs.clone(), &sources);
        assert_eq!(handles.len(), 1, "duplicates and foreign sources are skipped");
        for h in handles {
            h.await.unwrap_or_else(|e| panic!("{e}"));
        }
        let reports = sink.reports.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].error, None);
        assert_eq!(reports[0].sections[0].items[0].title, "Dune");
        assert!(runner.is_done("n1:w10"));
        assert_eq!(store.0.lock().unwrap_or_else(|e| e.into_inner()).clone(), vec!["n1:w10".to_owned()]);
        assert!(runner.dispatch(jobs, &sources).is_empty(), "completed jobs never run again");

        let reloaded = NewsletterRunner::new(store, sink).await;
        assert!(reloaded.is_done("n1:w10"));
    }

    #[tokio::test]
    async fn upstream_errors_are_sanitized() {
        let server = MockServer::start().await;
        Mock::given(method("GET")).respond_with(ResponseTemplate::new(401)).mount(&server).await;
        let sources = source(&server.uri(), AppKind::Radarr);
        let src = sources.get("s1").cloned().unwrap_or_else(|| panic!("source"));
        let report = collect(&src, &job("j", "s1"), Duration::from_secs(10)).await;
        assert_eq!(report.error.as_deref(), Some("upstream authentication failed (check the API key / credentials)"));

        let sources = source("http://127.0.0.1:1", AppKind::Bazarr);
        let src = sources.get("s1").cloned().unwrap_or_else(|| panic!("source"));
        let report = collect(&src, &job("j", "s1"), Duration::from_secs(10)).await;
        assert_eq!(report.error.as_deref(), Some("not supported for this app"));
    }
}

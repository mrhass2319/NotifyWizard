//! Newsletters: model, schedule computation, connector jobs, report intake,
//! rendering and sending (through the delivery outbox and/or a Resend broadcast).

use std::collections::BTreeSet;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Datelike, Duration, Months, NaiveDate, NaiveDateTime, Timelike, Utc};
use objstore::StoreError;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use shared_types::{
    AppKind, EventKind, NewsletterDetail, NewsletterItem, NewsletterJob, NewsletterReport, NewsletterSection,
    NewsletterSectionReport, NormalizedEvent, Origin, Severity,
};
use templates::{NewsletterContext, NewsletterSectionView, RenderContext, Rendered, TemplateSet};

use crate::delivery::DeliveryCtx;
use crate::models::*;
use crate::repo::{self, valid_id, Repo, WorkspaceId, WsEntity};
use crate::util;

/// Runs kept per newsletter.
pub const MAX_RUNS: usize = 30;
/// Reports are awaited this long before rendering with what arrived.
pub const COLLECT_TIMEOUT_MINS: i64 = 15;
/// A missed slot is still sent if the hub comes back within this window.
pub const CATCH_UP_HOURS: i64 = 24;
pub const MAX_SOURCES: usize = 50;
pub const MAX_CATEGORIES: usize = 20;
pub const MAX_CATEGORY_LEN: usize = 64;
pub const MAX_ITEMS_PER_SECTION: usize = 100;
pub const MAX_DESTINATIONS: usize = 50;
pub const MAX_TITLE: usize = 200;
pub const MAX_INTRO: usize = 2000;
pub const MAX_FOOTER: usize = 1000;
pub const SCHEDULER_TICK_SECS: u64 = 60;

// ---- model -------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Frequency {
    Daily,
    #[default]
    Weekly,
    Monthly,
}

impl Frequency {
    pub const ALL: [Frequency; 3] = [Frequency::Daily, Frequency::Weekly, Frequency::Monthly];
    pub fn slug(self) -> &'static str {
        match self {
            Frequency::Daily => "daily",
            Frequency::Weekly => "weekly",
            Frequency::Monthly => "monthly",
        }
    }
    pub fn from_slug(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.slug() == s)
    }
    pub fn label(self) -> &'static str {
        match self {
            Frequency::Daily => "Daily",
            Frequency::Weekly => "Weekly",
            Frequency::Monthly => "Monthly",
        }
    }
}

pub const WEEKDAYS: [&str; 7] = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    pub frequency: Frequency,
    /// 0 = Monday … 6 = Sunday (weekly).
    #[serde(default)]
    pub weekday: u8,
    /// 1–28 (monthly).
    #[serde(default = "one")]
    pub day_of_month: u8,
    pub hour: u8,
    pub minute: u8,
    /// IANA time zone name.
    pub timezone: String,
}

fn one() -> u8 {
    1
}

impl Default for Schedule {
    fn default() -> Self {
        Self { frequency: Frequency::Weekly, weekday: 4, day_of_month: 1, hour: 18, minute: 0, timezone: "UTC".into() }
    }
}

impl Schedule {
    pub fn describe(&self) -> String {
        let at = format!("{:02}:{:02} ({})", self.hour, self.minute, self.timezone);
        match self.frequency {
            Frequency::Daily => format!("Daily at {at}"),
            Frequency::Weekly => {
                format!("Every {} at {at}", WEEKDAYS.get(usize::from(self.weekday)).copied().unwrap_or("?"))
            }
            Frequency::Monthly => format!("Monthly on day {} at {at}", self.day_of_month),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewsletterSource {
    pub source_id: String,
    pub enabled: bool,
    pub sections: Vec<NewsletterSection>,
    #[serde(default)]
    pub categories: Vec<String>,
    pub max_items: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum NewsletterTemplate {
    /// `newsletter.*` key from `templates::newsletter_builtins()`.
    Builtin(String),
    /// Custom template id.
    Custom(String),
}

impl Default for NewsletterTemplate {
    fn default() -> Self {
        NewsletterTemplate::Builtin(
            templates::newsletter_builtins()
                .first()
                .map(|b| b.key.clone())
                .unwrap_or_else(|| "newsletter.classic".into()),
        )
    }
}

impl NewsletterTemplate {
    pub fn form_value(&self) -> String {
        match self {
            NewsletterTemplate::Builtin(k) => format!("builtin:{k}"),
            NewsletterTemplate::Custom(id) => format!("custom:{id}"),
        }
    }
    pub fn from_form_value(v: &str) -> Option<Self> {
        match v.split_once(':')? {
            ("builtin", k) if !k.is_empty() && k.len() <= 100 => Some(NewsletterTemplate::Builtin(k.to_owned())),
            ("custom", id) if valid_id(id) => Some(NewsletterTemplate::Custom(id.to_owned())),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResendAudience {
    /// A Resend destination (provides the sender address).
    pub destination_id: String,
    /// Resend segment (formerly "audience"; stored as `audience_id` by older versions).
    #[serde(alias = "audience_id")]
    pub segment_id: String,
    /// Optional topic: only contacts subscribed to it receive the broadcast.
    #[serde(default)]
    pub topic_id: Option<String>,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Newsletter {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub title: String,
    #[serde(default)]
    pub intro: String,
    #[serde(default)]
    pub footer: String,
    pub schedule: Schedule,
    #[serde(default)]
    pub sources: Vec<NewsletterSource>,
    #[serde(default)]
    pub details: Vec<NewsletterDetail>,
    #[serde(default)]
    pub lookahead_days: u32,
    #[serde(default)]
    pub template: NewsletterTemplate,
    #[serde(default)]
    pub destination_ids: Vec<String>,
    #[serde(default)]
    pub resend_audience: Option<ResendAudience>,
    #[serde(default = "yes")]
    pub skip_if_empty: bool,
    #[serde(default)]
    pub last_period_key: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl WsEntity for Newsletter {
    const COLL: &'static str = "newsletters";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Collecting,
    Rendering,
    Sent,
    Skipped,
    Failed,
    Partial,
}

impl RunStatus {
    pub fn slug(self) -> &'static str {
        match self {
            RunStatus::Collecting => "collecting",
            RunStatus::Rendering => "rendering",
            RunStatus::Sent => "sent",
            RunStatus::Skipped => "skipped",
            RunStatus::Failed => "failed",
            RunStatus::Partial => "partial",
        }
    }
    /// Badge level for the UI.
    pub fn level(self) -> &'static str {
        match self {
            RunStatus::Sent => "ok",
            RunStatus::Collecting | RunStatus::Rendering | RunStatus::Partial => "warn",
            RunStatus::Skipped => "muted",
            RunStatus::Failed => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Pending,
    Reported,
    Failed,
    TimedOut,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSource {
    pub source_id: String,
    pub source_name: String,
    pub app: AppKind,
    pub job_id: String,
    pub state: JobState,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub reported_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub items: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunDelivery {
    pub destination_id: String,
    pub day: String,
    pub delivery_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewsletterRun {
    /// `<newsletter_id>:<period_key>`.
    pub id: String,
    pub newsletter_id: String,
    pub period_key: String,
    #[serde(default)]
    pub manual: bool,
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
    pub status: RunStatus,
    pub sources: Vec<RunSource>,
    #[serde(default)]
    pub reports: Vec<NewsletterReport>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub notes: Vec<String>,
    /// Rendered without remote images (default for destinations).
    #[serde(default)]
    pub rendered: Option<Rendered>,
    /// Rendered with remote https images (destinations that allow them).
    #[serde(default)]
    pub rendered_images: Option<Rendered>,
    #[serde(default)]
    pub deliveries: Vec<RunDelivery>,
    #[serde(default)]
    pub broadcast_id: Option<String>,
    #[serde(default)]
    pub total_items: u32,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub sent_at: Option<DateTime<Utc>>,
}

/// Pending job handed to a connector (index for `connector_api::config`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRecord {
    pub job: NewsletterJob,
    pub newsletter_id: String,
    pub period_key: String,
    pub created_at: DateTime<Utc>,
}

impl WsEntity for JobRecord {
    const COLL: &'static str = "newsletter_jobs";
}

pub fn job_id(newsletter_id: &str, period_key: &str, source_id: &str) -> String {
    format!("{newsletter_id}:{period_key}:{source_id}")
}

fn runs_coll(ws: &WorkspaceId, newsletter_id: &str) -> Option<String> {
    let ok = valid_id(newsletter_id)
        && newsletter_id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    ok.then(|| repo::ws_coll(ws, &format!("newsletter_runs/{newsletter_id}")))
}

pub async fn get_run(
    repo: &Repo,
    ws: &WorkspaceId,
    nid: &str,
    period_key: &str,
) -> repo::Result<Option<NewsletterRun>> {
    let Some(coll) = runs_coll(ws, nid) else { return Ok(None) };
    if !valid_id(period_key) {
        return Ok(None);
    }
    repo.get_value(&coll, period_key).await
}

/// Runs, newest first.
pub async fn list_runs(repo: &Repo, ws: &WorkspaceId, nid: &str) -> repo::Result<Vec<NewsletterRun>> {
    let Some(coll) = runs_coll(ws, nid) else { return Ok(Vec::new()) };
    let mut runs: Vec<NewsletterRun> = repo.list_values(&coll).await?;
    runs.sort_by_key(|r| std::cmp::Reverse(r.created_at));
    Ok(runs)
}

async fn update_run<F>(
    repo: &Repo,
    ws: &WorkspaceId,
    nid: &str,
    period_key: &str,
    f: F,
) -> repo::Result<Option<NewsletterRun>>
where
    F: FnMut(Option<NewsletterRun>) -> Option<NewsletterRun>,
{
    let Some(coll) = runs_coll(ws, nid) else { return Ok(None) };
    if !valid_id(period_key) {
        return Ok(None);
    }
    repo.update(&coll, period_key, f).await
}

/// Delete a newsletter's runs and pending jobs.
pub async fn delete_all_runs(repo: &Repo, ws: &WorkspaceId, nid: &str) -> repo::Result<()> {
    if let Some(coll) = runs_coll(ws, nid) {
        for id in repo.list_ids(&coll).await? {
            repo.delete(&coll, &id).await?;
        }
    }
    let jobs: Vec<JobRecord> = repo.ws_list(ws).await?;
    for j in jobs.into_iter().filter(|j| j.newsletter_id == nid) {
        repo.ws_delete::<JobRecord>(ws, &j.job.job_id).await?;
    }
    Ok(())
}

// ---- schedule ----------------------------------------------------------------

/// IANA time zone backed by jiff's bundled tz database (works on hosts
/// without `/usr/share/zoneinfo`, e.g. minimal containers).
#[derive(Clone, Debug)]
pub struct Tz(jiff::tz::TimeZone);

impl Tz {
    pub fn utc() -> Self {
        Tz(jiff::tz::TimeZone::UTC)
    }

    /// Wall-clock time in this zone.
    pub fn local(&self, at: DateTime<Utc>) -> NaiveDateTime {
        let ts = jiff::Timestamp::from_second(at.timestamp()).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
        let dt = self.0.to_datetime(ts);
        NaiveDate::from_ymd_opt(
            i32::from(dt.year()),
            u32::from(dt.month().unsigned_abs()),
            u32::from(dt.day().unsigned_abs()),
        )
        .and_then(|d| {
            d.and_hms_opt(
                u32::from(dt.hour().unsigned_abs()),
                u32::from(dt.minute().unsigned_abs()),
                u32::from(dt.second().unsigned_abs()),
            )
        })
        .unwrap_or_else(|| at.naive_utc())
    }

    /// Abbreviation such as `CET` or `EDT` at the given instant.
    pub fn abbreviation(&self, at: DateTime<Utc>) -> String {
        let ts = jiff::Timestamp::from_second(at.timestamp()).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
        self.0.to_offset_info(ts).abbreviation().to_owned()
    }

    /// Instant for a wall-clock time. Ambiguous (fold) times use the earlier
    /// instant; times inside a DST gap move forward past the gap.
    fn instant(&self, naive: NaiveDateTime) -> Option<DateTime<Utc>> {
        let dt = jiff::civil::DateTime::new(
            i16::try_from(naive.year()).ok()?,
            i8::try_from(naive.month()).ok()?,
            i8::try_from(naive.day()).ok()?,
            i8::try_from(naive.hour()).ok()?,
            i8::try_from(naive.minute()).ok()?,
            0,
            0,
        )
        .ok()?;
        let ts = self.0.to_ambiguous_timestamp(dt).compatible().ok()?;
        DateTime::from_timestamp(ts.as_second(), 0)
    }
}

pub fn parse_tz(name: &str) -> Option<Tz> {
    if name.is_empty() || name.len() > 64 {
        return None;
    }
    jiff::tz::db().get(name).ok().map(Tz)
}

/// All IANA zone names known to the bundled database, sorted.
pub fn timezone_names() -> Vec<String> {
    let mut v: Vec<String> = jiff::tz::db().available().map(|n| n.as_str().to_owned()).collect();
    v.sort();
    v
}

fn local_instant(tz: &Tz, date: NaiveDate, hour: u8, minute: u8) -> Option<DateTime<Utc>> {
    tz.instant(date.and_hms_opt(u32::from(hour), u32::from(minute), 0)?)
}

fn is_slot_date(s: &Schedule, d: NaiveDate) -> bool {
    match s.frequency {
        Frequency::Daily => true,
        Frequency::Weekly => d.weekday().num_days_from_monday() == u32::from(s.weekday),
        Frequency::Monthly => d.day() == u32::from(s.day_of_month),
    }
}

/// Most recent scheduled instant `<= at`.
pub fn last_slot(s: &Schedule, at: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let tz = parse_tz(&s.timezone)?;
    let mut d = tz.local(at).date() + Duration::days(1);
    for _ in 0..70 {
        if is_slot_date(s, d) {
            if let Some(t) = local_instant(&tz, d, s.hour, s.minute).filter(|t| *t <= at) {
                return Some(t);
            }
        }
        d = d.pred_opt()?;
    }
    None
}

/// Next scheduled instant `> at`.
pub fn next_slot(s: &Schedule, at: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let tz = parse_tz(&s.timezone)?;
    let mut d = tz.local(at).date() - Duration::days(1);
    for _ in 0..70 {
        if is_slot_date(s, d) {
            if let Some(t) = local_instant(&tz, d, s.hour, s.minute).filter(|t| *t > at) {
                return Some(t);
            }
        }
        d = d.succ_opt()?;
    }
    None
}

/// Period key of a slot: `2025-03-07` (daily), `2025-W10` (weekly), `2025-03` (monthly).
pub fn period_key(s: &Schedule, slot: DateTime<Utc>) -> String {
    let tz = parse_tz(&s.timezone).unwrap_or_else(Tz::utc);
    let local = tz.local(slot);
    match s.frequency {
        Frequency::Daily => local.format("%Y-%m-%d").to_string(),
        Frequency::Weekly => local.format("%G-W%V").to_string(),
        Frequency::Monthly => local.format("%Y-%m").to_string(),
    }
}

/// Fallback lookback when no previous slot can be computed.
pub fn lookback(f: Frequency, until: DateTime<Utc>) -> DateTime<Utc> {
    match f {
        Frequency::Daily => until - Duration::days(1),
        Frequency::Weekly => until - Duration::days(7),
        Frequency::Monthly => until.checked_sub_months(Months::new(1)).unwrap_or(until - Duration::days(30)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuePeriod {
    pub period_key: String,
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
}

/// The period that should be sent now, if any.
pub fn due_period(n: &Newsletter, now: DateTime<Utc>) -> Option<DuePeriod> {
    if !n.enabled {
        return None;
    }
    let until = last_slot(&n.schedule, now)?;
    if until < n.created_at || now - until > Duration::hours(CATCH_UP_HOURS) {
        return None;
    }
    let key = period_key(&n.schedule, until);
    if n.last_period_key.as_deref() == Some(key.as_str()) {
        return None;
    }
    let since =
        last_slot(&n.schedule, until - Duration::seconds(1)).unwrap_or_else(|| lookback(n.schedule.frequency, until));
    Some(DuePeriod { period_key: key, since, until })
}

pub fn next_run(n: &Newsletter, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    if !n.enabled {
        return None;
    }
    next_slot(&n.schedule, now)
}

pub fn period_label(s: &Schedule, since: DateTime<Utc>, until: DateTime<Utc>) -> String {
    let tz = parse_tz(&s.timezone).unwrap_or_else(Tz::utc);
    let a = tz.local(since);
    let b = tz.local(until - Duration::seconds(1));
    if a.date() == b.date() {
        return a.format("%A %-d %B %Y").to_string();
    }
    if s.frequency == Frequency::Monthly && a.day() == 1 && a.month() == b.month() {
        return a.format("%B %Y").to_string();
    }
    format!("{} – {}", a.format("%-d %B %Y"), b.format("%-d %B %Y"))
}

// ---- validation ----------------------------------------------------------------

/// Parse a comma separated category list (trimmed, deduplicated).
pub fn parse_categories(raw: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for c in raw.split(',').map(str::trim).filter(|c| !c.is_empty()) {
        if c.chars().count() > MAX_CATEGORY_LEN || c.chars().any(char::is_control) {
            return Err(format!("Category \"{}\" is too long (max {MAX_CATEGORY_LEN}).", util::truncate(c, 20)));
        }
        if !out.iter().any(|o| o.eq_ignore_ascii_case(c)) {
            out.push(c.to_owned());
        }
    }
    if out.len() > MAX_CATEGORIES {
        return Err(format!("At most {MAX_CATEGORIES} categories per source."));
    }
    Ok(out)
}

/// Template set for a newsletter (`None` if missing).
pub async fn template_set(repo: &Repo, ws: &WorkspaceId, t: &NewsletterTemplate) -> Option<TemplateSet> {
    match t {
        NewsletterTemplate::Builtin(key) => {
            templates::newsletter_builtins().into_iter().find(|b| &b.key == key).map(|b| b.set)
        }
        NewsletterTemplate::Custom(id) => repo.ws_get::<CustomTemplate>(ws, id).await.ok().flatten().map(|c| c.set),
    }
}

/// Validate a newsletter against the workspace's sources, destinations and templates.
pub async fn validate(repo: &Repo, ws: &WorkspaceId, n: &Newsletter) -> Result<(), String> {
    if n.name.trim().is_empty() || n.name.chars().count() > 100 {
        return Err("Name is required (max 100 characters).".into());
    }
    if n.title.trim().is_empty() || n.title.chars().count() > MAX_TITLE {
        return Err(format!("Title is required (max {MAX_TITLE} characters)."));
    }
    if n.intro.chars().count() > MAX_INTRO || n.footer.chars().count() > MAX_FOOTER {
        return Err("Intro or footer is too long.".into());
    }
    let s = &n.schedule;
    if parse_tz(&s.timezone).is_none() {
        return Err("Choose a valid time zone.".into());
    }
    if s.hour > 23 || s.minute > 59 || s.weekday > 6 || !(1..=28).contains(&s.day_of_month) {
        return Err("Schedule is invalid (hour 0–23, minute 0–59, day of month 1–28).".into());
    }
    if n.lookahead_days > 31 {
        return Err("Look-ahead must be 0–31 days.".into());
    }
    if n.sources.len() > MAX_SOURCES {
        return Err("Too many sources.".into());
    }
    let sources: Vec<Source> = repo.ws_list(ws).await.map_err(|_| "Could not load sources.".to_string())?;
    let mut seen = BTreeSet::new();
    for ns in &n.sources {
        let Some(src) = sources.iter().find(|x| x.id == ns.source_id) else {
            return Err("A selected source no longer exists.".into());
        };
        if !seen.insert(ns.source_id.as_str()) {
            return Err("Duplicate source.".into());
        }
        if !src.app.supports_newsletter() {
            return Err(format!("{} does not support newsletters.", src.app.display_name()));
        }
        let allowed = NewsletterSection::for_app(src.app);
        if let Some(bad) = ns.sections.iter().find(|x| !allowed.contains(x)) {
            return Err(format!("{} cannot provide \"{}\".", src.name, bad.label()));
        }
        if ns.enabled && ns.sections.is_empty() {
            return Err(format!("Choose at least one section for {}.", src.name));
        }
        if !(1..=50).contains(&ns.max_items) {
            return Err("Max items must be 1–50.".into());
        }
        if ns.categories.len() > MAX_CATEGORIES
            || ns.categories.iter().any(|c| c.is_empty() || c.chars().count() > MAX_CATEGORY_LEN)
        {
            return Err(format!("At most {MAX_CATEGORIES} categories of up to {MAX_CATEGORY_LEN} characters."));
        }
    }
    if n.enabled && !n.sources.iter().any(|s| s.enabled) {
        return Err("Enable at least one source.".into());
    }
    if n.destination_ids.len() > MAX_DESTINATIONS {
        return Err("Too many destinations.".into());
    }
    let dests: Vec<Destination> = repo.ws_list(ws).await.map_err(|_| "Could not load destinations.".to_string())?;
    for d in &n.destination_ids {
        if !dests.iter().any(|x| &x.id == d) {
            return Err("A selected destination no longer exists.".into());
        }
    }
    if let Some(a) = &n.resend_audience {
        let ok = dests.iter().any(|d| d.id == a.destination_id && matches!(d.kind, DestinationKind::Resend { .. }));
        if !ok {
            return Err("The Resend audience needs a Resend (email) destination for the sender address.".into());
        }
        if !resend_client::valid_resource_id(&a.segment_id) {
            return Err("Resend segment id looks invalid (letters, digits and '-').".into());
        }
        if a.topic_id.as_deref().is_some_and(|t| !resend_client::valid_resource_id(t)) {
            return Err("Resend topic id looks invalid (letters, digits and '-').".into());
        }
    }
    if n.enabled && n.destination_ids.is_empty() && n.resend_audience.is_none() {
        return Err("Choose at least one destination or a Resend segment.".into());
    }
    match &n.template {
        NewsletterTemplate::Builtin(k) => {
            let builtins = templates::newsletter_builtins();
            if !builtins.is_empty() && !builtins.iter().any(|b| &b.key == k) {
                return Err("Choose a newsletter template.".into());
            }
        }
        NewsletterTemplate::Custom(id) => {
            if repo.ws_get::<CustomTemplate>(ws, id).await.ok().flatten().is_none() {
                return Err("The selected custom template no longer exists.".into());
            }
        }
    }
    Ok(())
}

// ---- report sanitizing ---------------------------------------------------------------

fn is_private_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    !h.contains('.')
        || h.parse::<std::net::IpAddr>().is_ok()
        || h.starts_with('[')
        || [".local", ".lan", ".home", ".internal", ".localdomain", ".home.arpa", ".corp", ".intranet"]
            .iter()
            .any(|s| h.ends_with(s))
}

/// Keep only public https URLs without credentials.
pub fn public_https(raw: Option<String>) -> Option<String> {
    let raw = raw?;
    if raw.len() > 1000 {
        return None;
    }
    let u = url::Url::parse(raw.trim()).ok()?;
    if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some() || u.port().is_some() {
        return None;
    }
    let host = u.host_str()?;
    if is_private_host(host) || u.path().to_ascii_lowercase().contains("/mediacover") {
        return None;
    }
    Some(u.to_string())
}

fn clean_text(s: &str, max: usize) -> String {
    let t: String = s.chars().filter(|c| !c.is_control() || *c == '\n').collect();
    util::truncate(t.trim(), max)
}

fn clean_opt(s: Option<String>, max: usize) -> Option<String> {
    s.map(|v| clean_text(&v, max)).filter(|v| !v.is_empty())
}

fn sanitize_item(mut i: NewsletterItem) -> NewsletterItem {
    i.title = clean_text(&i.title, 200);
    i.subtitle = clean_opt(i.subtitle, 200);
    i.overview = clean_opt(i.overview, 400);
    i.genres = i.genres.iter().take(10).map(|g| clean_text(g, 40)).filter(|g| !g.is_empty()).collect();
    i.rating = i.rating.filter(|r| r.is_finite()).map(|r| r.clamp(0.0, 10.0));
    i.runtime_minutes = i.runtime_minutes.filter(|m| *m <= 10_000);
    i.network = clean_opt(i.network, 100);
    i.quality = clean_opt(i.quality, 64);
    i.status = clean_opt(i.status, 40);
    i.poster_url = public_https(i.poster_url);
    i.link = public_https(i.link);
    i.year = i.year.filter(|y| (1800..=2200).contains(y));
    i
}

/// Sanitize a report against its job (sections, sizes, URLs).
pub fn sanitize_report(mut r: NewsletterReport, job: &NewsletterJob) -> NewsletterReport {
    let cap = (job.max_items as usize).clamp(1, MAX_ITEMS_PER_SECTION);
    let mut seen = BTreeSet::new();
    r.sections = r
        .sections
        .into_iter()
        .filter(|s| s.section.is_some_and(|x| job.sections.contains(&x) && seen.insert(x)))
        .map(|s| {
            let items: Vec<NewsletterItem> =
                s.items.into_iter().take(cap).map(sanitize_item).filter(|i| !i.title.is_empty()).collect();
            let total = s.total.max(items.len() as u32);
            NewsletterSectionReport { section: s.section, total, items }
        })
        .collect();
    r.error = clean_opt(r.error, 300);
    r
}

// ---- runs ------------------------------------------------------------------------------

/// Create a run (idempotent per period) and its connector jobs.
/// Returns `None` if a run for this period already exists.
pub async fn start_run(
    ctx: &DeliveryCtx,
    ws: &WorkspaceId,
    n: &Newsletter,
    period: DuePeriod,
    manual: bool,
) -> anyhow::Result<Option<NewsletterRun>> {
    let repo = &ctx.repo;
    let coll = runs_coll(ws, &n.id).ok_or_else(|| anyhow::anyhow!("invalid newsletter id"))?;
    let sources: Vec<Source> = repo.ws_list(ws).await?;
    let mut run_sources = Vec::new();
    let mut jobs = Vec::new();
    for ns in n.sources.iter().filter(|s| s.enabled && !s.sections.is_empty()) {
        let Some(src) = sources.iter().find(|s| s.id == ns.source_id && s.enabled && s.app.supports_newsletter())
        else {
            continue;
        };
        let jid = job_id(&n.id, &period.period_key, &src.id);
        jobs.push(NewsletterJob {
            job_id: jid.clone(),
            source_id: src.id.clone(),
            sections: ns.sections.clone(),
            details: n.details.clone(),
            since: period.since,
            until: period.until,
            lookahead_days: n.lookahead_days.min(31),
            max_items: ns.max_items.clamp(1, 50),
            categories: ns.categories.clone(),
        });
        run_sources.push(RunSource {
            source_id: src.id.clone(),
            source_name: src.name.clone(),
            app: src.app,
            job_id: jid,
            state: JobState::Pending,
            error: None,
            reported_at: None,
            items: 0,
        });
    }
    let now = util::now();
    let run = NewsletterRun {
        id: format!("{}:{}", n.id, period.period_key),
        newsletter_id: n.id.clone(),
        period_key: period.period_key.clone(),
        manual,
        since: period.since,
        until: period.until,
        status: RunStatus::Collecting,
        sources: run_sources,
        reports: Vec::new(),
        error: None,
        notes: Vec::new(),
        rendered: None,
        rendered_images: None,
        deliveries: Vec::new(),
        broadcast_id: None,
        total_items: 0,
        created_at: now,
        sent_at: None,
    };
    match repo.put_if(&coll, &period.period_key, None, &run).await {
        Ok(_) => {}
        Err(StoreError::Conflict { .. }) => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    for job in jobs {
        let rec =
            JobRecord { newsletter_id: n.id.clone(), period_key: period.period_key.clone(), created_at: now, job };
        repo.ws_put(ws, &rec.job.job_id, &rec).await?;
    }
    if !manual {
        let key = period.period_key.clone();
        repo.ws_update::<Newsletter, _>(ws, &n.id, |cur| {
            let mut c = cur?;
            c.last_period_key = Some(key.clone());
            Some(c)
        })
        .await?;
    }
    prune_runs(repo, ws, &n.id).await?;
    if run.sources.is_empty() {
        finalize_run(ctx, ws, &n.id, &run.period_key, true).await?;
    }
    Ok(Some(run))
}

async fn prune_runs(repo: &Repo, ws: &WorkspaceId, nid: &str) -> repo::Result<()> {
    let Some(coll) = runs_coll(ws, nid) else { return Ok(()) };
    let runs = list_runs(repo, ws, nid).await?;
    for r in runs.iter().skip(MAX_RUNS) {
        for s in &r.sources {
            repo.ws_delete::<JobRecord>(ws, &s.job_id).await?;
        }
        repo.delete(&coll, &r.period_key).await?;
    }
    Ok(())
}

/// Manual "send now": a fresh run covering the last period length up to now.
pub async fn start_manual_run(ctx: &DeliveryCtx, ws: &WorkspaceId, n: &Newsletter) -> anyhow::Result<NewsletterRun> {
    let now = util::now();
    let period = DuePeriod {
        period_key: format!("manual-{}", now.timestamp_millis()),
        since: lookback(n.schedule.frequency, now),
        until: now,
    };
    start_run(ctx, ws, n, period, true)
        .await?
        .ok_or_else(|| anyhow::anyhow!("a manual run was just started; try again"))
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReportError {
    UnknownJob,
    Forbidden,
    Closed,
}

/// Accept a connector's report. `connector_id` is the authenticated connector.
pub async fn accept_report(
    ctx: &DeliveryCtx,
    ws: &WorkspaceId,
    connector_id: &str,
    report: NewsletterReport,
) -> anyhow::Result<Result<(), ReportError>> {
    let repo = &ctx.repo;
    if !valid_id(&report.job_id) {
        return Ok(Err(ReportError::UnknownJob));
    }
    let Some(rec) = repo.ws_get::<JobRecord>(ws, &report.job_id).await? else {
        return Ok(Err(ReportError::UnknownJob));
    };
    if rec.job.source_id != report.source_id {
        return Ok(Err(ReportError::Forbidden));
    }
    match repo.ws_get::<Source>(ws, &report.source_id).await? {
        Some(s) if s.connector_id == connector_id && s.app == report.app => {}
        _ => return Ok(Err(ReportError::Forbidden)),
    }
    let report = sanitize_report(report, &rec.job);
    let items: u32 = report.sections.iter().map(|s| s.items.len() as u32).sum();
    let mut outcome = Err(ReportError::Closed);
    let mut all_done = false;
    let now = util::now();
    update_run(repo, ws, &rec.newsletter_id, &rec.period_key, |cur| {
        let mut run = cur?;
        outcome = Err(ReportError::Closed);
        if run.status != RunStatus::Collecting {
            return None;
        }
        let src = run.sources.iter_mut().find(|s| s.job_id == report.job_id && s.state == JobState::Pending)?;
        src.state = if report.error.is_some() { JobState::Failed } else { JobState::Reported };
        src.error = report.error.clone();
        src.reported_at = Some(now);
        src.items = items;
        run.reports.retain(|r| r.job_id != report.job_id);
        run.reports.push(report.clone());
        all_done = run.sources.iter().all(|s| s.state != JobState::Pending);
        outcome = Ok(());
        Some(run)
    })
    .await?;
    if outcome.is_ok() || outcome == Err(ReportError::Closed) {
        repo.ws_delete::<JobRecord>(ws, &rec.job.job_id).await?;
    }
    if all_done {
        finalize_run(ctx, ws, &rec.newsletter_id, &rec.period_key, false).await?;
    }
    Ok(outcome)
}

/// Build the template context from a run's reports.
pub fn build_context(n: &Newsletter, run: &NewsletterRun) -> NewsletterContext {
    let mut sections = Vec::new();
    for ns in &n.sources {
        let Some(rs) = run.sources.iter().find(|s| s.source_id == ns.source_id) else { continue };
        let Some(report) = run.reports.iter().find(|r| r.job_id == rs.job_id) else { continue };
        for sec in &ns.sections {
            let Some(sr) = report.sections.iter().find(|x| x.section == Some(*sec)) else { continue };
            if sr.items.is_empty() {
                continue;
            }
            sections.push(section_view(rs.app, &rs.source_name, *sec, sr.items.clone(), sr.total));
        }
    }
    let total_items = sections.iter().map(|s: &NewsletterSectionView| s.items.len() as u32).sum();
    NewsletterContext {
        title: n.title.clone(),
        intro: n.intro.clone(),
        period_label: period_label(&n.schedule, run.since, run.until),
        sections,
        total_items,
        footer: n.footer.clone(),
        details: n.details.iter().map(|d| d.slug()).collect(),
        unsubscribe_url: None,
    }
}

pub fn section_view(
    app: AppKind,
    source_name: &str,
    sec: NewsletterSection,
    items: Vec<NewsletterItem>,
    total: u32,
) -> NewsletterSectionView {
    let brand = templates::brand(app);
    let total = total.max(items.len() as u32);
    NewsletterSectionView {
        app: Some(app),
        app_name: app.display_name().to_owned(),
        source_name: source_name.to_owned(),
        section: sec.slug(),
        label: sec.label().to_owned(),
        color: brand.color.to_owned(),
        icon_url: brand.icon_url.to_owned(),
        more: total - items.len() as u32,
        items,
        total,
    }
}

/// Render both variants (without / with remote images).
pub fn render_both(
    set: &TemplateSet,
    nctx: &NewsletterContext,
    settings: &Settings,
    name: &str,
) -> Result<(Rendered, Rendered), String> {
    let mk = |images: bool| RenderContext {
        brand: settings.brand.clone(),
        allow_sensitive: false,
        allow_remote_images: images,
        source_name: name.to_owned(),
    };
    let plain = templates::render_newsletter(set, nctx, &mk(false)).map_err(|e| format!("template error: {e}"))?;
    let images = templates::render_newsletter(set, nctx, &mk(true)).map_err(|e| format!("template error: {e}"))?;
    Ok((plain, images))
}

/// Delivery id for a run + destination (also the provider idempotency key).
pub fn delivery_id(run_id: &str, destination_id: &str) -> String {
    let mut h = util::sha256_hex(format!("newsletter\n{run_id}\n{destination_id}"));
    h.truncate(32);
    format!("nl-{h}")
}

/// Render and send a run once all reports are in (or `force` after the timeout).
pub async fn finalize_run(
    ctx: &DeliveryCtx,
    ws: &WorkspaceId,
    nid: &str,
    period_key: &str,
    force: bool,
) -> anyhow::Result<()> {
    let repo = &ctx.repo;
    let mut claimed = false;
    let claimed_run = update_run(repo, ws, nid, period_key, |cur| {
        let mut run = cur?;
        claimed = false;
        if run.status != RunStatus::Collecting {
            return None;
        }
        let pending = run.sources.iter().any(|s| s.state == JobState::Pending);
        if pending && !force {
            return None;
        }
        for s in run.sources.iter_mut().filter(|s| s.state == JobState::Pending) {
            s.state = JobState::TimedOut;
            s.error = Some("no report from the connector in time".into());
        }
        run.status = RunStatus::Rendering;
        claimed = true;
        Some(run)
    })
    .await?;
    let Some(mut run) = claimed_run.filter(|_| claimed) else { return Ok(()) };
    for s in &run.sources {
        repo.ws_delete::<JobRecord>(ws, &s.job_id).await?;
    }
    let result = render_and_send(ctx, ws, nid, &mut run).await;
    if let Err(e) = &result {
        run.status = RunStatus::Failed;
        run.error = Some(util::truncate(&format!("{e:#}"), 500));
    }
    let final_run = run.clone();
    update_run(repo, ws, nid, period_key, |_| Some(final_run.clone())).await?;
    let detail = format!("{} ({})", run.period_key, run.status.slug());
    repo.audit(ws, None, "newsletter.run_finished", nid, &detail).await;
    Ok(())
}

async fn render_and_send(
    ctx: &DeliveryCtx,
    ws: &WorkspaceId,
    nid: &str,
    run: &mut NewsletterRun,
) -> anyhow::Result<()> {
    let repo = &ctx.repo;
    let Some(n) = repo.ws_get::<Newsletter>(ws, nid).await? else {
        run.status = RunStatus::Failed;
        run.error = Some("newsletter was deleted".into());
        return Ok(());
    };
    let nctx = build_context(&n, run);
    run.total_items = nctx.total_items;
    if nctx.total_items == 0 && n.skip_if_empty {
        run.status = RunStatus::Skipped;
        run.notes.push("nothing new in this period".into());
        return Ok(());
    }
    let Some(set) = template_set(repo, ws, &n.template).await else {
        run.status = RunStatus::Failed;
        run.error = Some("newsletter template not found".into());
        return Ok(());
    };
    let settings = repo.settings(ws).await?;
    let (plain, images) = match render_both(&set, &nctx, &settings, &n.name) {
        Ok(r) => r,
        Err(e) => {
            run.status = RunStatus::Failed;
            run.error = Some(util::truncate(&e, 500));
            return Ok(());
        }
    };
    run.rendered = Some(plain.clone());
    run.rendered_images = Some(images.clone());
    // Persist rendered output before enqueueing so the outbox worker can read it.
    let snapshot = run.clone();
    update_run(repo, ws, nid, &run.period_key, |_| Some(snapshot.clone())).await?;

    let (mut ok, mut failed) = (0usize, 0usize);
    if !n.destination_ids.is_empty() {
        let ev_ref = store_event(repo, ws, &n, run).await?;
        let dests: Vec<Destination> = repo.ws_list(ws).await?;
        let now = util::now();
        for did in &n.destination_ids {
            if !dests.iter().any(|d| &d.id == did && d.enabled) {
                failed += 1;
                run.notes.push(format!("destination {did} is missing or disabled"));
                continue;
            }
            let d = Delivery {
                id: delivery_id(&run.id, did),
                event_ref: ev_ref.clone(),
                destination_id: did.clone(),
                rule_id: n.id.clone(),
                template: TemplateRef::Builtin,
                status: DeliveryStatus::Pending,
                attempts: 0,
                replays: 0,
                next_attempt_at: now,
                last_error: None,
                provider_id: None,
                provider_events: Vec::new(),
                created_at: now,
                updated_at: now,
            };
            match repo.enqueue_delivery(ws, &d).await {
                Ok(()) | Err(StoreError::Conflict { .. }) => {
                    ok += 1;
                    run.deliveries.push(RunDelivery { destination_id: did.clone(), day: d.day(), delivery_id: d.id });
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    if let Some(a) = &n.resend_audience {
        match send_broadcast(ctx, ws, &n, a, &plain, &images).await {
            Ok(id) => {
                ok += 1;
                run.broadcast_id = Some(id);
            }
            Err(e) => {
                failed += 1;
                run.notes.push(format!("Resend broadcast failed: {}", util::truncate(&e, 300)));
            }
        }
    }
    run.status = match (ok, failed) {
        (_, 0) => RunStatus::Sent,
        (0, _) => RunStatus::Failed,
        _ => RunStatus::Partial,
    };
    if run.status == RunStatus::Failed && run.error.is_none() {
        run.error = Some("no destination accepted the newsletter".into());
    }
    run.sent_at = Some(util::now());
    Ok(())
}

async fn store_event(repo: &Repo, ws: &WorkspaceId, n: &Newsletter, run: &NewsletterRun) -> anyhow::Result<EventRef> {
    let app = run.sources.first().map(|s| s.app).unwrap_or(AppKind::Custom);
    let mut fields = std::collections::BTreeMap::new();
    fields.insert("newsletter_id".to_owned(), serde_json::Value::String(n.id.clone()));
    fields.insert("period_key".to_owned(), serde_json::Value::String(run.period_key.clone()));
    fields.insert("items".to_owned(), serde_json::Value::from(run.total_items));
    let subject = run.rendered.as_ref().map(|r| r.subject.clone()).unwrap_or_else(|| n.title.clone());
    let event = NormalizedEvent {
        dedup_key: run.id.clone(),
        source_id: n.id.clone(),
        app,
        kind: EventKind::Generic,
        severity: Severity::Info,
        origin: Origin::Newsletter,
        occurred_at: util::now(),
        title: util::truncate(&subject, 300),
        summary: util::truncate(&format!("Newsletter \"{}\": {} items", n.name, run.total_items), 1000),
        fields,
        sensitive: false,
    };
    let stored = StoredEvent { event, received_at: util::now() };
    if let Some(r) = repo.insert_event(ws, &stored).await? {
        return Ok(r);
    }
    Ok(EventRef { day: util::day_of(stored.received_at), id: repo::event_id(&n.id, &run.id) })
}

async fn send_broadcast(
    ctx: &DeliveryCtx,
    ws: &WorkspaceId,
    n: &Newsletter,
    a: &ResendAudience,
    plain: &Rendered,
    images: &Rendered,
) -> Result<String, String> {
    let repo = &ctx.repo;
    let settings = repo.settings(ws).await.map_err(|_| "could not load settings".to_string())?;
    let key = settings.resend_api_key.clone().ok_or("Resend API key is not configured in Settings")?;
    let dest = repo
        .ws_get::<Destination>(ws, &a.destination_id)
        .await
        .map_err(|_| "could not load destination".to_string())?
        .ok_or("Resend destination was deleted")?;
    let DestinationKind::Resend { from, reply_to, .. } = &dest.kind else {
        return Err("audience destination is not a Resend destination".into());
    };
    let r = if dest.allow_remote_images { images } else { plain };
    let client = resend_client::ResendClient::new(SecretString::from(key), ctx.resend_base_url.as_deref())
        .map_err(|e| e.message)?;
    let b = resend_client::CreateBroadcast {
        segment_id: a.segment_id.clone(),
        topic_id: a.topic_id.clone(),
        from: from.clone(),
        subject: r.subject.clone(),
        reply_to: reply_to.clone(),
        html: r.html.clone(),
        text: Some(r.text.clone()),
        name: Some(util::truncate(&n.name, 100)),
    };
    let id = client.create_broadcast(&b).await.map_err(|e| e.message)?;
    client.send_broadcast(&id).await.map_err(|e| e.message)?;
    Ok(id)
}

/// Rendered output for a newsletter delivery (used by the outbox worker).
pub async fn rendered_for_event(
    repo: &Repo,
    ws: &WorkspaceId,
    ev: &NormalizedEvent,
    allow_remote_images: bool,
) -> Result<Rendered, String> {
    let get = |k: &str| ev.fields.get(k).and_then(|v| v.as_str()).map(str::to_owned);
    let (Some(nid), Some(pk)) = (get("newsletter_id"), get("period_key")) else {
        return Err("newsletter reference missing".into());
    };
    let run = get_run(repo, ws, &nid, &pk)
        .await
        .map_err(|_| "could not load newsletter run".to_string())?
        .ok_or("newsletter run no longer exists")?;
    let r = if allow_remote_images { run.rendered_images } else { run.rendered };
    r.ok_or_else(|| "newsletter was not rendered".into())
}

// ---- scheduler ----------------------------------------------------------------

/// One scheduler pass over all workspaces.
pub async fn tick(ctx: &DeliveryCtx, now: DateTime<Utc>) -> anyhow::Result<()> {
    let repo = &ctx.repo;
    for wid in repo.list_ids(repo::WORKSPACES).await? {
        let ws = WorkspaceId::authorized(wid);
        let newsletters: Vec<Newsletter> = repo.ws_list(&ws).await?;
        for n in newsletters {
            if let Some(p) = due_period(&n, now) {
                match start_run(ctx, &ws, &n, p, false).await {
                    Ok(Some(run)) => {
                        repo.audit(&ws, None, "newsletter.run_started", &n.name, &run.period_key).await;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), newsletter = %n.id, "newsletter run failed to start")
                    }
                }
            }
            for run in list_runs(repo, &ws, &n.id).await?.into_iter().filter(|r| r.status == RunStatus::Collecting) {
                let done = run.sources.iter().all(|s| s.state != JobState::Pending);
                let timed_out = now - run.created_at > Duration::minutes(COLLECT_TIMEOUT_MINS);
                if done || timed_out {
                    if let Err(e) = finalize_run(ctx, &ws, &n.id, &run.period_key, timed_out).await {
                        tracing::warn!(error = %format!("{e:#}"), newsletter = %n.id, "newsletter finalize failed");
                    }
                }
            }
        }
    }
    Ok(())
}

pub async fn run_scheduler(ctx: DeliveryCtx) {
    let mut interval = tokio::time::interval(StdDuration::from_secs(SCHEDULER_TICK_SECS));
    loop {
        interval.tick().await;
        if let Err(e) = tick(&ctx, util::now()).await {
            tracing::error!(error = %format!("{e:#}"), "newsletter scheduler pass failed");
        }
    }
}

/// Pending jobs for a connector's sources.
pub async fn jobs_for_sources(
    repo: &Repo,
    ws: &WorkspaceId,
    source_ids: &BTreeSet<&str>,
) -> repo::Result<Vec<NewsletterJob>> {
    let mut jobs: Vec<NewsletterJob> = repo
        .ws_list::<JobRecord>(ws)
        .await?
        .into_iter()
        .filter(|r| source_ids.contains(r.job.source_id.as_str()))
        .filter(|r| util::now() - r.created_at <= Duration::minutes(COLLECT_TIMEOUT_MINS * 2))
        .map(|r| r.job)
        .collect();
    jobs.sort_by(|a, b| a.job_id.cmp(&b.job_id));
    jobs.truncate(100);
    Ok(jobs)
}

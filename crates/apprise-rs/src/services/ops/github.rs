//! GitHub issues, pull request comments and discussions. Ported from Apprise `github.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::super::*;
use super::common::{send_check, APP_DESC};
use crate::format::{body_as, merged, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{enc, join, split_list, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "github",
    name: "GitHub",
    schemas: &["github"],
    docs_url: "https://appriseit.com/services/github/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(65536),
    example: "github://{token}@{owner}/{repo}",
};

const API: &str = "https://api.github.com/";
const HOST: &str = "api.github.com";
const Q_DISCUSSION: &str = "query($owner: String!, $repo: String!, $number: Int!) { repository(owner: $owner, name: $repo) { discussion(number: $number) { id } } }";
const Q_CATEGORIES: &str = "query($owner: String!, $repo: String!) { repository(owner: $owner, name: $repo) { id discussionCategories(first: 100) { nodes { id name slug } } } }";
const M_COMMENT: &str = "mutation($id: ID!, $body: String!) { addDiscussionComment(input: {discussionId: $id, body: $body}) { comment { id } } }";
const M_DISCUSSION: &str = "mutation($repo: ID!, $category: ID!, $title: String!, $body: String!) { createDiscussion(input: {repositoryId: $repo, categoryId: $category, title: $title, body: $body}) { discussion { number } } }";

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Issues,
    Pull,
    Discussions,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Issues => "issues",
            Kind::Pull => "pull",
            Kind::Discussions => "discussions",
        }
    }
}

pub(crate) struct GitHub {
    token: SecretString,
    owner: String,
    repo: String,
    kind: Kind,
    number: Option<u64>,
    labels: Vec<String>,
    assignees: Vec<String>,
    category: String,
    pub(crate) base: Url,
}

fn number(v: &str) -> Result<u64, ParseError> {
    let d = v.trim().trim_start_matches('#');
    let ok = !d.is_empty() && d.len() <= 10 && !d.starts_with('0') && d.chars().all(|c| c.is_ascii_digit());
    d.parse::<u64>().ok().filter(|_| ok).ok_or_else(|| invalid("number", format!("invalid number `{v}`")))
}

impl GitHub {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(u.get("token").or(u.user.as_deref()), "token", 1..=512, alnum_dash)?;
        let owner = token(Some(&u.host), "owner", 1..=100, |c| c.is_ascii_alphanumeric() || c == '-')?;
        let mut segs = u.path.iter();
        let repo = token(segs.next().map(String::as_str), "repo", 1..=100, |c| {
            c.is_ascii_alphanumeric() || "_.-".contains(c)
        })?;
        let kind = match segs.next().map(|k| k.to_ascii_lowercase()).as_deref() {
            None | Some("issues" | "issue") => Kind::Issues,
            Some("pull" | "pulls") => Kind::Pull,
            Some("discussions" | "discussion") => Kind::Discussions,
            Some(k) => return Err(invalid("kind", format!("unsupported path `{k}`"))),
        };
        let number = match segs.next() {
            None => None,
            Some(n) if n.eq_ignore_ascii_case("new") => None,
            Some(n) => Some(number(n)?),
        };
        if segs.next().is_some() {
            return Err(invalid("path", "unexpected trailing path segments"));
        }
        if kind == Kind::Pull && number.is_none() {
            return Err(invalid("number", "a pull request number is required"));
        }
        let names = |key: &str| -> Result<Vec<String>, ParseError> {
            let list = u.get(key).map(split_list).unwrap_or_default();
            if list.iter().any(|l| l.len() > 256 || l.chars().any(char::is_control)) {
                return Err(invalid("labels", "invalid entry"));
            }
            Ok(list)
        };
        let category = u.get("category").map(str::trim).filter(|c| !c.is_empty()).unwrap_or("General");
        if category.len() > 256 || category.chars().any(char::is_control) {
            return Err(invalid("category", "invalid category"));
        }
        Ok(Self {
            token: secret(tok),
            owner,
            repo,
            kind,
            number,
            labels: names("labels")?,
            assignees: names("assignees")?,
            category: category.to_string(),
            base: fixed_base(API),
        })
    }

    fn post(&self, segs: &[&str], payload: Value) -> HttpRequest {
        HttpRequest::post(join(&self.base, segs))
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer(expose(&self.token))
            .json(payload)
            .fixed(is_host(&self.base, HOST))
    }

    /// Run a GraphQL request and return its `data`, or the failure outcome.
    async fn graphql(&self, transport: &Transport, query: &str, vars: Value) -> Result<Value, Outcome> {
        let resp = transport.execute(self.post(&["graphql"], json!({ "query": query, "variables": vars }))).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        let v = resp.json().unwrap_or(Value::Null);
        if let Some(e) = graphql_error(&v) {
            return Err(Outcome::Rejected { reason: e });
        }
        Ok(v.get("data").cloned().unwrap_or(Value::Null))
    }

    async fn discussion(&self, transport: &Transport, title: String, body: String) -> Outcome {
        let gql = |q: &'static str, vars: Value| self.graphql(transport, q, vars);
        if let Some(n) = self.number {
            let data = match gql(Q_DISCUSSION, json!({ "owner": self.owner, "repo": self.repo, "number": n })).await {
                Ok(d) => d,
                Err(o) => return o,
            };
            let Some(id) = data["repository"]["discussion"]["id"].as_str() else {
                return Outcome::Rejected { reason: format!("discussion #{n} not found") };
            };
            return match gql(M_COMMENT, json!({ "id": id, "body": body })).await {
                Ok(d) => Outcome::Accepted { provider_id: json_str(&d["addDiscussionComment"]["comment"], "id") },
                Err(o) => o,
            };
        }
        let data = match gql(Q_CATEGORIES, json!({ "owner": self.owner, "repo": self.repo })).await {
            Ok(d) => d,
            Err(o) => return o,
        };
        let repo = &data["repository"];
        let wanted = self.category.to_lowercase();
        let category = repo["discussionCategories"]["nodes"].as_array().and_then(|nodes| {
            nodes.iter().find_map(|c| {
                let hit = ["name", "slug"].iter().any(|k| c[*k].as_str().is_some_and(|s| s.to_lowercase() == wanted));
                if hit {
                    c["id"].as_str()
                } else {
                    None
                }
            })
        });
        let (Some(repo_id), Some(cat)) = (repo["id"].as_str(), category) else {
            return Outcome::Rejected { reason: format!("discussion category `{}` not found", self.category) };
        };
        let vars = json!({ "repo": repo_id, "category": cat, "title": title, "body": body });
        match gql(M_DISCUSSION, vars).await {
            Ok(d) => Outcome::Accepted {
                provider_id: d["createDiscussion"]["discussion"]["number"].as_u64().map(|n| n.to_string()),
            },
            Err(o) => o,
        }
    }
}

fn graphql_error(v: &Value) -> Option<String> {
    let errs = v.get("errors")?.as_array().filter(|a| !a.is_empty())?;
    Some(errs.iter().filter_map(|e| e["message"].as_str()).collect::<Vec<_>>().join("; ")).map(|m| {
        if m.is_empty() {
            "GitHub returned errors".to_string()
        } else {
            truncate(&m, 300)
        }
    })
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(GitHub::from_url(url)?))
}

#[async_trait]
impl Notifier for GitHub {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let num = self.number.map(|n| format!("/{n}")).unwrap_or_default();
        let mut q = Vec::new();
        if !self.labels.is_empty() {
            q.push(format!("labels={}", enc(&self.labels.join(","))));
        }
        if !self.assignees.is_empty() {
            q.push(format!("assignees={}", enc(&self.assignees.join(","))));
        }
        if self.kind == Kind::Discussions {
            q.push(format!("category={}", enc(&self.category)));
        }
        let q = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
        format!("github://{MASK}@{}/{}/{}{num}/{q}", self.owner, self.repo, self.kind.as_str())
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let max = INFO.max_body_len;
        let (title, body) = if self.number.is_some() {
            (String::new(), merged(message, BodyFormat::Markdown, max))
        } else {
            let t = truncate(&title_text(message), 256);
            (if t.is_empty() { APP_DESC.to_string() } else { t }, body_as(message, BodyFormat::Markdown, max))
        };
        if self.kind == Kind::Discussions {
            return self.discussion(transport, title, body).await;
        }
        let (owner, repo) = (self.owner.as_str(), self.repo.as_str());
        let req = match self.number {
            Some(n) => {
                self.post(&["repos", owner, repo, "issues", &n.to_string(), "comments"], json!({ "body": body }))
            }
            None => {
                let mut p = json!({ "title": title, "body": body });
                if !self.labels.is_empty() {
                    p["labels"] = json!(self.labels);
                }
                if !self.assignees.is_empty() {
                    p["assignees"] = json!(self.assignees);
                }
                self.post(&["repos", owner, repo, "issues"], p)
            }
        };
        send_check(transport, req, |v| match graphql_error(v) {
            Some(e) => Err(e),
            None => Ok(v.get("id").map(|i| i.to_string()).or_else(|| json_str(v, "html_url"))),
        })
        .await
    }
}

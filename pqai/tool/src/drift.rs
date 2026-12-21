//! Upstream state: the lock file and the report.

use crate::model::{Model, R};
use crate::remote::{branch_head, enc, slug, str_at, Gh};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

#[derive(Serialize, Deserialize, Default)]
pub struct Lock {
    #[serde(default)]
    eip: BTreeMap<String, EipState>,
    #[serde(default)]
    pr: BTreeMap<String, PrState>,
    #[serde(default)]
    component: BTreeMap<String, HeadState>,
    #[serde(default)]
    watch: BTreeMap<String, WatchState>,
}

#[derive(Serialize, Deserialize)]
struct EipState {
    commit: String,
    date: String,
    title: String,
}

#[derive(Serialize, Deserialize)]
struct PrState {
    state: String,
    head: String,
    updated: String,
}

#[derive(Serialize, Deserialize)]
struct HeadState {
    head: String,
}

#[derive(Serialize, Deserialize, Default)]
struct WatchState {
    #[serde(skip_serializing_if = "Option::is_none")]
    commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    published: Option<String>,
}

const HEADER: &str = "# Written by `pqai drift --write`. Do not edit.\n\n";

pub fn read_lock(path: &std::path::Path) -> R<Option<Lock>> {
    match std::fs::read_to_string(path) {
        Ok(t) => toml::from_str(&t).map(Some).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

pub fn lock_text(lock: &Lock) -> R<String> {
    Ok(HEADER.to_string() + &toml::to_string(lock).map_err(|e| e.to_string())?)
}

fn short(c: &str) -> &str {
    &c[..c.len().min(12)]
}

fn first_commit(v: &serde_json::Value) -> Option<&serde_json::Value> {
    v.as_array().and_then(|a| a.first())
}

fn commit_date(v: &serde_json::Value) -> String {
    str_at(&v["commit"]["committer"], "date")
}

/// The newest commit on the branch, optionally limited to a path.
fn latest_commit(gh: &Gh, slug: &str, branch: &str, path: Option<&str>) -> R<Option<(String, String, String)>> {
    let mut url = format!("/repos/{slug}/commits?sha={}&per_page=1", enc(branch));
    if let Some(p) = path {
        url += &format!("&path={}", enc(p));
    }
    let v = gh.json_required(&url)?;
    Ok(first_commit(&v).map(|c| {
        let msg = str_at(&c["commit"], "message");
        (str_at(c, "sha"), commit_date(c), msg.lines().next().unwrap_or("").to_string())
    }))
}

fn release_watch(gh: &Gh, slug: &str, prefix: &str) -> R<WatchState> {
    for page in 1..=5 {
        let v = gh.json_required(&format!("/repos/{slug}/releases?per_page=100&page={page}"))?;
        let list = v.as_array().cloned().unwrap_or_default();
        let newest =
            list.iter().filter(|r| str_at(r, "tag_name").starts_with(prefix)).max_by_key(|r| str_at(r, "published_at"));
        if let Some(r) = newest {
            let tag = str_at(r, "tag_name");
            let commit = gh.json(&format!("/repos/{slug}/commits/{}", enc(&tag)))?.map(|c| str_at(&c, "sha"));
            return Ok(WatchState { commit, tag: Some(tag), published: Some(str_at(r, "published_at")), date: None });
        }
        if list.len() < 100 {
            break;
        }
    }
    Err(format!("{slug}: no release with tag prefix {prefix:?}"))
}

pub fn compute(m: &Model, gh: &Gh) -> R<Lock> {
    let mut lock = Lock::default();
    let eips: BTreeSet<u32> = m.revisions.values().filter(|r| r.pr.is_none()).map(|r| r.eip).collect();
    for n in eips {
        let found = latest_commit(gh, "ethereum/EIPs", "master", Some(&format!("EIPS/eip-{n}.md")))?;
        if let Some((commit, date, title)) = found {
            lock.eip.insert(n.to_string(), EipState { commit, date, title });
        }
    }
    let prs: BTreeSet<u32> = m.revisions.values().filter_map(|r| r.pr).collect();
    for n in prs {
        let v = gh.json_required(&format!("/repos/ethereum/EIPs/pulls/{n}"))?;
        let state = if v["merged"].as_bool() == Some(true) { "merged".to_string() } else { str_at(&v, "state") };
        lock.pr.insert(
            n.to_string(),
            PrState { state, head: str_at(&v["head"], "sha"), updated: str_at(&v, "updated_at") },
        );
    }
    for (name, c) in &m.components {
        let head = branch_head(&c.repo, &c.branch)?.ok_or_else(|| format!("{name}: branch {} not found", c.branch))?;
        lock.component.insert(name.clone(), HeadState { head });
    }
    for w in &m.watches {
        let s = slug(&format!("https://github.com/{}", w.repo))?;
        let need =
            |f: &Option<String>, what: &str| f.clone().ok_or_else(|| format!("watch {}: {what} is required", w.id));
        let state = match w.kind.as_str() {
            "branch" | "path" => {
                let branch = need(&w.branch, "branch")?;
                let path = if w.kind == "path" { Some(need(&w.path, "path")?) } else { None };
                let found = latest_commit(gh, &s, &branch, path.as_deref())?;
                let (commit, date, _) = found.ok_or_else(|| format!("watch {}: no commit found", w.id))?;
                WatchState { commit: Some(commit), date: path.map(|_| date), ..Default::default() }
            }
            "release" => release_watch(gh, &s, &need(&w.prefix, "prefix")?)?,
            other => return Err(format!("watch {}: unknown kind {other:?}", w.id)),
        };
        lock.watch.insert(w.id.clone(), state);
    }
    Ok(lock)
}

fn flatten(prefix: &str, v: &toml::Value, out: &mut BTreeMap<String, String>) {
    match v {
        toml::Value::Table(t) => t.iter().for_each(|(k, x)| flatten(&format!("{prefix}.{k}"), x, out)),
        toml::Value::String(s) => drop(out.insert(prefix.trim_start_matches('.').to_string(), s.clone())),
        other => drop(out.insert(prefix.trim_start_matches('.').to_string(), other.to_string())),
    }
}

fn flat(lock: &Lock) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Ok(v) = toml::Value::try_from(lock) {
        flatten("", &v, &mut out);
    }
    out
}

pub fn changes(old: &Lock, new: &Lock) -> Vec<String> {
    let (a, b) = (flat(old), flat(new));
    let keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    keys.into_iter()
        .filter_map(|k| match (a.get(k), b.get(k)) {
            (Some(x), Some(y)) if x != y => Some(format!("`{k}` changed from `{x}` to `{y}`.")),
            (None, Some(y)) => Some(format!("`{k}` is new, with value `{y}`.")),
            (Some(x), None) => Some(format!("`{k}` was removed (it was `{x}`).")),
            _ => None,
        })
        .collect()
}

/// How many master commits touched the file after the pinned commit's date.
fn commits_since(gh: &Gh, n: &str, pinned: &str) -> R<String> {
    let c = gh.json_required(&format!("/repos/ethereum/EIPs/commits/{pinned}"))?;
    let since = commit_date(&c);
    let url = format!(
        "/repos/ethereum/EIPs/commits?sha=master&path={}&since={}&per_page=100",
        enc(&format!("EIPS/eip-{n}.md")),
        enc(&since)
    );
    let v = gh.json_required(&url)?;
    let list = v.as_array().cloned().unwrap_or_default();
    let count = list.iter().filter(|x| str_at(x, "sha") != pinned).count();
    Ok(if list.len() >= 100 { "100 or more".to_string() } else { count.to_string() })
}

pub fn report(m: &Model, gh: &Gh, lock: &Lock, previous: Option<&Lock>) -> R<String> {
    let mut o = String::new();
    let profiles_with = |id: &str| -> String {
        let names: Vec<String> = m
            .profiles
            .iter()
            .filter(|(_, p)| p.revisions.iter().any(|r| r == id))
            .map(|(n, _)| format!("`{n}`"))
            .collect();
        if names.is_empty() {
            "no profile".to_string()
        } else {
            names.join(", ")
        }
    };
    let revisions_of =
        |eip: u32, pr: bool| m.revisions.iter().filter(move |(_, r)| r.eip == eip && r.pr.is_some() == pr);
    writeln!(o, "## Proposal texts on ethereum/EIPs master\n").unwrap();
    for (n, s) in &lock.eip {
        writeln!(
            o,
            "EIP-{n}: the latest master commit touching the file is `{}`, dated {} (\"{}\").\n",
            short(&s.commit),
            s.date,
            s.title
        )
        .unwrap();
        for (id, r) in revisions_of(n.parse().unwrap_or(0), false) {
            let since = if r.commit == s.commit { "0".to_string() } else { commits_since(gh, n, &r.commit)? };
            writeln!(
                o,
                "- Revision `{id}` pins `{}` and is used by {}. Master commits touching the file since that commit's date: {since}.",
                short(&r.commit),
                profiles_with(id)
            )
            .unwrap();
        }
        writeln!(o).unwrap();
    }
    writeln!(o, "## Open pull requests on ethereum/EIPs\n").unwrap();
    for (n, s) in &lock.pr {
        writeln!(o, "Pull request #{n} is {}, last updated {}. Head is `{}`.\n", s.state, s.updated, short(&s.head))
            .unwrap();
        for (id, r) in revisions_of(n.parse().unwrap_or(0), true) {
            let moved = if r.commit == s.head {
                "has not moved from the pin".to_string()
            } else {
                format!("has moved from the pin `{}`", short(&r.commit))
            };
            writeln!(o, "- Revision `{id}` is used by {}; the head {moved}.", profiles_with(id)).unwrap();
        }
        writeln!(o).unwrap();
    }
    writeln!(o, "## Components\n").unwrap();
    for (name, s) in &lock.component {
        let c = &m.components[name];
        if s.head == c.commit {
            writeln!(o, "- {name}: branch `{}` is at the pin `{}`.", c.branch, short(&c.commit)).unwrap();
        } else {
            let (status, ahead) = gh.compare(&slug(&c.repo)?, &c.commit, &s.head)?;
            let unit = if ahead == 1 { "commit" } else { "commits" };
            writeln!(
                o,
                "- {name}: branch `{}` is at `{}`; relative to the pin `{}` it is {status} ({ahead} {unit} ahead).",
                c.branch,
                short(&s.head),
                short(&c.commit)
            )
            .unwrap();
        }
    }
    writeln!(o, "\n## Watches\n").unwrap();
    for (id, s) in &lock.watch {
        let mut parts = Vec::new();
        if let Some(t) = &s.tag {
            parts.push(format!("tag `{t}`"))
        }
        if let Some(p) = &s.published {
            parts.push(format!("published {p}"))
        }
        if let Some(c) = &s.commit {
            parts.push(format!("commit `{}`", short(c)))
        }
        if let Some(d) = &s.date {
            parts.push(format!("dated {d}"))
        }
        writeln!(o, "- {id}: {}.", parts.join(", ")).unwrap();
    }
    writeln!(o, "\n## Changed since the last lock\n").unwrap();
    match previous {
        None => writeln!(o, "No previous lock file exists.").unwrap(),
        Some(old) => {
            let list = changes(old, lock);
            if list.is_empty() {
                writeln!(o, "Nothing changed.").unwrap();
            }
            for l in list {
                writeln!(o, "- {l}").unwrap();
            }
        }
    }
    Ok(o)
}

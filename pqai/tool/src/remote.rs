//! GitHub access and the checks that need the network.

use crate::model::{Model, R};
use serde_json::Value;
use std::process::Command;
use std::time::Duration;

const API: &str = "https://api.github.com";

pub struct Gh {
    agent: ureq::Agent,
    token: Option<String>,
}

/// Percent-encodes everything outside the unreserved set.
pub fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// `owner/repo` of a github.com URL.
pub fn slug(repo: &str) -> R<String> {
    repo.strip_prefix("https://github.com/")
        .map(|s| s.trim_end_matches('/').trim_end_matches(".git").to_string())
        .ok_or_else(|| format!("{repo}: not a github.com URL"))
}

impl Gh {
    pub fn new() -> Gh {
        let token = ["GITHUB_TOKEN", "GH_TOKEN"].iter().find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()));
        // HTTPS_PROXY and NO_PROXY are honoured through the environment.
        let agent = ureq::AgentBuilder::new()
            .try_proxy_from_env(true)
            .timeout(Duration::from_secs(60))
            .user_agent("pqai")
            .build();
        Gh { agent, token }
    }

    /// The response, or None for a 404. Server errors and transport errors are retried.
    fn call(&self, url: &str) -> R<Option<ureq::Response>> {
        let mut last = String::new();
        for attempt in 0..3 {
            let mut req = self.agent.get(url).set("User-Agent", "pqai");
            if url.starts_with(API) {
                req = req.set("Accept", "application/vnd.github+json");
                if let Some(t) = &self.token {
                    req = req.set("Authorization", &format!("Bearer {t}"));
                }
            }
            match req.call() {
                Ok(r) => return Ok(Some(r)),
                Err(ureq::Error::Status(404, _)) => return Ok(None),
                Err(ureq::Error::Status(c, _)) if c >= 500 => last = format!("{url}: HTTP {c}"),
                Err(ureq::Error::Status(c, _)) => {
                    let hint = if c == 403 || c == 429 { " (rate limit? set GITHUB_TOKEN)" } else { "" };
                    return Err(format!("{url}: HTTP {c}{hint}"));
                }
                Err(e) => last = format!("{url}: {e}"),
            }
            std::thread::sleep(Duration::from_secs(2 * (attempt + 1)));
        }
        Err(last)
    }

    /// JSON from an API path such as `/repos/o/r/commits`; None for a 404.
    pub fn json(&self, path: &str) -> R<Option<Value>> {
        match self.call(&format!("{API}{path}"))? {
            None => Ok(None),
            Some(r) => r.into_json().map(Some).map_err(|e| format!("{path}: {e}")),
        }
    }

    pub fn json_required(&self, path: &str) -> R<Value> {
        self.json(path)?.ok_or_else(|| format!("{path}: not found"))
    }

    pub fn raw(&self, url: &str) -> R<Option<String>> {
        match self.call(url)? {
            None => Ok(None),
            Some(r) => r.into_string().map(Some).map_err(|e| format!("{url}: {e}")),
        }
    }

    /// `(status, ahead_by)` of head relative to base.
    pub fn compare(&self, slug: &str, base: &str, head: &str) -> R<(String, u64)> {
        let v = self.json_required(&format!("/repos/{slug}/compare/{base}...{head}?per_page=1"))?;
        Ok((str_at(&v, "status"), v["ahead_by"].as_u64().unwrap_or(0)))
    }
}

pub fn str_at(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap_or_default().to_string()
}

/// The head of a branch, from `git ls-remote`.
pub fn branch_head(repo: &str, branch: &str) -> R<Option<String>> {
    let out = Command::new("git")
        .args(["ls-remote", repo, &format!("refs/heads/{branch}")])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if !out.status.success() {
        return Err(format!("git ls-remote {repo}: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(text.split_whitespace().next().map(str::to_string))
}

/// The `#commit` of the Cargo.lock package with this name, for each such package.
fn locked_commits(lock: &str, package: &str) -> R<Vec<String>> {
    let v: toml::Value = toml::from_str(lock).map_err(|e| format!("Cargo.lock: {e}"))?;
    let packages = v.get("package").and_then(|p| p.as_array()).cloned().unwrap_or_default();
    Ok(packages
        .iter()
        .filter(|p| p.get("name").and_then(|n| n.as_str()) == Some(package))
        .filter_map(|p| p.get("source")?.as_str()?.split_once('#').map(|(_, c)| c.to_string()))
        .collect())
}

pub fn check_remote(m: &Model, gh: &Gh) -> Vec<String> {
    let mut e = Vec::new();
    for (name, c) in &m.components {
        let res = (|| -> R<()> {
            let s = slug(&c.repo)?;
            match branch_head(&c.repo, &c.branch)? {
                None => e.push(format!("component {name}: branch {} not found in {}", c.branch, c.repo)),
                Some(h) if h == c.commit => {
                    println!("component {name}: pin is the head of {}", c.branch)
                }
                Some(h) => {
                    let (status, ahead) = gh.compare(&s, &c.commit, &h)?;
                    match status.as_str() {
                        "ahead" => {
                            println!("component {name}: branch is {ahead} commits past the pin")
                        }
                        "identical" => {
                            println!("component {name}: pin is the head of {}", c.branch)
                        }
                        other => e.push(format!(
                            "component {name}: branch {} is {other} relative to the pin {}",
                            c.branch, c.commit
                        )),
                    }
                }
            }
            Ok(())
        })();
        if let Err(x) = res {
            e.push(format!("component {name}: {x}"));
        }
        for (dep, u) in &c.uses {
            let res = (|| -> R<()> {
                let Some(want) = m.components.get(dep).map(|d| d.commit.as_str()) else {
                    return Ok(());
                };
                let url = format!("https://raw.githubusercontent.com/{}/{}/{}", slug(&c.repo)?, c.commit, u.file);
                let text = gh.raw(&url)?.ok_or_else(|| format!("{} not found at the pin", u.file))?;
                let found = locked_commits(&text, &u.package)?;
                if found.iter().any(|f| f == want) {
                    println!("component {name}: {} pins {dep} at the declared commit", u.file);
                } else {
                    e.push(format!(
                        "component {name}: {} pins package {} at {found:?}, but components.toml declares {dep} at {want}",
                        u.file, u.package
                    ));
                }
                Ok(())
            })();
            if let Err(x) = res {
                e.push(format!("component {name}: uses {dep}: {x}"));
            }
        }
    }
    for (id, r) in &m.revisions {
        let res = (|| -> R<()> {
            if gh.json(&format!("/repos/ethereum/EIPs/commits/{}", r.commit))?.is_none() {
                e.push(format!("revision {id}: commit {} not found in ethereum/EIPs", r.commit));
            } else if r.pr.is_none() {
                let path = format!("/repos/ethereum/EIPs/contents/EIPS/eip-{}.md?ref={}", r.eip, r.commit);
                if gh.json(&path)?.is_none() {
                    e.push(format!("revision {id}: EIPS/eip-{}.md does not exist at {}", r.eip, r.commit));
                }
            }
            Ok(())
        })();
        if let Err(x) = res {
            e.push(format!("revision {id}: {x}"));
        }
    }
    e
}

//! Matrix, build and run.

use crate::model::{param_text, Case, Component, Model, R};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Command;

pub fn matrix(m: &Model, layer: Option<&str>, profile: Option<&str>, include_planned: bool) -> Value {
    let mut include = Vec::new();
    for c in &m.cases {
        if (c.status != "active" && !include_planned) || layer.is_some_and(|l| l != c.layer) {
            continue;
        }
        let mut toolchains = BTreeSet::from(["rust".to_string()]);
        for n in &c.needs {
            if let Some(b) = m.components.get(n).and_then(|c| c.build.as_ref()) {
                toolchains.insert(b.toolchain.clone());
            }
        }
        let sets: Vec<BTreeMap<String, toml::Value>> =
            if c.each.is_empty() { vec![BTreeMap::new()] } else { c.each.clone() };
        for p in c.profiles.iter().filter(|p| profile.is_none_or(|w| w == p.as_str())) {
            let environment = m.profiles.get(p).and_then(|x| x.network.as_ref()).map(|n| n.environment.clone());
            for (i, set) in sets.iter().enumerate() {
                let params: BTreeMap<&String, String> = set.iter().map(|(k, v)| (k, param_text(v))).collect();
                include.push(json!({
                    "case": c.id, "layer": c.layer, "profile": p, "param_index": i, "params": params,
                    "needs": c.needs, "tools": c.tools, "toolchains": toolchains,
                    "environment": environment.clone().unwrap_or_default(),
                }));
            }
        }
    }
    json!({ "include": include })
}

fn work_dir(m: &Model) -> PathBuf {
    std::env::var_os("PQAI_WORK").map(PathBuf::from).unwrap_or_else(|| m.root.join(".pqai-work"))
}

fn checkout_dir(m: &Model, name: &str, c: &Component) -> PathBuf {
    work_dir(m).join(format!("{name}-{}", &c.commit[..12]))
}

fn git(dir: &std::path::Path, args: &[&str]) -> R<String> {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(args)
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(format!("git {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// Checks out the component at its pin and builds it; returns the binary.
pub fn build(m: &Model, name: &str) -> R<PathBuf> {
    let c = m.components.get(name).ok_or_else(|| format!("{name}: not a component"))?;
    let b = c.build.as_ref().ok_or_else(|| format!("{name}: has no build declared"))?;
    let dir = checkout_dir(m, name, c);
    let bin = dir.join(&b.bin);
    if bin.exists() {
        return Ok(bin);
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !dir.join(".git").exists() {
        git(&dir, &["init", "-q"])?;
    }
    if git(&dir, &["rev-parse", "HEAD"]).ok().as_deref() != Some(c.commit.as_str()) {
        eprintln!("fetching {} at {}", c.repo, c.commit);
        git(&dir, &["fetch", "-q", "--depth", "1", &c.repo, &c.commit])?;
        git(&dir, &["checkout", "-q", "FETCH_HEAD"])?;
    }
    eprintln!("building {name} in {}", dir.display());
    // Build output goes to stderr so that the last line of stdout is the binary.
    let status = Command::new("bash")
        .current_dir(&dir)
        .args(["-c", &format!("exec 1>&2; {}", b.run)])
        .status()
        .map_err(|e| format!("bash: {e}"))?;
    if !status.success() {
        return Err(format!("{name}: build failed ({status})"));
    }
    if !bin.exists() {
        return Err(format!("{name}: build finished but {} does not exist", bin.display()));
    }
    Ok(bin)
}

pub struct RunOpts {
    pub case: String,
    pub profile: String,
    pub param_index: usize,
    pub bins: Vec<String>,
    pub dry_run: bool,
}

fn env_name(component: &str) -> String {
    component.to_uppercase().replace('-', "_")
}

fn find_case<'a>(m: &'a Model, id: &str) -> R<&'a Case> {
    m.cases.iter().find(|c| c.id == id).ok_or_else(|| format!("{id}: no such case"))
}

/// Runs a case script; returns its exit status.
pub fn run(m: &Model, o: &RunOpts) -> R<i32> {
    let case = find_case(m, &o.case)?;
    if !case.profiles.contains(&o.profile) {
        return Err(format!("case {} does not apply to profile {} (it lists {:?})", case.id, o.profile, case.profiles));
    }
    if case.status != "active" && !o.dry_run {
        return Err(format!("case {} is {}; only --dry-run is allowed", case.id, case.status));
    }
    let profile = &m.profiles[&o.profile];
    let params = match (case.each.is_empty(), case.each.get(o.param_index)) {
        (true, _) if o.param_index == 0 => BTreeMap::new(),
        (_, Some(set)) => set.clone(),
        _ => {
            return Err(format!(
                "case {} has {} parameter sets; index {} is out of range",
                case.id,
                case.each.len().max(1),
                o.param_index
            ))
        }
    };
    let mut bins = BTreeMap::new();
    for b in &o.bins {
        let (n, p) = b.split_once('=').ok_or_else(|| format!("--bin {b}: expected NAME=PATH"))?;
        if !m.components.contains_key(n) {
            return Err(format!("--bin {b}: {n} is not a component"));
        }
        bins.insert(n.to_string(), PathBuf::from(p));
    }
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    env.insert("PQAI_ROOT".into(), m.root.display().to_string());
    env.insert("PQAI_CASE".into(), case.id.clone());
    env.insert("PQAI_PROFILE".into(), o.profile.clone());
    for (name, c) in &m.components {
        let v = env_name(name);
        env.insert(format!("PQAI_{v}_REPO"), c.repo.clone());
        env.insert(format!("PQAI_{v}_COMMIT"), c.commit.clone());
        if let Some(sel) = profile.select.get(name) {
            env.insert(format!("PQAI_SELECT_{v}"), sel.clone());
        }
    }
    let wanted: BTreeSet<&String> = case.needs.iter().chain(bins.keys()).collect();
    for name in wanted {
        let c = &m.components[name];
        let built = c.build.as_ref().map(|b| checkout_dir(m, name, c).join(&b.bin)).filter(|p| p.exists());
        let key = format!("PQAI_{}_BIN", env_name(name));
        match bins.get(name).cloned().or(built) {
            Some(p) => drop(env.insert(key, p.display().to_string())),
            None if o.dry_run => {
                drop(env.insert(key, format!("(unresolved: run `pqai build {name}` or pass --bin {name}=PATH)")))
            }
            None => {
                return Err(format!("case {} needs {name}: run `pqai build {name}` or pass --bin {name}=PATH", case.id))
            }
        }
    }
    if let Some(n) = &profile.network {
        env.insert("PQAI_RPC".into(), n.rpc.clone());
        env.insert("PQAI_CHAIN_ID".into(), n.chain_id.to_string());
        env.insert("PQAI_EXPLORER".into(), n.explorer.clone());
    }
    for (k, v) in &params {
        env.insert(format!("PQAI_PARAM_{}", k.to_uppercase()), param_text(v));
    }
    let script = m.root.join("pqai").join(&case.run);
    if o.dry_run {
        println!("cd {}", m.root.display());
        for (k, v) in &env {
            println!("{k}={v}");
        }
        println!("bash {}", script.display());
        return Ok(0);
    }
    let status =
        Command::new("bash").arg(&script).current_dir(&m.root).envs(&env).status().map_err(|e| format!("bash: {e}"))?;
    Ok(status.code().unwrap_or(1))
}

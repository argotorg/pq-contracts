//! The declarative data files and the checks that need no network.

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub type R<T> = Result<T, String>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // fields kept for schema validation and documentation
pub struct Revision {
    pub eip: u32,
    pub pr: Option<u32>,
    pub commit: String,
    pub title: String,
    pub amends: Option<u32>,
    #[serde(default)]
    pub requires: Vec<u32>,
    #[serde(default)]
    pub opcodes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Use {
    pub file: String,
    pub package: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Build {
    pub run: String,
    pub bin: String,
    pub toolchain: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // fields kept for schema validation and documentation
pub struct Component {
    pub kind: String,
    pub title: String,
    pub repo: String,
    pub branch: String,
    pub commit: String,
    #[serde(default)]
    pub uses: BTreeMap<String, Use>,
    pub build: Option<Build>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub chain_id: u64,
    pub rpc: String,
    pub explorer: String,
    pub environment: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // fields kept for schema validation and documentation
pub struct Profile {
    pub description: String,
    pub status: String,
    pub base: String,
    pub revisions: Vec<String>,
    #[serde(default)]
    pub select: BTreeMap<String, String>,
    pub network: Option<Network>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // fields kept for schema validation and documentation
pub struct Case {
    pub id: String,
    pub layer: String,
    pub status: String,
    pub description: String,
    pub profiles: Vec<String>,
    #[serde(default)]
    pub needs: Vec<String>,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub each: Vec<BTreeMap<String, toml::Value>>,
    pub run: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Watch {
    pub id: String,
    pub kind: String,
    pub repo: String,
    pub branch: Option<String>,
    pub path: Option<String>,
    pub prefix: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proposals {
    revision: BTreeMap<String, Revision>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Components {
    component: BTreeMap<String, Component>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cases {
    case: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upstream {
    #[serde(default)]
    watch: Vec<Watch>,
}

pub struct Model {
    pub root: PathBuf,
    pub revisions: BTreeMap<String, Revision>,
    pub components: BTreeMap<String, Component>,
    /// Keyed by file stem.
    pub profiles: BTreeMap<String, Profile>,
    pub cases: Vec<Case>,
    pub watches: Vec<Watch>,
}

fn parse<T: serde::de::DeserializeOwned>(what: &str, text: &str) -> R<T> {
    toml::from_str(text).map_err(|e| format!("{what}: {e}"))
}

impl Model {
    pub fn load(root: &Path) -> R<Model> {
        let dir = root.join("pqai");
        let read = |p: PathBuf| std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()));
        let mut profiles = Vec::new();
        let entries = std::fs::read_dir(dir.join("profiles")).map_err(|e| format!("pqai/profiles: {e}"))?;
        for entry in entries {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.extension().is_some_and(|x| x == "toml") {
                let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
                profiles.push((stem, read(path)?));
            }
        }
        let texts = [
            read(dir.join("proposals.toml"))?,
            read(dir.join("components.toml"))?,
            read(dir.join("cases.toml"))?,
            read(dir.join("upstream.toml"))?,
        ];
        Model::parse(root, &texts[0], &texts[1], &profiles, &texts[2], &texts[3])
    }

    pub fn parse(
        root: &Path,
        proposals: &str,
        components: &str,
        profiles: &[(String, String)],
        cases: &str,
        upstream: &str,
    ) -> R<Model> {
        let mut parsed = BTreeMap::new();
        for (name, text) in profiles {
            parsed.insert(name.clone(), parse::<Profile>(&format!("profiles/{name}.toml"), text)?);
        }
        Ok(Model {
            root: root.to_path_buf(),
            revisions: parse::<Proposals>("proposals.toml", proposals)?.revision,
            components: parse::<Components>("components.toml", components)?.component,
            profiles: parsed,
            cases: parse::<Cases>("cases.toml", cases)?.case,
            watches: parse::<Upstream>("upstream.toml", upstream)?.watch,
        })
    }
}

/// A case parameter as the text a script receives.
pub fn param_text(v: &toml::Value) -> String {
    match v {
        toml::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn is_commit(c: &str) -> bool {
    c.len() == 40 && c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Every error that can be found without the network or the file system.
pub fn check(m: &Model) -> Vec<String> {
    let mut e = Vec::new();
    for (id, r) in &m.revisions {
        if !is_commit(&r.commit) {
            e.push(format!("revision {id}: commit {:?} is not 40 lowercase hex digits", r.commit));
        }
    }
    for (name, c) in &m.components {
        if !is_commit(&c.commit) {
            e.push(format!("component {name}: commit {:?} is not 40 lowercase hex digits", c.commit));
        }
        if !["compiler", "runtime", "tool"].contains(&c.kind.as_str()) {
            e.push(format!("component {name}: kind {:?} is not compiler, runtime or tool", c.kind));
        }
        for dep in c.uses.keys().filter(|k| !m.components.contains_key(*k)) {
            e.push(format!("component {name}: uses {dep:?}, which is not a component"));
        }
        if let Some(b) = &c.build {
            if !["rust", "go"].contains(&b.toolchain.as_str()) {
                e.push(format!("component {name}: build.toolchain {:?} is not rust or go", b.toolchain));
            }
        }
    }
    for (name, p) in &m.profiles {
        check_profile(m, name, p, &mut e);
    }
    let mut ids = BTreeSet::new();
    for c in &m.cases {
        let id = &c.id;
        if !ids.insert(id.as_str()) {
            e.push(format!("case {id}: id is used twice"));
        }
        if !["compile", "execute", "network"].contains(&c.layer.as_str()) {
            e.push(format!("case {id}: layer {:?} is not compile, execute or network", c.layer));
        }
        if !["active", "planned"].contains(&c.status.as_str()) {
            e.push(format!("case {id}: status {:?} is not active or planned", c.status));
        }
        for p in &c.profiles {
            match m.profiles.get(p) {
                None => e.push(format!("case {id}: profile {p:?} does not exist")),
                Some(prof) if c.layer == "network" && prof.network.is_none() => {
                    e.push(format!("case {id}: network case lists profile {p}, which has no [network] table"))
                }
                Some(_) => {}
            }
        }
        for n in c.needs.iter().filter(|n| !m.components.contains_key(*n)) {
            e.push(format!("case {id}: needs {n:?}, which is not a component"));
        }
    }
    e
}

fn check_profile(m: &Model, name: &str, p: &Profile, e: &mut Vec<String>) {
    if !["implemented", "target"].contains(&p.status.as_str()) {
        e.push(format!("profile {name}: status {:?} is not implemented or target", p.status));
    }
    for k in p.select.keys().filter(|k| !m.components.contains_key(*k)) {
        e.push(format!("profile {name}: select key {k:?} is not a component"));
    }
    let mut members = Vec::new();
    for id in &p.revisions {
        match m.revisions.get(id) {
            Some(r) => members.push((id.as_str(), r)),
            None => e.push(format!("profile {name}: revision {id:?} does not exist")),
        }
    }
    let mut by_eip: BTreeMap<u32, &str> = BTreeMap::new();
    let mut by_opcode: BTreeMap<String, &str> = BTreeMap::new();
    for (id, r) in &members {
        if let Some(other) = by_eip.insert(r.eip, id) {
            e.push(format!("profile {name}: revisions {other} and {id} both have eip {}", r.eip));
        }
        for op in &r.opcodes {
            if let Some(other) = by_opcode.insert(op.to_lowercase(), id) {
                if other != *id {
                    e.push(format!("profile {name}: revisions {other} and {id} both assign opcode {op}"));
                }
            }
        }
    }
    for (id, r) in &members {
        for n in r.requires.iter().filter(|n| !by_eip.contains_key(n)) {
            e.push(format!("profile {name}: revision {id} requires {n}, which the profile does not include"));
        }
        if let Some(a) = r.amends.filter(|a| !by_eip.contains_key(a)) {
            e.push(format!("profile {name}: revision {id} amends {a}, which the profile does not include"));
        }
    }
}

/// Errors about the case scripts, which live on disk.
pub fn check_scripts(m: &Model) -> Vec<String> {
    use std::os::unix::fs::PermissionsExt;
    let mut e = Vec::new();
    for c in &m.cases {
        let path = m.root.join("pqai").join(&c.run);
        match std::fs::metadata(&path) {
            Err(_) => e.push(format!("case {}: script {} does not exist", c.id, c.run)),
            Ok(md) if md.permissions().mode() & 0o111 == 0 => {
                e.push(format!("case {}: script {} is not executable", c.id, c.run))
            }
            Ok(_) => {}
        }
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;

    const C1: &str = "1111111111111111111111111111111111111111";

    fn errors(proposals: &str, profile: &str) -> Vec<String> {
        let m = Model::parse(
            Path::new("."),
            proposals,
            "[component.x]\nkind = \"tool\"\ntitle = \"x\"\nrepo = \"https://github.com/a/b\"\nbranch = \"m\"\ncommit = \"1111111111111111111111111111111111111111\"\n",
            &[("p".into(), profile.into())],
            "case = []\n",
            "",
        )
        .unwrap();
        check(&m)
    }

    fn rev(id: &str, extra: &str) -> String {
        format!("[revision.{id}]\ntitle = \"t\"\ncommit = \"{C1}\"\n{extra}\n")
    }

    fn profile(ids: &[&str]) -> String {
        let list: Vec<String> = ids.iter().map(|i| format!("\"{i}\"")).collect();
        format!("description = \"d\"\nstatus = \"target\"\nbase = \"b\"\nrevisions = [{}]\n", list.join(","))
    }

    #[test]
    fn valid_profile_has_no_errors() {
        let props = rev("a", "eip = 1") + &rev("b", "eip = 2\nrequires = [1]");
        assert!(errors(&props, &profile(&["a", "b"])).is_empty());
    }

    #[test]
    fn duplicate_eip() {
        let props = rev("a", "eip = 1") + &rev("b", "eip = 1");
        let e = errors(&props, &profile(&["a", "b"]));
        assert_eq!(e, ["profile p: revisions a and b both have eip 1"]);
    }

    #[test]
    fn opcode_clash() {
        let props = rev("a", "eip = 1\nopcodes = [\"0xa7\"]") + &rev("b", "eip = 2\nopcodes = [\"0xA7\"]");
        let e = errors(&props, &profile(&["a", "b"]));
        assert_eq!(e, ["profile p: revisions a and b both assign opcode 0xA7"]);
    }

    #[test]
    fn missing_requires_and_amends() {
        let props = rev("a", "eip = 5\nrequires = [9]\namends = 7");
        let e = errors(&props, &profile(&["a"]));
        assert_eq!(e.len(), 2);
        assert!(e[0].contains("requires 9"));
        assert!(e[1].contains("amends 7"));
    }

    #[test]
    fn bad_commit_is_reported() {
        let props = rev("a", "eip = 1").replace(C1, &"A".repeat(40));
        assert!(errors(&props, &profile(&["a"]))[0].contains("40 lowercase hex"));
    }
}

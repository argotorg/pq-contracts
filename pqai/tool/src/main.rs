//! pqai: checks, builds and runs the declarative PQAI test scaffold.

mod drift;
mod exec;
mod model;
mod remote;

use clap::{Parser, Subcommand};
use model::{Model, R};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "pqai", about = "Checks, builds and runs the PQAI test scaffold")]
struct Cli {
    /// Repository root; default is the nearest parent holding pqai/proposals.toml
    #[arg(long, global = true)]
    root: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Validate the data files; with --remote, also against GitHub
    Check {
        #[arg(long)]
        remote: bool,
    },
    /// Report upstream state and optionally write pqai/upstream.lock
    Drift {
        #[arg(long)]
        write: bool,
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// Print the GitHub Actions matrix as JSON
    Matrix {
        #[arg(long)]
        layer: Option<String>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        include_planned: bool,
    },
    /// Check out and build a component at its pinned commit
    Build { component: String },
    /// Run one case for one profile
    Run {
        case: String,
        #[arg(long)]
        profile: String,
        #[arg(long, default_value_t = 0)]
        param_index: usize,
        /// NAME=PATH, a binary to use instead of the built one
        #[arg(long = "bin")]
        bins: Vec<String>,
        #[arg(long)]
        dry_run: bool,
    },
}

fn find_root(given: Option<PathBuf>) -> R<PathBuf> {
    let start = match given {
        Some(p) => p,
        None => std::env::current_dir().map_err(|e| e.to_string())?,
    };
    let start = start.canonicalize().map_err(|e| format!("{}: {e}", start.display()))?;
    let mut dir = Some(start.as_path());
    while let Some(d) = dir {
        if d.join("pqai/proposals.toml").is_file() {
            return Ok(d.to_path_buf());
        }
        dir = d.parent();
    }
    Err("no pqai/proposals.toml found in the current directory or its parents (see --root)".into())
}

fn real_main() -> R<i32> {
    let cli = Cli::parse();
    let root = find_root(cli.root)?;
    let m = Model::load(&root)?;
    match cli.cmd {
        Cmd::Check { remote } => {
            let mut errors = model::check(&m);
            errors.extend(model::check_scripts(&m));
            if remote {
                errors.extend(remote::check_remote(&m, &remote::Gh::new()));
            }
            for e in &errors {
                eprintln!("error: {e}");
            }
            if errors.is_empty() {
                println!("pqai check: no errors");
                Ok(0)
            } else {
                eprintln!("pqai check: {} errors", errors.len());
                Ok(1)
            }
        }
        Cmd::Drift { write, report } => {
            let gh = remote::Gh::new();
            let path = root.join("pqai/upstream.lock");
            let previous = drift::read_lock(&path)?;
            let lock = drift::compute(&m, &gh)?;
            let text = drift::report(&m, &gh, &lock, previous.as_ref())?;
            print!("{text}");
            if let Some(f) = report {
                std::fs::write(&f, &text).map_err(|e| format!("{}: {e}", f.display()))?;
            }
            if write {
                std::fs::write(&path, drift::lock_text(&lock)?).map_err(|e| format!("{}: {e}", path.display()))?;
            }
            Ok(0)
        }
        Cmd::Matrix { layer, profile, include_planned } => {
            let v = exec::matrix(&m, layer.as_deref(), profile.as_deref(), include_planned);
            println!("{v}");
            Ok(0)
        }
        Cmd::Build { component } => {
            println!("{}", exec::build(&m, &component)?.display());
            Ok(0)
        }
        Cmd::Run { case, profile, param_index, bins, dry_run } => {
            exec::run(&m, &exec::RunOpts { case, profile, param_index, bins, dry_run })
        }
    }
}

fn main() {
    match real_main() {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    }
}

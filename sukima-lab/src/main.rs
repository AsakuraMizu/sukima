//! sukima-lab: runs perturbation cases against sukima, each in a fresh set of
//! network namespaces. Meant to run as root inside a disposable container (see
//! run.sh).

mod case;
mod topology;

use std::{
    fs, io,
    os::unix::fs::MetadataExt as _,
    path::PathBuf,
    process::{Command, ExitCode},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

use anyhow::{Context as _, bail};
use clap::Parser;
use serde::Serialize;

use crate::case::{Case, Env, Failure, Paths};

#[derive(Parser)]
struct Args {
    /// Case files.
    #[arg(default_value = "sukima-lab/cases.toml")]
    cases: Vec<PathBuf>,
    /// Only run cases whose name contains this.
    #[arg(long)]
    filter: Option<String>,
    /// Cases run at once.
    #[arg(short, long, default_value_t = 8)]
    jobs: usize,
    /// Seconds a probe may take before it counts as failed.
    #[arg(long, default_value_t = 3)]
    timeout: u64,
    /// Also write the results as JSON to this file.
    #[arg(long)]
    json: Option<PathBuf>,
}

#[derive(Serialize)]
struct Report<'a> {
    name: &'a str,
    /// Why each path's request did not complete; none if the case could not
    /// run.
    failures: Option<Paths<Failure>>,
    verdict: Verdict,
    error: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
enum Verdict {
    /// sukima reached the origin.
    Ok,
    /// sukima lost the origin with no known reason.
    Fail,
    /// sukima lost the origin for the case's known reason.
    Known,
    /// sukima reached the origin despite a known reason not to: the case's
    /// `known` is stale.
    Fixed,
    /// The host's own request did not do what the case says, so the
    /// perturbation is not the one the case means to test.
    Invalid,
    /// The case could not run.
    Error,
}

impl Verdict {
    fn of(case: &Case, failures: Option<&Paths<Failure>>) -> Self {
        let Some(failures) = failures else {
            return Self::Error;
        };
        if failures.direct.is_none() != case.host_reaches() {
            return Self::Invalid;
        }
        match (failures.sukima.is_none(), case.known.is_some()) {
            (true, false) => Self::Ok,
            (false, false) => Self::Fail,
            (false, true) => Self::Known,
            (true, true) => Self::Fixed,
        }
    }

    fn expected(self) -> bool {
        matches!(self, Self::Ok | Self::Known)
    }
}

fn main() -> anyhow::Result<ExitCode> {
    let args = Args::parse();
    let mut cases = vec![];
    for path in &args.cases {
        cases.extend(case::load(path)?);
    }
    if let Some(filter) = &args.filter {
        cases.retain(|c| c.name.contains(filter.as_str()));
    }
    if cases.is_empty() {
        bail!("no cases to run");
    }

    let env = Env {
        sukima: std::env::current_exe()?.with_file_name("sukima"),
        work: std::env::current_dir()?.join("target/sukima-lab"),
        timeout: args.timeout,
    };
    match fs::remove_dir_all(&env.work) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }

    let results = run_all(&cases, &env, args.jobs);
    // The lab runs as root; the logs go to whoever owns the working directory.
    let owner = fs::metadata(".")?;
    Command::new("chown")
        .arg("-R")
        .arg(format!("{}:{}", owner.uid(), owner.gid()))
        .arg(&env.work)
        .status()?;

    let reports: Vec<Report> = cases
        .iter()
        .zip(results)
        .map(|(case, result)| {
            let (failures, error) = match result {
                Ok(failures) => (Some(failures), None),
                Err(e) => (None, Some(format!("{e:#}"))),
            };
            Report {
                name: &case.name,
                verdict: Verdict::of(case, failures.as_ref()),
                failures,
                error,
            }
        })
        .collect();

    let width = cases.iter().map(|c| c.name.len()).max().unwrap_or(0);
    let mut failed = 0;
    for (i, report) in reports.iter().enumerate() {
        let reached = |path: fn(&Paths<Failure>) -> &Failure| match &report.failures {
            Some(f) if path(f).is_none() => "yes",
            Some(_) => "no",
            None => "-",
        };
        println!(
            "{:width$}  direct {:3}  sukima {:3}  {:?}",
            report.name,
            reached(|f| &f.direct),
            reached(|f| &f.sukima),
            report.verdict,
        );
        if report.verdict.expected() {
            continue;
        }
        failed += 1;
        if let Some(error) = &report.error {
            println!("  error: {error}");
        }
        if let Some(failures) = &report.failures {
            for (path, failure) in [("direct", &failures.direct), ("sukima", &failures.sukima)] {
                if let Some(failure) = failure {
                    println!("  {path}: {failure}");
                }
            }
        }
        let dir = env.dir(&prefix(i));
        let log = topology::tail(&dir.join(topology::SUKIMA_LOG), 20);
        if !log.is_empty() {
            println!("  sukima log:\n{log}");
        }
        println!("  logs: {}", dir.display());
    }
    println!("{} cases, {failed} not as expected", reports.len());

    if let Some(path) = &args.json {
        fs::write(path, serde_json::to_vec_pretty(&reports)?)
            .with_context(|| format!("write {}", path.display()))?;
    }
    Ok(if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Runs the cases on `jobs` threads, returning results in case order.
fn run_all(cases: &[Case], env: &Env, jobs: usize) -> Vec<anyhow::Result<Paths<Failure>>> {
    let next = AtomicUsize::new(0);
    let results = Mutex::new((0..cases.len()).map(|_| None).collect::<Vec<_>>());
    thread::scope(|s| {
        for _ in 0..jobs.max(1) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(case) = cases.get(i) else { break };
                    let result = case.run(&prefix(i), env);
                    results.lock().expect("results lock")[i] = Some(result);
                }
            });
        }
    });
    results
        .into_inner()
        .expect("results lock")
        .into_iter()
        .map(|r| r.expect("every case ran"))
        .collect()
}

/// Namespace and directory prefix of the `i`th case.
fn prefix(i: usize) -> String {
    format!("c{i}")
}

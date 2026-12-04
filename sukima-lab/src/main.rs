//! sukima-lab: runs perturbation cases against sukima, each in a fresh set of
//! network namespaces. Meant to run as root inside a disposable container (see
//! run.sh).

mod case;
mod topology;

use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use anyhow::{Context as _, bail};
use clap::Parser;
use serde::{Serialize, Serializer};

use crate::case::{Case, Env, Paths, Probe};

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
    /// Seconds a request may take before it counts as failed.
    #[arg(long = "timeout", default_value_t = 3)]
    timeout_secs: u64,
}

/// Parent of each case's config and log directory and of the results file,
/// relative to the repository. run.sh hands it to the repository's owner.
const WORK: &str = "target/sukima-lab";
/// The results as JSON, in `WORK`.
const RESULTS: &str = "results.json";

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
        // Absolute, since some services change directory after starting.
        work: std::env::current_dir()?.join(WORK),
        timeout: Duration::from_secs(args.timeout_secs),
    };
    match fs::remove_dir_all(&env.work) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let jobs = args.jobs.max(1);
    println!(
        "running {} cases, {jobs} at a time; logs and {RESULTS} in {WORK}",
        cases.len()
    );
    let table = Table::new(&cases);
    table.header();
    let reports = run_all(&cases, &env, jobs, |done, report| table.row(done, report));
    let results = env.work.join(RESULTS);
    fs::write(&results, serde_json::to_vec_pretty(&reports)?)
        .with_context(|| format!("write {}", results.display()))?;

    let unexpected: Vec<_> = reports
        .iter()
        .enumerate()
        .filter(|(_, report)| !report.verdict.is_expected())
        .collect();
    for &(i, report) in &unexpected {
        println!();
        print_details(&cases[i], report, &Path::new(WORK).join(prefix(i)));
    }
    println!();
    println!(
        "{} cases, {} not as expected",
        reports.len(),
        unexpected.len()
    );
    Ok(if unexpected.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Runs the cases on `jobs` threads, calling `on_done` with the number of
/// cases done so far as each finishes, and returns the reports in case order.
fn run_all<'a>(
    cases: &'a [Case],
    env: &Env,
    jobs: usize,
    mut on_done: impl FnMut(usize, &Report),
) -> Vec<Report<'a>> {
    let next = AtomicUsize::new(0);
    let mut reports: Vec<Option<Report>> = (0..cases.len()).map(|_| None).collect();
    thread::scope(|s| {
        let (done_tx, done_rx) = mpsc::channel();
        for _ in 0..jobs {
            let (done_tx, next) = (done_tx.clone(), &next);
            s.spawn(move || {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(case) = cases.get(i) else { break };
                    let result = case.run(&prefix(i), env);
                    done_tx
                        .send((i, result))
                        .expect("the receiver outlives the workers");
                }
            });
        }
        drop(done_tx);
        for (done, (i, result)) in done_rx.iter().enumerate() {
            let report = Report::new(&cases[i], result);
            on_done(done + 1, &report);
            reports[i] = Some(report);
        }
    });
    reports
        .into_iter()
        .map(|r| r.expect("every case ran"))
        .collect()
}

/// Prints why a case did not go as expected, with the end of its sukima log.
fn print_details(case: &Case, report: &Report, dir: &Path) {
    println!("{}: {}", report.name, report.verdict);
    if let Some(error) = &report.error {
        println!("  error: {error}");
    }
    if let Some(probes) = &report.probes {
        match report.verdict {
            Verdict::Invalid => println!(
                "  direct: {}, but the case expects it to {}",
                match &probes.direct {
                    Ok(()) => "completed".to_owned(),
                    Err(reason) => format!("failed ({reason})"),
                },
                if case.expects_direct() {
                    "complete"
                } else {
                    "fail"
                },
            ),
            Verdict::Fixed => {
                let known = case.known.as_deref().unwrap_or_default();
                println!("  sukima completed despite the known reason: {known}");
            }
            _ => {
                if let Err(reason) = &probes.sukima {
                    println!("  sukima: {reason}");
                }
            }
        }
    }
    let log = topology::tail(&dir.join(topology::SUKIMA_LOG), 20);
    if !log.is_empty() {
        println!("  sukima log:\n{log}");
    }
    println!("  logs: {}", dir.display());
}

/// Returns the namespace and directory prefix of the `i`th case.
fn prefix(i: usize) -> String {
    format!("c{i}")
}

/// The result table, printed a row at a time as cases finish.
struct Table {
    total: usize,
    /// Width of the progress column, such as `12/16`.
    progress_width: usize,
    name_width: usize,
}

impl Table {
    fn new(cases: &[Case]) -> Self {
        let total = cases.len();
        Self {
            total,
            progress_width: 2 * total.to_string().len() + 1,
            name_width: cases
                .iter()
                .map(|c| c.name.len())
                .chain(["case".len()])
                .max()
                .unwrap_or_default(),
        }
    }

    fn header(&self) {
        println!(
            "{:pw$}  {:nw$}  direct  sukima  verdict",
            "",
            "case",
            pw = self.progress_width,
            nw = self.name_width,
        );
    }

    /// Prints the row of `report`, the `done`th case to finish.
    fn row(&self, done: usize, report: &Report) {
        let reached = |path: fn(&Paths<Probe>) -> &Probe| match &report.probes {
            Some(probes) if path(probes).is_ok() => "yes",
            Some(_) => "no",
            None => "-",
        };
        println!(
            "{:>pw$}  {:nw$}  {:6}  {:6}  {}",
            format!("{done}/{}", self.total),
            report.name,
            reached(|p| &p.direct),
            reached(|p| &p.sukima),
            report.verdict,
            pw = self.progress_width,
            nw = self.name_width,
        );
    }
}

#[derive(Serialize)]
struct Report<'a> {
    name: &'a str,
    /// Each path's request: null if it completed, else why not; none if the
    /// case could not run.
    #[serde(serialize_with = "serialize_probes")]
    probes: Option<Paths<Probe>>,
    verdict: Verdict,
    error: Option<String>,
}

fn serialize_probes<S: Serializer>(
    probes: &Option<Paths<Probe>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    probes
        .as_ref()
        .map(|p| Paths {
            direct: p.direct.as_ref().err(),
            sukima: p.sukima.as_ref().err(),
        })
        .serialize(serializer)
}

impl<'a> Report<'a> {
    fn new(case: &'a Case, result: anyhow::Result<Paths<Probe>>) -> Self {
        let (probes, error) = match result {
            Ok(probes) => (Some(probes), None),
            Err(e) => (None, Some(format!("{e:#}"))),
        };
        Self {
            name: &case.name,
            verdict: Verdict::of(case, probes.as_ref()),
            probes,
            error,
        }
    }
}

#[derive(Clone, Copy, Serialize)]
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
    /// The direct request did not do what the case says, so the
    /// perturbation is not the one the case means to test.
    Invalid,
    /// The case could not run.
    Error,
}

impl Verdict {
    /// Judges a case from its probes, none if it could not run.
    fn of(case: &Case, probes: Option<&Paths<Probe>>) -> Self {
        let Some(probes) = probes else {
            return Self::Error;
        };
        if probes.direct.is_ok() != case.expects_direct() {
            return Self::Invalid;
        }
        match (probes.sukima.is_ok(), case.known.is_some()) {
            (true, false) => Self::Ok,
            (false, false) => Self::Fail,
            (false, true) => Self::Known,
            (true, true) => Self::Fixed,
        }
    }

    /// Returns whether the case went as its definition says.
    fn is_expected(self) -> bool {
        matches!(self, Self::Ok | Self::Known)
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ok => "ok",
            Self::Fail => "fail",
            Self::Known => "known",
            Self::Fixed => "fixed",
            Self::Invalid => "invalid",
            Self::Error => "error",
        })
    }
}

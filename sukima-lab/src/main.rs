//! sukima-lab: runs cases against sukima in each scenario they name, each run
//! in a fresh set of network namespaces. Meant to run as root inside a
//! disposable container (see run.sh).

mod case;
mod stream;
mod topology;

use std::{
    fmt, fs, io,
    num::NonZeroU64,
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

use crate::case::{Case, Env, Paths, Plan, Probe, Scenario};

#[derive(Parser)]
struct Args {
    /// Lab file with the scenarios and cases.
    #[arg(default_value = "sukima-lab/lab.toml")]
    file: PathBuf,
    /// Select a scenario by name, `all` for non-comparison scenarios, or
    /// `comparison` for comparisons. Repeat to combine. Omit for defaults.
    #[arg(long)]
    scenario: Vec<String>,
    /// Only run cases whose name contains this.
    #[arg(long)]
    filter: Option<String>,
    /// Runs at once.
    #[arg(short, long, default_value_t = 16)]
    jobs: usize,
    /// Per-request timeout in seconds (at least 1).
    #[arg(long = "timeout")]
    timeout_secs: Option<NonZeroU64>,
}

/// Parent of each run's config and log directory and of the results file,
/// relative to the repository. run.sh hands it to the repository's owner.
const WORK: &str = "target/sukima-lab";
/// The results as JSON, in `WORK`.
const RESULTS: &str = "results.json";

fn main() -> anyhow::Result<ExitCode> {
    let args = Args::parse();
    let plan = Plan::load(&args.file)?;
    let scenarios = plan.select(&args.scenario)?;
    let cases: Vec<&Case> = plan
        .cases
        .iter()
        .filter(|case| {
            args.filter
                .as_ref()
                .is_none_or(|f| case.name.contains(f.as_str()))
        })
        .collect();
    if cases.is_empty() {
        bail!("no cases match");
    }
    let runs: Vec<(&Case, &Scenario)> = cases
        .iter()
        .flat_map(|&case| scenarios.iter().map(move |&scenario| (case, scenario)))
        .collect();

    let env = Env {
        sukima: std::env::current_exe()?.with_file_name("sukima"),
        // Absolute, since some services change directory after starting.
        work: std::env::current_dir()?.join(WORK),
        timeout: args
            .timeout_secs
            .map(|secs| Duration::from_secs(secs.get())),
    };
    match fs::remove_dir_all(&env.work) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let jobs = args.jobs.max(1);
    let names: Vec<&str> = scenarios.iter().map(|s| s.name.as_str()).collect();
    println!(
        "running {} cases in {}, {} runs, {jobs} at a time; logs and {RESULTS} in {WORK}",
        cases.len(),
        names.join(", "),
        runs.len(),
    );
    let table = Table::new(&runs, scenarios.len() > 1);
    table.header();
    let reports = run_all(&runs, &env, jobs, |done, report| table.row(done, report));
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
        let (case, scenario) = runs[i];
        print_details(case, scenario, report, &Path::new(WORK).join(prefix(i)));
    }
    println!();
    println!(
        "{} runs, {} not as expected",
        reports.len(),
        unexpected.len()
    );
    Ok(if unexpected.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Runs on `jobs` threads, calling `on_done` with the number of runs done so
/// far as each finishes, and returns the reports in run order.
fn run_all<'a>(
    runs: &[(&'a Case, &'a Scenario)],
    env: &Env,
    jobs: usize,
    mut on_done: impl FnMut(usize, &Report),
) -> Vec<Report<'a>> {
    let next = AtomicUsize::new(0);
    let mut reports: Vec<Option<Report>> = (0..runs.len()).map(|_| None).collect();
    thread::scope(|s| {
        let (done_tx, done_rx) = mpsc::channel();
        for _ in 0..jobs {
            let (done_tx, next) = (done_tx.clone(), &next);
            s.spawn(move || {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some((case, scenario)) = runs.get(i) else {
                        break;
                    };
                    let result = case.run(scenario, &prefix(i), env);
                    done_tx
                        .send((i, result))
                        .expect("the receiver outlives the workers");
                }
            });
        }
        drop(done_tx);
        for (done, (i, result)) in done_rx.iter().enumerate() {
            let (case, scenario) = runs[i];
            let report = Report::new(case, scenario, prefix(i), result);
            on_done(done + 1, &report);
            reports[i] = Some(report);
        }
    });
    reports
        .into_iter()
        .map(|r| r.expect("every run finished"))
        .collect()
}

/// Prints why a run did not go as expected, with the end of its sukima log.
fn print_details(case: &Case, scenario: &Scenario, report: &Report, dir: &Path) {
    println!("{} in {}: {}", report.case, report.scenario, report.verdict);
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
                if case.expects_direct(scenario) {
                    "complete"
                } else {
                    "fail"
                },
            ),
            Verdict::Fixed => {
                let known = case.known_in(scenario).unwrap_or_default();
                println!("  sukima completed despite the known reason: {known}");
            }
            _ => {
                if let Err(reason) = &probes.sukima {
                    println!("  sukima: {reason}");
                }
                if let Some(Err(reason)) = &probes.in_flight {
                    println!("  in-flight: {reason}");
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

/// Returns the namespace and directory prefix of the `i`th run.
fn prefix(i: usize) -> String {
    format!("c{i}")
}

/// The result table, printed a row at a time as runs finish.
struct Table {
    total: usize,
    /// Width of the progress column, such as `12/16`.
    progress_width: usize,
    case_width: usize,
    /// Width of the scenario column, which only runs in several scenarios
    /// have.
    scenario_width: Option<usize>,
}

impl Table {
    fn new(runs: &[(&Case, &Scenario)], has_scenarios: bool) -> Self {
        let total = runs.len();
        let width = |header: &str, name: fn(&(&Case, &Scenario)) -> usize| {
            runs.iter()
                .map(name)
                .chain([header.len()])
                .max()
                .unwrap_or_default()
        };
        Self {
            total,
            progress_width: 2 * total.to_string().len() + 1,
            case_width: width("case", |(c, _)| c.name.len()),
            scenario_width: has_scenarios.then(|| width("scenario", |(_, s)| s.name.len())),
        }
    }

    fn header(&self) {
        println!(
            "{:pw$}  {:cw$}  {}direct  channel  in-flight  verdict",
            "",
            "case",
            self.scenario("scenario"),
            pw = self.progress_width,
            cw = self.case_width,
        );
    }

    /// Prints the row of `report`, the `done`th run to finish.
    fn row(&self, done: usize, report: &Report) {
        let reached = |path: fn(&Paths<Probe>) -> &Probe| match &report.probes {
            Some(probes) if path(probes).is_ok() => "yes",
            Some(_) => "no",
            None => "-",
        };
        println!(
            "{:>pw$}  {:cw$}  {}{:6}  {:7}  {:9}  {}",
            format!("{done}/{}", self.total),
            report.case,
            self.scenario(report.scenario),
            reached(|p| &p.direct),
            reached(|p| &p.sukima),
            match report.probes.as_ref().and_then(|p| p.in_flight.as_ref()) {
                Some(Ok(())) => "yes",
                Some(Err(_)) => "no",
                None => "-",
            },
            report.verdict,
            pw = self.progress_width,
            cw = self.case_width,
        );
    }

    /// Returns the scenario cell with its separator, empty without the column.
    fn scenario(&self, name: &str) -> String {
        self.scenario_width
            .map(|width| format!("{name:width$}  "))
            .unwrap_or_default()
    }
}

#[derive(Serialize)]
struct Report<'a> {
    directory: String,
    case: &'a str,
    scenario: &'a str,
    /// Each path's request: null if it completed, else why not; none if the
    /// run could not happen.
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
            in_flight: p.in_flight.as_ref().map(|p| p.as_ref().err()),
        })
        .serialize(serializer)
}

impl<'a> Report<'a> {
    fn new(
        case: &'a Case,
        scenario: &'a Scenario,
        directory: String,
        result: anyhow::Result<Paths<Probe>>,
    ) -> Self {
        let (probes, error) = match result {
            Ok(probes) => (Some(probes), None),
            Err(e) => (None, Some(format!("{e:#}"))),
        };
        Self {
            case: &case.name,
            directory,
            scenario: &scenario.name,
            verdict: Verdict::of(case, scenario, probes.as_ref()),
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
    /// The direct request did not do what the case says, so the case is not
    /// testing what it means to.
    Invalid,
    /// The run could not happen.
    Error,
    /// Reachability measured on a healthy comparison channel after apply.
    Measured,
}

impl Verdict {
    /// Judges a run from its probes, none if it could not happen.
    fn of(case: &Case, scenario: &Scenario, probes: Option<&Paths<Probe>>) -> Self {
        let Some(probes) = probes else {
            return Self::Error;
        };
        if probes.direct.is_ok() != case.expects_direct(scenario) {
            return Self::Invalid;
        }
        if scenario.comparison {
            return Self::Measured;
        }
        if let Some(stream) = &probes.in_flight
            && stream.is_ok() != probes.sukima.is_ok()
        {
            return Self::Fail;
        }
        match (probes.sukima.is_ok(), case.known_in(scenario).is_some()) {
            (true, false) => Self::Ok,
            (false, false) => Self::Fail,
            (false, true) => Self::Known,
            (true, true) => Self::Fixed,
        }
    }

    /// Returns whether the run went as its case says.
    fn is_expected(self) -> bool {
        matches!(self, Self::Ok | Self::Known | Self::Measured)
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
            Self::Measured => "measured",
        })
    }
}

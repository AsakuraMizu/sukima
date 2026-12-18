//! sukima-lab: runs the cases of each plan against sukima in each scenario
//! selected from the same plan, each run in a fresh set of network
//! namespaces or with a VM host. Meant to run as root inside a disposable
//! container (see run.sh).

mod agent;
mod case;
mod stream;
mod topology;
mod vm;

use std::{
    fmt, fs, io,
    num::{NonZeroU64, NonZeroUsize},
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
    /// Plan files with scenarios and cases. Omit for every plan in
    /// `sukima-lab/plans` for the selected backend.
    plans: Vec<PathBuf>,
    /// Boot a separate QEMU guest for each run.
    #[arg(long)]
    vm: bool,
    /// Select a scenario by name or group: `all` (non-comparison scenarios),
    /// `comparison`, or `agent`. Repeat to combine. Omit for each plan's
    /// defaults.
    #[arg(long)]
    scenario: Vec<String>,
    /// Only run cases whose name contains this.
    #[arg(long)]
    filter: Option<String>,
    /// Runs at once (16 for netns, 2 for VM).
    #[arg(short, long)]
    jobs: Option<NonZeroUsize>,
    /// Timeout per request or agent session in seconds (at least 1).
    #[arg(long = "timeout")]
    timeout_secs: Option<NonZeroU64>,
}

/// The plans run when none is named, relative to the repository.
const PLANS: &str = "sukima-lab/plans";
/// Parent of each run's config and log directory and of the results file,
/// relative to the repository. run.sh hands it to the repository's owner.
const WORK: &str = "target/sukima-lab";
/// The results as JSON, in `WORK`.
const RESULTS: &str = "results.json";

/// One case of a plan in one of its scenarios.
struct Run<'a> {
    plan: &'a str,
    case: &'a Case,
    scenario: &'a Scenario,
}

fn main() -> anyhow::Result<ExitCode> {
    let Args {
        plans: mut paths,
        vm,
        scenario: names,
        filter,
        jobs,
        timeout_secs,
    } = Args::parse();
    if vm && !Path::new("/opt/vm/kernel").is_file() {
        bail!("VM hosts require the VM image built by ./sukima-lab/run.sh --vm");
    }
    let discover = paths.is_empty();
    if discover {
        for entry in fs::read_dir(PLANS).with_context(|| format!("read {PLANS}"))? {
            let path = entry?.path();
            if path.extension().is_some_and(|ext| ext == "toml") {
                paths.push(path);
            }
        }
        paths.sort();
    }
    let mut plans = Vec::new();
    for path in paths {
        let plan = Plan::load(&path)?;
        if discover && plan.requires_vm != vm {
            continue;
        }
        if plan.requires_vm && !vm {
            bail!("{} requires ./sukima-lab/run.sh --vm", path.display());
        }
        plans.push(plan);
    }
    if let Some(name) = names.iter().find(|name| {
        !plans
            .iter()
            .flat_map(|plan| &plan.scenarios)
            .any(|scenario| scenario.selected_by(name))
    }) {
        bail!("no scenario matches {name}");
    }
    let mut runs = Vec::new();
    let mut summary = Vec::new();
    for plan in &plans {
        let scenarios = plan.select(&names);
        if !discover && names.is_empty() && scenarios.is_empty() {
            bail!("{} has no default scenarios, use --scenario", plan.name);
        }
        let cases: Vec<&Case> = plan
            .cases
            .iter()
            .filter(|case| {
                filter
                    .as_ref()
                    .is_none_or(|f| case.name.contains(f.as_str()))
            })
            .collect();
        if scenarios.is_empty() || cases.is_empty() {
            continue;
        }
        if vm {
            for scenario in &scenarios {
                scenario
                    .check_vm()
                    .with_context(|| format!("{}: scenario {}", plan.name, scenario.name))?;
            }
        }
        let scenario_names: Vec<&str> = scenarios.iter().map(|s| s.name.as_str()).collect();
        summary.push(format!(
            "{}: {} cases in {}",
            plan.name,
            cases.len(),
            scenario_names.join(", ")
        ));
        for case in cases {
            runs.extend(scenarios.iter().map(|scenario| Run {
                plan: &plan.name,
                case,
                scenario,
            }));
        }
    }
    if runs.is_empty() {
        bail!("no cases match");
    }

    let env = Env {
        vm,
        sukima: std::env::current_exe()?.with_file_name("sukima"),
        // Absolute, since some services change directory after starting.
        work: std::env::current_dir()?.join(WORK),
        timeout: timeout_secs.map(|secs| Duration::from_secs(secs.get())),
    };
    match fs::remove_dir_all(&env.work) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let jobs = jobs.map_or(if vm { 2 } else { 16 }, NonZeroUsize::get);
    for line in &summary {
        println!("{line}");
    }
    println!(
        "{} runs, {jobs} at a time; logs and {RESULTS} in {WORK}",
        runs.len()
    );
    let table = Table::new(&runs);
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
        print_details(&runs[i], report, &Path::new(WORK).join(prefix(i)));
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
    runs: &[Run<'a>],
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
                    let Some(run) = runs.get(i) else {
                        break;
                    };
                    let result = run.case.run(run.scenario, &prefix(i), env);
                    done_tx
                        .send((i, result))
                        .expect("the receiver outlives the workers");
                }
            });
        }
        drop(done_tx);
        for (done, (i, result)) in done_rx.iter().enumerate() {
            let report = Report::new(&runs[i], prefix(i), result);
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
fn print_details(run: &Run, report: &Report, dir: &Path) {
    let Run { case, scenario, .. } = run;
    println!(
        "{}: {} in {}: {}",
        report.plan, report.case, report.scenario, report.verdict
    );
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
    /// Width of the plan column, which only runs from several plans have.
    plan_width: Option<usize>,
    case_width: usize,
    /// Width of the scenario column, which only runs in several scenarios
    /// have.
    scenario_width: Option<usize>,
}

impl Table {
    fn new(runs: &[Run]) -> Self {
        let total = runs.len();
        let width = |header: &str, name: for<'r> fn(&'r Run<'r>) -> &'r str| {
            runs.iter()
                .map(|run| name(run).len())
                .chain([header.len()])
                .max()
                .unwrap_or_default()
        };
        let column = |header: &str, name: for<'r> fn(&'r Run<'r>) -> &'r str| {
            runs.iter()
                .any(|run| name(run) != name(&runs[0]))
                .then(|| width(header, name))
        };
        Self {
            total,
            progress_width: 2 * total.to_string().len() + 1,
            plan_width: column("plan", |run| run.plan),
            case_width: width("case", |run| &run.case.name),
            scenario_width: column("scenario", |run| &run.scenario.name),
        }
    }

    fn header(&self) {
        println!(
            "{:pw$}  {}{:cw$}  {}direct  sukima   in-flight  verdict",
            "",
            cell(self.plan_width, "plan"),
            "case",
            cell(self.scenario_width, "scenario"),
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
            "{:>pw$}  {}{:cw$}  {}{:6}  {:7}  {:9}  {}",
            format!("{done}/{}", self.total),
            cell(self.plan_width, report.plan),
            report.case,
            cell(self.scenario_width, report.scenario),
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
}

/// Returns a cell of an optional column with its separator, empty without the
/// column.
fn cell(width: Option<usize>, text: &str) -> String {
    width
        .map(|width| format!("{text:width$}  "))
        .unwrap_or_default()
}

#[derive(Serialize)]
struct Report<'a> {
    directory: String,
    plan: &'a str,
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
    fn new(run: &Run<'a>, directory: String, result: anyhow::Result<Paths<Probe>>) -> Self {
        let (probes, error) = match result {
            Ok(probes) => (Some(probes), None),
            Err(e) => (None, Some(format!("{e:#}"))),
        };
        Self {
            directory,
            plan: run.plan,
            case: &run.case.name,
            scenario: &run.scenario.name,
            verdict: Verdict::of(run.case, run.scenario, probes.as_ref()),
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
    /// sukima lost the origin, or a reply in flight, for the case's known
    /// reason.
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
        // A reply in flight is part of the channel, so a known reason may
        // account for losing it alone.
        let channel = probes.sukima.is_ok() && probes.in_flight.as_ref().is_none_or(Result::is_ok);
        match (channel, case.known_in(scenario).is_some()) {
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

//! The command-line interface shared by tzdiff and tzscan: options for the comparison
//! window, the time differences are classified against, and which differences fail; and
//! reports in SARIF ([`sarif`]).

use std::fmt;
use std::io::{self, Write as _};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Args;
use clap::builder::{OsStringValueParser, TypedValueParser};
use itertools::Itertools as _;
use thiserror::Error;
use tzdata_compare::{DifferenceSeverity, Options, UnknownSeverity};
use tzdata_formats::path::RawPath;
use tzdata_model::civil::parse_time;
use tzdata_model::{Timestamp, Window};

pub mod sarif;

/// A path argument as its bytes, which need not be UTF-8: `#[arg(value_parser = raw_path())]`.
pub fn raw_path() -> impl TypedValueParser<Value = RawPath> {
    OsStringValueParser::new().map(RawPath::from)
}

/// The exit status of a process that the default action of SIGPIPE stops: what a tool
/// exits with, quietly, when the reader of its output stops early, as `head` does. Rust
/// ignores SIGPIPE, so writing fails with [`io::ErrorKind::BrokenPipe`] instead.
pub const BROKEN_PIPE_STATUS: u8 = 128 + rustix::process::Signal::PIPE.as_raw() as u8;

/// Write a report to standard output.
pub fn print(report: impl fmt::Display) -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    write!(out, "{report}")?;
    out.flush()
}

/// [`print`] for a report in JSON, such as a SARIF log.
pub fn print_json(report: &impl serde::Serialize) -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    serde_json::to_writer_pretty(&mut out, report)?;
    writeln!(out)?;
    out.flush()
}

/// The options for comparing copies and reporting the differences; flatten into a tool's
/// arguments with `#[command(flatten)]`.
#[derive(Args)]
pub struct CompareArgs {
    /// First year of the comparison window, from -9999 to 9999.
    #[arg(long, default_value_t = Window::DEFAULT_FROM_YEAR, allow_negative_numbers = true, value_parser = years())]
    pub from_year: i64,
    /// Year at which the comparison window ends (exclusive), from -9999 to 9999.
    #[arg(long, default_value_t = Window::DEFAULT_TO_YEAR, allow_negative_numbers = true, value_parser = years())]
    pub to_year: i64,
    /// Classify relative to this time instead of the clock: YYYY-MM-DD, an RFC 3339 UTC
    /// time, or Unix seconds.
    #[arg(long, allow_hyphen_values = true)]
    pub now: Option<String>,
    /// Past differences ending within this many years count as "recent".
    #[arg(
        long,
        default_value_t = Options::DEFAULT_RECENT_YEARS,
        allow_negative_numbers = true,
        value_parser = clap::value_parser!(u32).range(0..)
    )]
    pub recent_years: u32,
    /// Exit 1 if a reported difference has one of these severities: current, future,
    /// limit-2038, missing, alias, recent, past, historical or metadata; or a group of them:
    /// actionable (current through alias), any, or never (none). Items add up: repeat the
    /// option, or separate items with commas.
    #[arg(long, value_name = "SEVERITY", value_delimiter = ',', default_value = "actionable", value_parser = parse_fail_on)]
    pub fail_on: Vec<FailOn>,
    /// Show every severity, including past, historical and metadata.
    #[arg(long)]
    pub all: bool,
    /// Divergent intervals to show per zone in text output.
    #[arg(long, default_value_t = 3)]
    pub max_intervals: usize,
}

/// The years the civil-date code is tested over.
fn years() -> clap::builder::RangedI64ValueParser {
    clap::value_parser!(i64).range(-9999..=9999)
}

#[derive(Debug, Error)]
pub enum ArgsError {
    #[error("--from-year {from} must be before --to-year {to}")]
    BadWindow { from: i64, to: i64 },
    #[error("cannot parse --now {0:?}: expected YYYY-MM-DD, YYYY-MM-DDTHH:MM:SSZ or Unix seconds")]
    BadNow(String),
    #[error("the system clock is set before 1970; pass --now")]
    ClockBeforeEpoch,
}

impl CompareArgs {
    /// The comparison window, `--from-year` to `--to-year`.
    pub fn window(&self) -> Result<Window, ArgsError> {
        let CompareArgs { from_year: from, to_year: to, .. } = *self;
        if from >= to {
            return Err(ArgsError::BadWindow { from, to });
        }
        Ok(Window::years(from, to))
    }

    /// How to classify differences: against `--now`, else the clock.
    pub fn options(&self) -> Result<Options, ArgsError> {
        let now = match &self.now {
            Some(s) => parse_time(s).ok_or_else(|| ArgsError::BadNow(s.clone()))?,
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| ArgsError::ClockBeforeEpoch)
                .map(|d| Timestamp::from_unix_secs(d.as_secs() as i64))?,
        };
        Ok(Options::new(now, self.recent_years))
    }

    /// Whether a difference of this severity fails the run.
    pub fn fails(&self, severity: DifferenceSeverity) -> bool {
        self.fail_on.iter().any(|f| f.includes(severity))
    }

    /// The least severe differences shown in full.
    pub fn detail_through(&self) -> DifferenceSeverity {
        if self.all { DifferenceSeverity::Metadata } else { DifferenceSeverity::Recent }
    }
}

/// One `--fail-on` item: a severity, or a named group of them.
#[derive(Clone, Copy)]
pub enum FailOn {
    Severity(DifferenceSeverity),
    Actionable,
    Any,
    Never,
}

impl FailOn {
    pub fn includes(self, severity: DifferenceSeverity) -> bool {
        match self {
            FailOn::Severity(s) => s == severity,
            FailOn::Actionable => severity <= DifferenceSeverity::Alias,
            FailOn::Any => true,
            FailOn::Never => false,
        }
    }
}

fn parse_fail_on(s: &str) -> Result<FailOn, UnknownFailOn> {
    match s {
        "actionable" => Ok(FailOn::Actionable),
        "any" => Ok(FailOn::Any),
        "never" => Ok(FailOn::Never),
        _ => s.parse().map(FailOn::Severity).map_err(UnknownFailOn),
    }
}

/// A `--fail-on` value that is neither a severity nor a group.
#[derive(Debug, Error)]
pub struct UnknownFailOn(UnknownSeverity);

impl fmt::Display for UnknownFailOn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let UnknownFailOn(unknown) = self;
        let severities = DifferenceSeverity::ALL.iter().format(", ");
        write!(f, "{unknown}; expected {severities}, actionable, any or never")
    }
}

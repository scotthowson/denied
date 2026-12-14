use std::fmt::Write as _;
use std::io::{IsTerminal, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use denied_core::{Access, KernelAnswer, Report, Request, Subject, Verdict, diagnose};

/// Explains why Linux said "Permission denied".
///
/// Walks every layer that can refuse an access and reports the first one
/// that does, with the evidence. Read-only: it never changes your system.
#[derive(Parser)]
#[command(name = "denied", version)]
struct Cli {
    /// File or directory to diagnose
    path: PathBuf,

    /// User to diagnose, by name or uid [default: you]
    #[arg(short, long)]
    user: Option<String>,

    /// Access to test: any of r, w, x
    #[arg(short, long, default_value = "r", value_parser = Access::parse)]
    access: Access,

    /// Show the evidence for every layer, not just the failing one
    #[arg(short, long)]
    verbose: bool,
}

/// Append a line to the output buffer.
macro_rules! outln {
    ($out:expr) => { $out.push('\n') };
    ($out:expr, $($arg:tt)*) => {{ let _ = writeln!($out, $($arg)*); }};
}

/// Exit status: 0 access allowed, 1 a cause was found, 2 could not determine.
fn main() -> ExitCode {
    let cli = Cli::parse();
    let subject = match &cli.user {
        Some(spec) => match Subject::lookup(spec) {
            Ok(subject) => subject,
            Err(e) => {
                eprintln!("denied: {e}");
                return ExitCode::from(2);
            }
        },
        None => Subject::current(),
    };
    let request = Request::new(&cli.path, cli.access, subject);
    let report = diagnose(&request);
    let paint = Paint::new();
    // Buffered so a closed pipe (`denied ... | head`) ends quietly.
    let mut out = String::new();

    outln!(
        out,
        "Can {} {} {}?\n",
        request.subject.name,
        request.access.describe(),
        request.path.display()
    );
    let width = report
        .findings
        .iter()
        .map(|f| f.title.len())
        .max()
        .unwrap_or(0);
    for finding in &report.findings {
        let (mark, color) = match finding.outcome.verdict {
            Verdict::Pass => ("✓", GREEN),
            Verdict::Fail => ("✗", RED),
            Verdict::Skipped => ("–", DIM),
            Verdict::Unknown => ("?", YELLOW),
        };
        outln!(
            out,
            "  {} {:width$}  {}",
            paint.wrap(color, mark),
            finding.title,
            paint.wrap(DIM, &finding.outcome.summary)
        );
        if cli.verbose {
            for line in &finding.outcome.evidence {
                outln!(out, "      {}", paint.wrap(DIM, line));
            }
        }
    }
    outln!(out);

    let status = conclude(&mut out, &report, &request, &paint);

    for note in &request.subject.notes {
        outln!(out, "{} {note}\n", paint.wrap(YELLOW, "Note:"));
    }
    outln!(
        out,
        "{}",
        paint.wrap(DIM, "No system changes have been made.")
    );
    let _ = std::io::stdout().write_all(out.as_bytes());
    status
}

fn conclude(out: &mut String, report: &Report, request: &Request, paint: &Paint) -> ExitCode {
    if let Some(cause) = report.root_cause() {
        outln!(out, "{}", paint.wrap(BOLD, "Root cause:"));
        outln!(out, "  {}\n", cause.outcome.summary);
        if !cause.outcome.evidence.is_empty() {
            outln!(out, "{}", paint.wrap(BOLD, "Evidence:"));
            for line in &cause.outcome.evidence {
                outln!(out, "  {line}");
            }
            outln!(out);
        }
        if let Some(fix) = &cause.outcome.fix {
            outln!(out, "{}", paint.wrap(BOLD, "Suggested fix:"));
            for line in fix.lines() {
                outln!(out, "  {line}");
            }
            outln!(out);
        }
        if report.kernel == Some(KernelAnswer::Allowed) {
            outln!(
                out,
                "{} the kernel allows this access, so denied's model is wrong here. \
                 Please report this as a bug.\n",
                paint.wrap(YELLOW, "Warning:")
            );
            return ExitCode::from(2);
        }
        return ExitCode::from(1);
    }

    let unknown: Vec<&str> = report.unknown().map(|f| f.title).collect();
    match &report.kernel {
        Some(KernelAnswer::Allowed) => {
            outln!(
                out,
                "{} the kernel confirms it.\n",
                paint.wrap(GREEN, "Access is allowed;")
            );
            ExitCode::SUCCESS
        }
        Some(KernelAnswer::Denied(error)) => {
            outln!(out, "{}", paint.wrap(BOLD, "Unexplained:"));
            outln!(
                out,
                "  The kernel refuses this access ({error}), but no layer denied"
            );
            outln!(out, "  can evaluate explains why.");
            if !unknown.is_empty() {
                outln!(out, "  Not evaluated: {}.", unknown.join(", "));
            }
            outln!(out);
            ExitCode::from(2)
        }
        None if unknown.is_empty() => {
            outln!(
                out,
                "No layer denies this access. This was not confirmed against the kernel\n\
                 because {} is not the user running denied.\n",
                request.subject.name
            );
            ExitCode::SUCCESS
        }
        None => {
            outln!(
                out,
                "No denial found in the layers that could be evaluated.\n\
                 Not evaluated: {}.\n",
                unknown.join(", ")
            );
            ExitCode::from(2)
        }
    }
}

const GREEN: &str = "32";
const RED: &str = "31";
const YELLOW: &str = "33";
const DIM: &str = "2";
const BOLD: &str = "1";

struct Paint {
    enabled: bool,
}

impl Paint {
    fn new() -> Self {
        Self {
            enabled: std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        }
    }

    fn wrap(&self, code: &str, text: &str) -> String {
        if self.enabled {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }
}

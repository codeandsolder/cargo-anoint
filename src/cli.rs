use clap::{Args, Parser, Subcommand};

/// Cargo subcommand wrapper — invoked as `cargo anoint`.
#[derive(Parser, Debug)]
#[command(name = "cargo", bin_name = "cargo")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Anoint your dependencies — modernize, optimize, and stay current.
    Anoint(Box<AnointCommand>),
    /// Run only the bullshit detector code audit.
    Bs(CodeAuditOpts),
}

#[derive(Args, Debug)]
pub struct AnointCommand {
    #[command(flatten)]
    pub opts: AnointOpts,

    #[command(subcommand)]
    pub command: Option<AnointSubcommand>,
}

#[derive(Subcommand, Debug)]
pub enum AnointSubcommand {
    /// Run only the bullshit detector code audit.
    Bs(CodeAuditOpts),
}

#[derive(Args, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Independent CLI flags are mapped directly by clap; option compatibility is validated after parsing"
)]
pub struct AnointOpts {
    /// Print a privacy-safe summary block suitable for pasting into issue reports (no paths to source snippets).
    #[arg(long)]
    pub feedback: bool,

    /// Short paste-friendly dependency summary: counts, impacts, and deduped suggestion patterns (not JSON; omits live intel).
    #[arg(long)]
    pub summary: bool,
    /// Fetch candidate blessed.rs rules for review (does not change the embedded policy).
    #[arg(long)]
    pub update_rules: bool,

    /// Path to the Cargo.toml to analyze (defaults to current directory).
    #[arg(long, value_name = "PATH")]
    pub manifest_path: Option<std::path::PathBuf>,

    /// Audit an exact Cargo.lock without discovering or resolving a workspace.
    #[arg(
        long,
        requires = "security_only",
        conflicts_with = "manifest_path",
        value_name = "PATH"
    )]
    pub lockfile: Option<std::path::PathBuf>,

    /// Run the bullshit detector code audit.
    #[arg(long)]
    pub audit_code: bool,

    /// Output suggestions in JSON format.
    #[arg(long)]
    pub json: bool,

    /// Exit non-zero when any dependency suggestion matches an impact (low, medium, high).
    #[arg(long, value_delimiter = ',', value_enum)]
    pub fail_on: Vec<cargo_anoint::suggestions::Impact>,
    /// Fail only on curated potential capability overlaps (independent of --fail-on impact levels).
    #[arg(long)]
    pub fail_on_overlap: bool,

    /// Analyze every workspace member using one dependency resolution.
    #[arg(long)]
    pub workspace: bool,

    /// Only analyze these exact workspace member package names (comma-separated). Implies member selection; combine with `--workspace` to avoid ambiguity on some layouts.
    #[arg(long, value_delimiter = ',')]
    pub package: Vec<String>,
    /// Include dev-dependencies and build-dependencies in analysis.
    #[arg(long)]
    pub all_targets: bool,
    /// Resolve all optional features; otherwise use Cargo default features.
    #[arg(long, conflicts_with_all = ["no_default_features", "features"])]
    pub all_features: bool,
    /// Resolve specified Cargo features (comma-separated).
    #[arg(long, value_delimiter = ',')]
    pub features: Vec<String>,
    /// Disable default Cargo features.
    #[arg(long)]
    pub no_default_features: bool,
    /// Filter dependency resolution to a Cargo target triple.
    #[arg(long)]
    pub target: Option<String>,

    /// Forbid network access during Cargo metadata resolution and live scans.
    #[arg(long)]
    pub offline: bool,

    /// Path to an anoint.toml policy file for suppressions and enforcement settings.
    #[arg(long, value_name = "PATH")]
    pub policy: Option<std::path::PathBuf>,

    /// Show every bullshit detector finding instead of a concise summary.
    #[arg(long)]
    pub verbose: bool,

    /// Write a starter GitHub Actions workflow to .github/workflows/anoint.yml and exit.
    #[arg(long)]
    pub init_ci: bool,

    /// Write a pre-commit git hook that runs the code audit before each commit.
    #[arg(long)]
    pub init_hooks: bool,

    /// Show full details for a suggestion pattern (e.g. --explain `lazy_static`).
    #[arg(long, value_name = "PATTERN")]
    pub explain: Option<String>,

    /// Skip the security advisory check (osv.dev) even when online.
    #[arg(long)]
    pub no_advisories: bool,
    /// Skip optional registry intelligence while permitting Cargo dependency resolution.
    #[arg(long)]
    pub no_intel: bool,
    /// Fail if the full locked registry graph contains a vulnerability or OSV is unavailable.
    #[arg(long, conflicts_with_all = ["offline", "no_advisories", "feedback", "update_rules", "explain", "init_ci", "init_hooks"])]
    pub fail_on_advisory: bool,
    /// Audit only the entire Cargo.lock, without dependency modernization or source scanning.
    #[arg(long, conflicts_with_all = ["offline", "no_advisories", "feedback", "summary", "update_rules", "explain", "init_ci", "init_hooks", "audit_code", "fail_on", "fail_on_overlap", "fix_security"])]
    pub security_only: bool,
    /// Automatically repair resolvable security findings with verified targeted Cargo updates.
    #[arg(long, conflicts_with_all = ["offline", "no_advisories", "feedback", "summary", "update_rules", "explain", "init_ci", "init_hooks", "audit_code", "fail_on", "fail_on_overlap"])]
    pub fix_security: bool,
}

#[derive(Args, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Independent CLI flags are mapped directly by clap rather than representing a state machine"
)]
pub struct CodeAuditOpts {
    /// Path to the Cargo.toml whose source tree should be audited.
    #[arg(long, value_name = "PATH")]
    pub manifest_path: Option<std::path::PathBuf>,

    /// Output the bullshit audit report as JSON.
    #[arg(long)]
    pub json: bool,

    /// Audit only lines changed in `git diff HEAD`.
    #[arg(long)]
    pub diff: bool,

    /// Path to an anoint.toml policy file for code-audit suppressions.
    #[arg(long, value_name = "PATH")]
    pub policy: Option<std::path::PathBuf>,

    /// Show every finding instead of a concise summary.
    #[arg(long)]
    pub verbose: bool,

    /// Also scan for hardcoded values: magic numbers, API keys, IPs, URLs, credentials.
    #[arg(long)]
    pub hardcoded: bool,

    /// Output findings as SARIF 2.1.0 JSON (for GitHub code-scanning / PR annotations).
    #[arg(long, conflicts_with_all = ["json", "hardcoded"])]
    pub sarif: bool,

    /// Exit non-zero if any finding has confidence >= this value (0.0–1.0).
    #[arg(long, value_name = "FLOAT")]
    pub fail_on_confidence: Option<cargo_anoint::code_audit::AuditThreshold>,

    /// Include test-only Rust items and tests, examples, and benches.
    #[arg(long)]
    pub include_tests: bool,
}

//! Exact-version OSV audit and targeted lockfile security repair.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use cargo_metadata::{MetadataCommand, semver::Version};
use serde::{Deserialize, Serialize};

const OSV_BATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
const OSV_DETAIL_URL: &str = "https://api.osv.dev/v1/vulns/";
const USER_AGENT: &str = concat!(
    "cargo-anoint/",
    env!("CARGO_PKG_VERSION"),
    " (https://github.com/codeandsolder/cargo-anoint)"
);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Advisory {
    pub id: String,
    pub summary: String,
    pub aliases: Vec<String>,
    pub informational: Option<String>,
    pub fixed_versions: BTreeSet<Version>,
}

impl Advisory {
    /// Return the first CVE alias if present.
    pub fn cve(&self) -> Option<&str> {
        self.aliases
            .iter()
            .find(|a| a.starts_with("CVE-"))
            .map(String::as_str)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrateAdvisories {
    pub crate_name: String,
    pub version: String,
    pub advisories: Vec<Advisory>,
}

#[derive(Clone, Serialize)]
struct OsvBatchRequest {
    queries: Vec<OsvPackageQuery>,
}

#[derive(Clone, Serialize)]
struct OsvPackageQuery {
    version: String,
    package: OsvPackage,
    #[serde(skip_serializing_if = "Option::is_none")]
    page_token: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct OsvPackage {
    name: String,
    ecosystem: String,
}

#[derive(Deserialize)]
struct OsvBatchResponse {
    results: Vec<OsvResultItem>,
}

#[derive(Deserialize)]
struct OsvResultItem {
    #[serde(default)]
    vulns: Vec<OsvId>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct OsvId {
    id: String,
}

#[derive(Deserialize)]
struct OsvDetail {
    id: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    aliases: Vec<String>,
    withdrawn: Option<String>,
    affected: Vec<OsvAffected>,
}

#[derive(Deserialize)]
struct OsvAffected {
    package: OsvPackage,
    #[serde(default)]
    ranges: Vec<OsvRange>,
    database_specific: Option<OsvDatabase>,
}

#[derive(Deserialize)]
struct OsvDatabase {
    informational: Option<String>,
}

#[derive(Deserialize)]
struct OsvRange {
    #[serde(rename = "type")]
    kind: String,
    events: Vec<OsvEvent>,
}

#[derive(Deserialize)]
struct OsvEvent {
    fixed: Option<String>,
}

impl OsvDetail {
    fn for_crate(&self, name: &str, version: &Version) -> Result<Option<Advisory>> {
        if self.withdrawn.is_some() {
            return Ok(None);
        }
        let affected: Vec<_> = self
            .affected
            .iter()
            .filter(|entry| entry.package.ecosystem == "crates.io" && entry.package.name == name)
            .collect();
        ensure!(
            !affected.is_empty(),
            "OSV advisory {} does not describe {name}",
            self.id
        );
        let informational = affected
            .iter()
            .find_map(|entry| entry.database_specific.as_ref()?.informational.clone());
        // If a record has multiple affected entries, any non-informational entry
        // is treated as security-relevant. Never hide an ambiguous advisory.
        let informational = affected
            .iter()
            .all(|entry| {
                entry
                    .database_specific
                    .as_ref()
                    .and_then(|db| db.informational.as_ref())
                    .is_some()
            })
            .then_some(informational)
            .flatten();
        let fixed_versions = affected
            .iter()
            .flat_map(|entry| &entry.ranges)
            .filter(|range| range.kind == "SEMVER")
            .flat_map(|range| &range.events)
            .filter_map(|event| event.fixed.as_ref())
            .filter_map(|v| Version::parse(v).ok())
            .filter(|v| v > version)
            .collect();
        Ok(Some(Advisory {
            id: self.id.clone(),
            summary: self.summary.clone(),
            aliases: self.aliases.clone(),
            informational,
            fixed_versions,
        }))
    }
}

fn versioned_queries(crate_versions: &[(&str, &Version)]) -> Vec<OsvPackageQuery> {
    crate_versions
        .iter()
        .map(|(name, version)| OsvPackageQuery {
            version: version.to_string(),
            package: OsvPackage {
                name: name.to_string(),
                ecosystem: "crates.io".into(),
            },
            page_token: None,
        })
        .collect()
}

fn client() -> Result<wreq::Client> {
    wreq::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(30))
        .build()
        .context("build OSV client")
}

/// Fetch complete advisory details for exact resolved registry versions.
/// # Errors
/// Transport failures, malformed responses, pagination limits or missing details.
pub async fn fetch_advisories_batch_for_versions(
    crate_versions: &[(&str, &Version)],
) -> Result<Vec<CrateAdvisories>> {
    if crate_versions.is_empty() {
        return Ok(Vec::new());
    }
    let client = client()?;
    let queries = versioned_queries(crate_versions);
    let mut ids = vec![BTreeSet::new(); queries.len()];
    let mut pending: Vec<_> = queries.iter().cloned().enumerate().collect();
    for _ in 0..20 {
        if pending.is_empty() {
            break;
        }
        let mut next = Vec::new();
        for chunk in pending.chunks(100) {
            let request = OsvBatchRequest {
                queries: chunk.iter().map(|(_, query)| query.clone()).collect(),
            };
            let response = client
                .post(OSV_BATCH_URL)
                .json(&request)
                .send()
                .await
                .and_then(wreq::Response::error_for_status)
                .context("query OSV batch")?;
            let batch: OsvBatchResponse = response.json().await.context("decode OSV batch")?;
            ensure!(
                chunk.len() == batch.results.len(),
                "OSV returned {} results for {} queries",
                batch.results.len(),
                chunk.len()
            );
            for ((index, query), result) in chunk.iter().zip(batch.results) {
                for vuln in result.vulns {
                    ensure!(!vuln.id.is_empty(), "empty OSV advisory ID");
                    ids[*index].insert(vuln.id);
                }
                if let Some(token) = result.next_page_token {
                    ensure!(!token.is_empty(), "empty OSV page token");
                    let mut query = query.clone();
                    query.page_token = Some(token);
                    next.push((*index, query));
                }
            }
        }
        pending = next;
    }
    ensure!(pending.is_empty(), "OSV pagination limit exceeded");
    let mut details = BTreeMap::new();
    for id in ids.iter().flatten() {
        if details.contains_key(id) {
            continue;
        }
        ensure!(
            id.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
            "invalid OSV ID {id}"
        );
        let detail: OsvDetail = client
            .get(format!("{OSV_DETAIL_URL}{id}"))
            .send()
            .await
            .and_then(wreq::Response::error_for_status)
            .context("fetch OSV detail")?
            .json()
            .await
            .context("decode OSV detail")?;
        ensure!(detail.id == *id, "OSV returned the wrong advisory ID");
        details.insert(id.clone(), detail);
    }
    let mut findings = Vec::new();
    for ((name, version), ids) in crate_versions.iter().zip(ids) {
        let mut advisories = Vec::new();
        for id in ids {
            if let Some(advisory) = details[&id].for_crate(name, version)? {
                advisories.push(advisory);
            }
        }
        if !advisories.is_empty() {
            findings.push(CrateAdvisories {
                crate_name: (*name).into(),
                version: version.to_string(),
                advisories,
            });
        }
    }
    Ok(findings)
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AdvisoryReport {
    Skipped,
    Complete {
        checked: usize,
        findings: Vec<CrateAdvisories>,
    },
    Unavailable {
        error: String,
    },
}

impl AdvisoryReport {
    /// Require a successful scan with no security-relevant findings.
    /// # Errors
    /// Incomplete scan or a known vulnerability.
    pub fn require_clean(&self) -> Result<()> {
        match self {
            Self::Complete { findings, .. } => ensure!(
                security_findings(findings).is_empty(),
                "OSV reported security vulnerabilities"
            ),
            Self::Unavailable { error } => bail!("OSV advisory scan unavailable: {error}"),
            Self::Skipped => bail!("OSV advisory scan was skipped"),
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct Lockfile {
    #[serde(default)]
    package: Vec<LockPackage>,
}
#[derive(Deserialize)]
struct LockPackage {
    name: String,
    version: Version,
    source: Option<String>,
}

type Inventory = BTreeSet<(String, Version)>;

fn inventory(contents: &str) -> Result<Inventory> {
    let lock: Lockfile = toml_edit::de::from_str(contents).context("parse Cargo.lock")?;
    Ok(lock
        .package
        .into_iter()
        .filter(|pkg| {
            matches!(
                pkg.source.as_deref(),
                Some(
                    "registry+https://github.com/rust-lang/crates.io-index"
                        | "sparse+https://index.crates.io/"
                        | "registry+https://index.crates.io/"
                )
            )
        })
        .map(|pkg| (pkg.name, pkg.version))
        .collect())
}

fn lockfile_path(manifest: Option<&Path>) -> Result<PathBuf> {
    let mut command = MetadataCommand::new();
    command.no_deps();
    if let Some(manifest) = manifest {
        command.manifest_path(manifest);
    }
    let root = command
        .exec()
        .context("discover workspace root")?
        .workspace_root;
    Ok(root.into_std_path_buf().join("Cargo.lock"))
}

async fn audit_inventory(packages: &Inventory) -> Result<Vec<CrateAdvisories>> {
    fetch_advisories_batch_for_versions(
        &packages
            .iter()
            .map(|(name, version)| (name.as_str(), version))
            .collect::<Vec<_>>(),
    )
    .await
}

/// Audit the complete locked registry graph, including inactive targets and build/dev dependencies.
/// # Errors
/// Missing or invalid lockfile, workspace discovery or OSV failure.
pub async fn audit_lockfile(manifest: Option<&Path>) -> Result<AdvisoryReport> {
    audit_lockfile_path(&lockfile_path(manifest)?).await
}

/// Audit a precise lockfile, including standalone published build inputs.
/// # Errors
/// Missing or invalid lockfile, or OSV failure.
pub async fn audit_lockfile_path(lock: &Path) -> Result<AdvisoryReport> {
    let packages = inventory(
        &std::fs::read_to_string(lock).with_context(|| format!("read {}", lock.display()))?,
    )?;
    let findings = audit_inventory(&packages).await?;
    Ok(AdvisoryReport::Complete {
        checked: packages.len(),
        findings,
    })
}

fn security_findings(findings: &[CrateAdvisories]) -> BTreeSet<(String, String, String)> {
    findings
        .iter()
        .flat_map(|hit| {
            hit.advisories
                .iter()
                .filter(|adv| adv.informational.is_none())
                .map(|adv| (hit.crate_name.clone(), hit.version.clone(), adv.id.clone()))
        })
        .collect()
}

fn fix_candidates(hit: &CrateAdvisories) -> BTreeSet<Version> {
    hit.advisories
        .iter()
        .filter(|adv| adv.informational.is_none())
        .flat_map(|adv| adv.fixed_versions.iter().cloned())
        .collect()
}

/// Apply narrowly targeted Cargo lockfile updates.
///
/// The current manifest stays authoritative; constraints requiring source changes are reported for a
/// separate Renovate/implementation PR. Each accepted update must remove the
/// targeted vulnerability without adding another to the full lock graph.
/// # Errors
/// Missing lockfile, OSV/IO failure, or remaining security findings.
pub async fn fix_lockfile(manifest: Option<&Path>) -> Result<AdvisoryReport> {
    let lock = lockfile_path(manifest)?;
    let workspace_manifest = lock.with_file_name("Cargo.toml");
    let mut contents = std::fs::read_to_string(&lock)?;
    let mut packages = inventory(&contents)?;
    let mut findings = audit_inventory(&packages).await?;
    let mut attempted = BTreeSet::new();
    loop {
        let prior = security_findings(&findings);
        let mut changed = false;
        for hit in findings.clone() {
            for candidate in fix_candidates(&hit) {
                if !attempted.insert((
                    hit.crate_name.clone(),
                    hit.version.clone(),
                    candidate.clone(),
                )) {
                    continue;
                }
                let proposed =
                    fetch_advisories_batch_for_versions(&[(&hit.crate_name, &candidate)]).await?;
                if !security_findings(&proposed).is_empty() {
                    continue;
                }
                let selector = format!("{}@{}", hit.crate_name, hit.version);
                let output = std::process::Command::new("cargo")
                    .args(["update", "--manifest-path"])
                    .arg(&workspace_manifest)
                    .args(["-p", &selector, "--precise", &candidate.to_string()])
                    .output()
                    .context("execute targeted cargo update")?;
                if !output.status.success() {
                    std::fs::write(&lock, &contents)?;
                    eprintln!(
                        "Cannot update {selector} to {candidate}: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                    continue;
                }
                let verified = async {
                    let next_contents = std::fs::read_to_string(&lock)?;
                    let next_packages = inventory(&next_contents)?;
                    let next_findings = audit_inventory(&next_packages).await?;
                    let next = security_findings(&next_findings);
                    ensure!(next.is_subset(&prior) && next.len() < prior.len() && !next.iter().any(|(name, version, _)| name == &hit.crate_name && version == &hit.version), "targeted update did not remove the vulnerable version without introducing new findings");
                    Ok::<_, anyhow::Error>((next_contents, next_packages, next_findings))
                }.await;
                match verified {
                    Ok((next_contents, next_packages, next_findings)) => {
                        contents = next_contents;
                        packages = next_packages;
                        findings = next_findings;
                        eprintln!(
                            "Updated {selector} to {candidate}; verified full lockfile against OSV"
                        );
                        changed = true;
                        break;
                    }
                    Err(error) => {
                        std::fs::write(&lock, &contents)?;
                        eprintln!("Rejected {selector} update: {error:#}");
                    }
                }
            }
            if changed {
                break;
            }
        }
        if !changed {
            break;
        }
    }
    Ok(AdvisoryReport::Complete {
        checked: packages.len(),
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_audit_includes_transitive_and_other_target_versions_but_not_git() -> Result<()> {
        let packages = inventory(
            r#"
[[package]]
name = "direct"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "transitive"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "transitive"
version = "3.0.0"
source = "git+https://example.invalid/transitive#revision"
"#,
        )?;
        assert_eq!(
            packages,
            BTreeSet::from([
                ("direct".into(), Version::new(1, 0, 0)),
                ("transitive".into(), Version::new(2, 0, 0))
            ])
        );
        Ok(())
    }

    #[test]
    fn advisory_details_distinguish_maintenance_notices_and_fix_versions() -> Result<()> {
        let detail: OsvDetail = serde_json::from_str(
            r#"{"id":"RUSTSEC-test","affected":[{"package":{"name":"example","ecosystem":"crates.io"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.2"}]}],"database_specific":{"informational":null}}]}"#,
        )?;
        let advisory = detail
            .for_crate("example", &Version::new(1, 0, 0))?
            .context("active advisory")?;
        let hit = CrateAdvisories {
            crate_name: "example".into(),
            version: "1.0.0".into(),
            advisories: vec![advisory.clone()],
        };
        assert_eq!(
            fix_candidates(&hit),
            BTreeSet::from([Version::new(1, 0, 2)])
        );
        assert!(
            AdvisoryReport::Complete {
                checked: 1,
                findings: vec![hit.clone()]
            }
            .require_clean()
            .is_err()
        );
        let informational = CrateAdvisories {
            advisories: vec![Advisory {
                informational: Some("unmaintained".into()),
                ..advisory
            }],
            ..hit
        };
        assert!(fix_candidates(&informational).is_empty());
        AdvisoryReport::Complete {
            checked: 1,
            findings: vec![informational],
        }
        .require_clean()?;
        assert!(AdvisoryReport::Skipped.require_clean().is_err());
        Ok(())
    }
}

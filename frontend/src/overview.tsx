import { useMemo } from "react";
import { api } from "./api";
import type { AuditEvent, PolicyDecision, Role, ScanJob, VulnerabilityFinding } from "./api";
import {
  Badge,
  EmptyState,
  ErrorNotice,
  formatDate,
  Loading,
  PageHeading,
  Panel,
  Severity,
  shortSha,
  StatCard,
  Table,
  useLoad,
} from "./components";

interface OverviewData {
  repositories: Awaited<ReturnType<typeof api.repositories>>;
  jobs: ScanJob[];
  findings: VulnerabilityFinding[];
  reportedVulnerabilityTotal: number;
  severityCounts: Record<string, number>;
  secretTotal: number | null;
  secretStatus: "available" | "restricted" | "unavailable" | "no-scan-data";
  decisions: PolicyDecision[];
  activity: AuditEvent[];
  scansCovered: number;
  vulnerabilityScansLoaded: number;
  vulnerabilityDataComplete: boolean;
  decisionDataComplete: boolean;
  activityAvailable: boolean;
  problems: string[];
}

const severityOrder = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "UNKNOWN"];
const canReadSecrets = (role: Role) =>
  role === "OWNER" || role === "ADMIN" || role === "SECURITY_ANALYST";

async function settleRequests<T>(
  requests: Promise<T>[],
  label: string,
  problems: string[],
): Promise<Array<T | null>> {
  const results = await Promise.allSettled(requests);
  const failures = results.filter((result) => result.status === "rejected").length;
  if (failures) problems.push(`${label} unavailable for ${failures} request(s).`);
  return results.map((result) => result.status === "fulfilled" ? result.value : null);
}

async function loadOverview(
  token: string,
  tenantId: string,
  role: Role,
): Promise<OverviewData> {
  const [repositories, jobs] = await Promise.all([
    api.repositories(token, tenantId),
    api.scanJobs(token, tenantId),
  ]);
  const problems: string[] = [];
  const canReadAudit = role === "OWNER" || role === "ADMIN" || role === "SECURITY_ANALYST";
  const hasSecretAccess = canReadSecrets(role);
  const [activityResult] = canReadAudit
    ? await settleRequests([api.auditEvents(token, tenantId, 8, 0)], "Audit activity", problems)
    : [[] as AuditEvent[]];
  const activityAvailable = !canReadAudit || activityResult !== null;
  const activity = activityResult ?? [];

  const latestByRepository = new Map<string, ScanJob>();
  for (const job of jobs) {
    if (job.state === "completed" && !latestByRepository.has(job.repository_id)) {
      latestByRepository.set(job.repository_id, job);
    }
  }
  const selectedJobs = [...latestByRepository.values()].slice(0, 6);
  const vulnerabilityPages = await settleRequests(
    selectedJobs.map((job) =>
      api.vulnerabilities(token, tenantId, job.id, 100, 0),
    ),
    "Vulnerability results",
    problems,
  );
  const findings = vulnerabilityPages.flatMap((page) => page?.findings ?? []);
  const reportedVulnerabilityTotal = vulnerabilityPages.reduce(
    (sum, page) => sum + (page?.total ?? 0),
    0,
  );
  const severityCounts: Record<string, number> = {};
  for (const finding of findings) {
    const severity = (finding.severity ?? "UNKNOWN").toUpperCase();
    severityCounts[severity] = (severityCounts[severity] ?? 0) + 1;
  }

  const recentRepositoryIds = [...new Set(selectedJobs.map((job) => job.repository_id))];
  const secretPages = hasSecretAccess
    ? await settleRequests(
        recentRepositoryIds.map((repositoryId) =>
          api.secretHistory(token, tenantId, repositoryId, 100, 0),
        ),
        "Secret findings",
        problems,
      )
    : [];
  const decisionPages = await settleRequests(
    recentRepositoryIds.map((repositoryId) =>
      api.policyDecisions(token, tenantId, repositoryId, 100, 0),
    ),
    "Policy decisions",
    problems,
  );
  const secretStatus: OverviewData["secretStatus"] = !hasSecretAccess
    ? "restricted"
    : !selectedJobs.length
      ? "no-scan-data"
      : secretPages.some((page) => page === null)
        ? "unavailable"
        : "available";
  const vulnerabilityScansLoaded = vulnerabilityPages.filter((page) => page !== null).length;
  const vulnerabilityDataComplete =
    selectedJobs.length > 0 &&
    vulnerabilityScansLoaded === selectedJobs.length &&
    vulnerabilityPages.every((page) => page !== null && page.findings.length >= page.total);
  const decisionDataComplete =
    selectedJobs.length > 0 &&
    decisionPages.every((page) => page !== null && page.decisions.length >= page.total);

  return {
    repositories,
    jobs,
    findings,
    reportedVulnerabilityTotal,
    severityCounts,
    secretTotal: secretStatus === "available"
      ? secretPages.reduce((sum, page) => sum + (page?.total ?? 0), 0)
      : null,
    secretStatus,
    decisions: decisionPages.flatMap((page) => page?.decisions ?? []),
    activity,
    scansCovered: selectedJobs.length,
    vulnerabilityScansLoaded,
    vulnerabilityDataComplete,
    decisionDataComplete,
    activityAvailable,
    problems,
  };
}

export function OverviewPage({
  token,
  tenantId,
  role,
  userEmail,
}: {
  token: string;
  tenantId: string;
  role: Role;
  userEmail: string;
}) {
  const key = `${tenantId}:${role}:${token}`;
  const resource = useLoad(key, () => loadOverview(token, tenantId, role));
  const data = resource.data;
  const riskCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const finding of data?.findings ?? []) {
      const band = finding.risk?.band ?? "Unscored";
      counts[band] = (counts[band] ?? 0) + 1;
    }
    return counts;
  }, [data?.findings]);
  const highCritical = (data?.findings ?? []).filter((finding) =>
    ["CRITICAL", "HIGH"].includes((finding.severity ?? "").toUpperCase()),
  ).length;
  const hasAuditAccess =
    role === "OWNER" || role === "ADMIN" || role === "SECURITY_ANALYST";
  const vulnerabilityMetric = !data?.scansCovered
    ? "—"
    : data.vulnerabilityDataComplete
      ? highCritical
      : "Partial";
  const blockedDecisions = (data?.decisions ?? []).filter(
    (decision) => decision.decision === "BLOCK",
  ).length;

  return (
    <>
      <PageHeading
        eyebrow="Security posture"
        title="Overview"
        description={`Your security posture at a glance. Signed in as ${userEmail}.`}
        action={<span className="live-indicator"><i /> Live API data</span>}
      />
      {resource.loading ? <Loading label="Loading organization security data…" /> : null}
      {resource.error ? <ErrorNotice message={resource.error} onRetry={resource.reload} /> : null}
      {data ? (
        <>
          {data.problems.length ? (
            <div className="partial-warning" role="status">
              Some dashboard data could not be loaded: {data.problems.join(" ")}
            </div>
          ) : null}
          <div className="stat-grid">
            <StatCard
              label="Repositories"
              value={data.repositories.length}
              detail="Active tenant associations"
              icon="repos"
              tone="blue"
            />
            <StatCard
              label="Scans in progress"
              value={data.jobs.filter((job) => ["queued", "running", "retrying"].includes(job.state)).length}
              detail={`Latest ${data.jobs.length} jobs returned`}
              icon="clock"
              tone="violet"
            />
            <StatCard
              label="Critical & high"
              value={vulnerabilityMetric}
              detail={!data.scansCovered
                ? "No recent completed scan data"
                : `Loaded ${data.vulnerabilityScansLoaded} of ${data.scansCovered} latest completed scans`}
              icon="alert"
              tone="red"
            />
            <StatCard
              label="Secret findings"
              value={data.secretStatus === "available" ? data.secretTotal ?? 0 : data.secretStatus === "restricted" ? "Restricted" : "—"}
              detail={data.secretStatus === "restricted"
                ? "Role-restricted data"
                : data.secretStatus === "no-scan-data"
                  ? "No recent completed scan data"
                  : data.secretStatus === "unavailable"
                    ? "API results unavailable"
                    : "All statuses in recent repositories"}
              icon="key"
              tone="amber"
            />
          </div>

          <div className="overview-grid">
            <Panel
              title="Vulnerability distribution"
              subtitle={!data.scansCovered
                ? "No recent completed scans are available."
                : `Latest completed scan per repository; ${data.findings.length} findings loaded from ${data.vulnerabilityScansLoaded} of ${data.scansCovered} scans (${data.reportedVulnerabilityTotal} reported in loaded results).`}
              className="distribution-panel"
            >
              {data.findings.length ? (
                <div className="distribution-content">
                  <div className="distribution-bars">
                    {severityOrder.map((severity) => {
                      const count = data.severityCounts[severity] ?? 0;
                      const max = Math.max(1, ...Object.values(data.severityCounts));
                      return (
                        <div className="distribution-row" key={severity}>
                          <Severity value={severity} />
                          <div className="bar-track">
                            <span
                              className={`bar-fill bar-${severity.toLowerCase()}`}
                              style={{ width: `${(count / max) * 100}%` }}
                            />
                          </div>
                          <strong>{count}</strong>
                        </div>
                      );
                    })}
                  </div>
                  <div className="risk-summary">
                    <span className="eyebrow">Contextual risk bands</span>
                    <div className="risk-pills">
                      {Object.entries(riskCounts).length ? Object.entries(riskCounts).map(([band, count]) => (
                        <span className={`risk-pill risk-${band.toLowerCase()}`} key={band}>
                          {band} <b>{count}</b>
                        </span>
                      )) : <span className="muted">No risk assessments returned.</span>}
                    </div>
                  </div>
                </div>
              ) : (
                <EmptyState
                  title={!data.scansCovered
                    ? "No recent scan data"
                    : data.vulnerabilityDataComplete
                      ? "No vulnerability findings returned"
                      : "Vulnerability results unavailable"}
                  detail={!data.scansCovered
                    ? "Completed scans with persisted vulnerability results will appear here."
                    : data.vulnerabilityDataComplete
                      ? "The latest completed scans returned no vulnerability findings."
                      : "Some vulnerability requests failed; counts are not shown as complete."}
                  compact
                />
              )}
            </Panel>

            <Panel
              title="Policy decisions"
              subtitle={data.scansCovered
                ? `Latest decisions for ${new Set(data.decisions.map((decision) => decision.repository_id)).size} recently scanned repositories.`
                : "No recent completed scans are available to scope decisions."}
              className="policy-summary-panel"
            >
              <div className="decision-summary">
                <div><span className="decision-dot dot-block" /><strong>{data.decisionDataComplete ? blockedDecisions : "—"}</strong><small>Blocked</small></div>
                <div><span className="decision-dot dot-warn" /><strong>{data.decisionDataComplete ? data.decisions.filter((decision) => decision.decision === "WARN").length : "—"}</strong><small>Warnings</small></div>
                <div><span className="decision-dot dot-pass" /><strong>{data.decisionDataComplete ? data.decisions.filter((decision) => decision.decision === "PASS").length : "—"}</strong><small>Passed</small></div>
              </div>
              {!data.decisions.length ? (
                <EmptyState
                  title={!data.scansCovered ? "No recent scan data" : data.decisionDataComplete ? "No policy decisions" : "Decision data unavailable"}
                  detail={!data.scansCovered ? "Policy history is scoped to repositories with recent completed scans." : "Policy evaluations appear after a scan is evaluated."}
                  compact
                />
              ) : (
                <div className="mini-list">
                  {data.decisions.slice(0, 4).map((decision) => (
                    <div className="mini-list-row" key={decision.id}>
                      <span className="mono">{shortSha(decision.commit_sha)}</span>
                      <Badge tone={decision.decision}>{decision.decision}</Badge>
                      <time>{formatDate(decision.evaluated_at)}</time>
                    </div>
                  ))}
                </div>
              )}
            </Panel>
          </div>

          <div className="overview-grid overview-grid-bottom">
            <Panel
              title="Recent scan activity"
              subtitle="Most recent jobs returned by the scan API."
              action={<span className="panel-count">{data.jobs.length} / 100</span>}
            >
              <Table
                columns={["Repository", "Commit", "Branch", "Status", "Created"]}
                rows={data.jobs.slice(0, 6).map((job) => ({
                  key: job.id,
                  cells: [
                    <span className="mono">{data.repositories.find((repo) => repo.id === job.repository_id)?.full_name ?? shortSha(job.repository_id)}</span>,
                    <span className="mono">{shortSha(job.commit_sha)}</span>,
                    job.branch,
                    <Badge tone={job.state}>{job.state}</Badge>,
                    formatDate(job.created_at),
                  ],
                }))}
                emptyTitle="No scans have been submitted"
                emptyDetail="Register a repository and submit a scan to start building security history."
              />
            </Panel>
            <Panel
              title="Audit trail"
              subtitle={!hasAuditAccess
                ? "Visible only to security administrators and analysts."
                : data.activityAvailable
                  ? "Latest recorded organization events."
                  : "Audit activity could not be loaded."}
            >
              {data.activity.length && data.activityAvailable ? (
                <div className="activity-list">
                  {data.activity.slice(0, 5).map((event) => (
                    <div className="activity-row" key={event.id}>
                      <span className="activity-marker" />
                      <div>
                        <strong>{event.action.replaceAll(".", " ")}</strong>
                        <small>{event.resource_type}{event.resource_id ? ` · ${shortSha(event.resource_id)}` : ""}</small>
                      </div>
                      <time>{formatDate(event.created_at)}</time>
                    </div>
                  ))}
                </div>
              ) : (
                <EmptyState
                  title={!hasAuditAccess
                    ? "Role-restricted activity"
                    : !data.activityAvailable
                      ? "Audit data unavailable"
                      : "No recent audit events"}
                  detail={!hasAuditAccess
                    ? "Audit events are visible only to tenant owners, administrators, and security analysts."
                    : !data.activityAvailable
                      ? "Audit activity could not be loaded from the tenant API."
                      : "Organization events will appear here as activity is recorded."}
                  compact
                />
              )}
            </Panel>
          </div>
          <p className="coverage-note">
            Dashboard findings are derived from the latest completed scan for up to six repositories. The scan API returns at most 100 jobs; displayed finding counts reflect the loaded pages. No security metrics are estimated.
          </p>
        </>
      ) : null}
    </>
  );
}

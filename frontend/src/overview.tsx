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
  decisions: PolicyDecision[];
  activity: AuditEvent[];
  scansCovered: number;
}

const severityOrder = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "UNKNOWN"];
const canReadSecrets = (role: Role) =>
  role === "OWNER" || role === "ADMIN" || role === "SECURITY_ANALYST";

async function loadOverview(
  token: string,
  tenantId: string,
  role: Role,
): Promise<OverviewData> {
  const [repositories, jobs, activity] = await Promise.all([
    api.repositories(token, tenantId),
    api.scanJobs(token, tenantId),
    role === "OWNER" || role === "ADMIN" || role === "SECURITY_ANALYST"
      ? api.auditEvents(token, tenantId, 8, 0).catch(() => [])
      : Promise.resolve([] as AuditEvent[]),
  ]);
  const latestByRepository = new Map<string, ScanJob>();
  for (const job of jobs) {
    if (job.state === "COMPLETED" && !latestByRepository.has(job.repository_id)) {
      latestByRepository.set(job.repository_id, job);
    }
  }
  const selectedJobs = [...latestByRepository.values()].slice(0, 6);
  const vulnerabilityPages = await Promise.all(
    selectedJobs.map((job) =>
      api.vulnerabilities(token, tenantId, job.id, 100, 0).catch(() => null),
    ),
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

  const [secretPages, decisionPages] = await Promise.all([
    canReadSecrets(role)
      ? Promise.all(
          [...new Set(selectedJobs.map((job) => job.repository_id))].map((repositoryId) =>
            api.secretHistory(token, tenantId, repositoryId, 100, 0).catch(() => null),
          ),
        )
      : Promise.resolve([]),
    Promise.all(
      [...new Set(selectedJobs.map((job) => job.repository_id))].map((repositoryId) =>
        api.policyDecisions(token, tenantId, repositoryId, 100, 0).catch(() => null),
      ),
    ),
  ]);

  return {
    repositories,
    jobs,
    findings,
    reportedVulnerabilityTotal,
    severityCounts,
    secretTotal: canReadSecrets(role)
      ? secretPages.reduce((sum, page) => sum + (page?.total ?? 0), 0)
      : null,
    decisions: decisionPages.flatMap((page) => page?.decisions ?? []),
    activity,
    scansCovered: selectedJobs.length,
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
              value={data.jobs.filter((job) => ["QUEUED", "RUNNING", "RETRYING"].includes(job.state)).length}
              detail={`Latest ${data.jobs.length} jobs returned`}
              icon="clock"
              tone="violet"
            />
            <StatCard
              label="Critical & high"
              value={highCritical}
              detail={`Loaded findings from ${data.scansCovered} latest completed scans`}
              icon="alert"
              tone="red"
            />
            <StatCard
              label="Open secrets"
              value={data.secretTotal === null ? "Restricted" : data.secretTotal}
              detail={data.secretTotal === null ? "Role-restricted data" : "Across repositories with recent scans"}
              icon="key"
              tone="amber"
            />
          </div>

          <div className="overview-grid">
            <Panel
              title="Vulnerability distribution"
              subtitle={`Latest completed scan per repository; ${data.findings.length} findings loaded from ${data.scansCovered} scans (${data.reportedVulnerabilityTotal} reported).`}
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
                  title="No vulnerability findings yet"
                  detail="Completed scans with persisted vulnerability results will appear here."
                  compact
                />
              )}
            </Panel>

            <Panel
              title="Policy decisions"
              subtitle={`Latest decisions for ${new Set(data.decisions.map((decision) => decision.repository_id)).size} recently scanned repositories.`}
              className="policy-summary-panel"
            >
              <div className="decision-summary">
                <div><span className="decision-dot dot-block" /><strong>{blockedDecisions}</strong><small>Blocked</small></div>
                <div><span className="decision-dot dot-warn" /><strong>{data.decisions.filter((decision) => decision.decision === "WARN").length}</strong><small>Warnings</small></div>
                <div><span className="decision-dot dot-pass" /><strong>{data.decisions.filter((decision) => decision.decision === "PASS").length}</strong><small>Passed</small></div>
              </div>
              {!data.decisions.length ? (
                <EmptyState title="No policy decisions" detail="Policy evaluations appear after a scan is evaluated." compact />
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
              subtitle={data.activity.length ? "Latest recorded organization events." : "Visible only to security administrators and analysts."}
            >
              {data.activity.length ? (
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
                <EmptyState title="No recent audit events" detail="Organization events will appear here as activity is recorded." compact />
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

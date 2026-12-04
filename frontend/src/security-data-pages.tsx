import { useEffect, useMemo, useState } from "react";
import { api } from "./api";
import type {
  Repository,
  Role,
  ScanJob,
  SecretFinding,
  VulnerabilityFinding,
} from "./api";
import {
  Badge,
  EmptyState,
  ErrorNotice,
  Field,
  formatDate,
  Loading,
  PageHeading,
  Pagination,
  Panel,
  Severity,
  shortSha,
  Table,
  useLoad,
} from "./components";

const PAGE_SIZE = 25;

function ScanSelect({
  jobs,
  value,
  onChange,
}: {
  jobs: ScanJob[];
  value: string;
  onChange: (scanId: string) => void;
}) {
  return (
    <select value={value} onChange={(event) => onChange(event.target.value)} aria-label="Select scan">
      <option value="">Select a completed scan</option>
      {jobs.map((job) => (
        <option disabled={job.state !== "completed"} key={job.id} value={job.id}>
          {shortSha(job.commit_sha)} · {job.branch} · {job.state}
        </option>
      ))}
    </select>
  );
}

export function SbomExplorerPage({
  token,
  tenantId,
  initialScanId,
}: {
  token: string;
  tenantId: string;
  initialScanId: string;
}) {
  const jobsResource = useLoad(`${tenantId}:${token}`, () => api.scanJobs(token, tenantId));
  const [scanId, setScanId] = useState(initialScanId);
  const [tab, setTab] = useState<"components" | "dependencies">("components");
  const [componentOffset, setComponentOffset] = useState(0);
  const [dependencyOffset, setDependencyOffset] = useState(0);
  const [filter, setFilter] = useState("");
  const [downloadError, setDownloadError] = useState("");

  useEffect(() => {
    if (initialScanId) setScanId(initialScanId);
    else if (!scanId && jobsResource.data) {
      setScanId(jobsResource.data.find((job) => job.state === "completed")?.id ?? "");
    }
  }, [initialScanId, jobsResource.data, scanId]);

  const componentsResource = useLoad(
    `${tenantId}:${scanId}:${componentOffset}:${token}`,
    () =>
      scanId
        ? api.sbomComponents(token, tenantId, scanId, PAGE_SIZE, componentOffset)
        : Promise.resolve(null),
  );
  const dependenciesResource = useLoad(
    `${tenantId}:${scanId}:${dependencyOffset}:${token}`,
    () =>
      scanId
        ? api.sbomDependencies(token, tenantId, scanId, PAGE_SIZE, dependencyOffset)
        : Promise.resolve(null),
  );
  const visibleComponents = useMemo(
    () =>
      (componentsResource.data?.components ?? []).filter((component) =>
        `${component.name} ${component.purl ?? ""} ${component.version ?? ""}`
          .toLowerCase()
          .includes(filter.toLowerCase()),
      ),
    [componentsResource.data?.components, filter],
  );
  const selectedJob = jobsResource.data?.find((job) => job.id === scanId);

  const handleDownload = async () => {
    if (!scanId || !componentsResource.data) return;
    setDownloadError("");
    try {
      const blob = await api.downloadSbom(token, tenantId, scanId);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `${componentsResource.data.sbom.commit_sha}.cdx.json`;
      link.style.display = "none";
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (error) {
      setDownloadError(error instanceof Error ? error.message : "SBOM download failed.");
    }
  };

  return (
    <>
      <PageHeading
        eyebrow="Software inventory"
        title="SBOM explorer"
        description="Inspect CycloneDX component inventories and dependency relationships from completed scans."
        action={componentsResource.data ? (
          <button className="button button-secondary" onClick={handleDownload} type="button">Download CycloneDX</button>
        ) : null}
      />
      {jobsResource.loading ? <Loading label="Loading available scans…" /> : null}
      {jobsResource.error ? <ErrorNotice message={jobsResource.error} onRetry={jobsResource.reload} /> : null}
      {downloadError ? <ErrorNotice message={downloadError} /> : null}
      {jobsResource.data ? (
        <>
          <div className="toolbar">
            <Field label="Scan / commit">
              <ScanSelect jobs={jobsResource.data} value={scanId} onChange={(value) => { setScanId(value); setComponentOffset(0); setDependencyOffset(0); }} />
            </Field>
            {selectedJob ? (
              <div className="toolbar-context">
                <Badge tone={selectedJob.state}>{selectedJob.state}</Badge>
                <span>{selectedJob.branch}</span>
                <span className="mono">{selectedJob.commit_sha}</span>
              </div>
            ) : null}
          </div>
          {!scanId ? (
            <Panel title="SBOM inventory">
              <EmptyState title="No completed scans available" detail="SBOM data appears after a repository scan has completed successfully." />
            </Panel>
          ) : (
            <>
              {componentsResource.loading ? <Loading label="Loading SBOM metadata…" /> : null}
              {componentsResource.error ? <ErrorNotice message={componentsResource.error} onRetry={componentsResource.reload} /> : null}
              {componentsResource.data ? (
                <>
                  <div className="stat-grid stat-grid-three">
                    <div className="stat-card stat-blue"><span>Components</span><strong>{componentsResource.data.sbom.component_count}</strong><small>Normalized from CycloneDX</small></div>
                    <div className="stat-card stat-violet"><span>Relationships</span><strong>{componentsResource.data.sbom.dependency_count}</strong><small>Recorded dependency edges</small></div>
                    <div className="stat-card stat-green"><span>SBOM SHA-256</span><strong className="hash-value">{componentsResource.data.sbom.sha256.slice(0, 18)}…</strong><small>{componentsResource.data.sbom.format} · {componentsResource.data.sbom.tool_name} {componentsResource.data.sbom.tool_version}</small></div>
                  </div>
                  <Panel
                    title="SBOM contents"
                    subtitle={`Generated ${formatDate(componentsResource.data.sbom.generated_at)} · artifact size ${componentsResource.data.sbom.artifact_size_bytes.toLocaleString()} bytes`}
                    action={(
                      <div className="tab-switch">
                        <button className={tab === "components" ? "active" : ""} onClick={() => setTab("components")} type="button">Components</button>
                        <button className={tab === "dependencies" ? "active" : ""} onClick={() => setTab("dependencies")} type="button">Relationships</button>
                      </div>
                    )}
                  >
                    {tab === "components" ? (
                      <>
                        <div className="table-tools"><input className="search-input" placeholder="Filter loaded components" value={filter} onChange={(event) => setFilter(event.target.value)} /><span>Filter applies to this page</span></div>
                        <Table
                          columns={["Component", "Version", "Type", "PURL", "Supplier", "License"]}
                          rows={visibleComponents.map((component) => ({
                            key: component.id,
                            cells: [
                              <strong>{component.name}</strong>,
                              component.version ?? "—",
                              <Badge>{component.type}</Badge>,
                              <span className="mono purl-text">{component.purl ?? "—"}</span>,
                              component.supplier ?? "—",
                              component.licenses.join(", ") || "—",
                            ],
                          }))}
                          emptyTitle="No components in this SBOM"
                          emptyDetail="This scan may have produced an empty but valid inventory."
                        />
                        <Pagination total={componentsResource.data.total} offset={componentOffset} limit={PAGE_SIZE} onChange={setComponentOffset} />
                      </>
                    ) : (
                      <>
                        {dependenciesResource.loading ? <Loading label="Loading dependency edges…" /> : null}
                        {dependenciesResource.error ? <ErrorNotice message={dependenciesResource.error} onRetry={dependenciesResource.reload} /> : null}
                        {dependenciesResource.data ? (
                          <>
                            <Table
                              columns={["Source component reference", "Depends on"]}
                              rows={dependenciesResource.data.dependencies.map((dependency, index) => ({
                                key: `${dependency.source_ref}-${dependency.target_ref}-${index}`,
                                cells: [<span className="mono purl-text">{dependency.source_ref}</span>, <span className="mono purl-text">{dependency.target_ref}</span>],
                              }))}
                              emptyTitle="No dependency edges recorded"
                              emptyDetail="The SBOM contains no dependency relationships for this scan."
                            />
                            <Pagination total={dependenciesResource.data.total} offset={dependencyOffset} limit={PAGE_SIZE} onChange={setDependencyOffset} />
                          </>
                        ) : null}
                      </>
                    )}
                  </Panel>
                </>
              ) : null}
            </>
          )}
        </>
      ) : null}
    </>
  );
}

function kevLabel(finding: VulnerabilityFinding): { text: string; tone: string } {
  const value = finding.risk?.input_evidence.kev_listed;
  if (value === true) return { text: "Listed", tone: "critical" };
  if (value === false) return { text: "Not listed", tone: "neutral" };
  return { text: "Unknown", tone: "warn" };
}

function epssLabel(finding: VulnerabilityFinding): string {
  const value = finding.risk?.input_evidence.epss_probability;
  return typeof value === "number" ? `${(value * 100).toFixed(1)}%` : "Unavailable";
}

export function VulnerabilitiesPage({
  token,
  tenantId,
  initialScanId,
}: {
  token: string;
  tenantId: string;
  initialScanId: string;
}) {
  const jobsResource = useLoad(`${tenantId}:${token}`, () => api.scanJobs(token, tenantId));
  const [scanId, setScanId] = useState(initialScanId);
  const [offset, setOffset] = useState(0);
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [search, setSearch] = useState("");

  useEffect(() => {
    if (initialScanId) setScanId(initialScanId);
    else if (!scanId && jobsResource.data) {
      setScanId(jobsResource.data.find((job) => job.state === "completed")?.id ?? "");
    }
  }, [initialScanId, jobsResource.data, scanId]);

  const findingsResource = useLoad(
    `${tenantId}:${scanId}:${offset}:${token}`,
    () =>
      scanId
        ? api.vulnerabilities(token, tenantId, scanId, PAGE_SIZE, offset)
        : Promise.resolve(null),
  );
  const visibleFindings = useMemo(
    () =>
      (findingsResource.data?.findings ?? []).filter((finding) => {
        const matchesSeverity =
          severityFilter === "ALL" || finding.severity?.toUpperCase() === severityFilter;
        const matchesStatus = statusFilter === "ALL" || finding.status === statusFilter;
        const matchesQuery =
          `${finding.vulnerability_id} ${finding.component_purl} ${finding.installed_version ?? ""}`
            .toLowerCase()
            .includes(search.toLowerCase());
        return matchesSeverity && matchesStatus && matchesQuery;
      }),
    [findingsResource.data?.findings, search, severityFilter, statusFilter],
  );
  const selectedJob = jobsResource.data?.find((job) => job.id === scanId);

  return (
    <>
      <PageHeading
        eyebrow="Vulnerability intelligence"
        title="Vulnerability management"
        description="Prioritize scanner findings using CVSS, EPSS, KEV, fix availability, and contextual risk evidence."
      />
      {jobsResource.loading ? <Loading label="Loading scans…" /> : null}
      {jobsResource.error ? <ErrorNotice message={jobsResource.error} onRetry={jobsResource.reload} /> : null}
      {jobsResource.data ? (
        <>
          <div className="toolbar">
            <Field label="Scan / commit"><ScanSelect jobs={jobsResource.data} value={scanId} onChange={(value) => { setScanId(value); setOffset(0); }} /></Field>
            {selectedJob ? <div className="toolbar-context"><Badge tone={selectedJob.state}>{selectedJob.state}</Badge><span className="mono">{selectedJob.commit_sha}</span></div> : null}
          </div>
          {!scanId ? <Panel title="Findings"><EmptyState title="No completed scans available" detail="Vulnerability findings are linked to a completed repository scan." /></Panel> : null}
          {findingsResource.loading ? <Loading label="Loading vulnerability findings…" /> : null}
          {findingsResource.error ? <ErrorNotice message={findingsResource.error} onRetry={findingsResource.reload} /> : null}
          {findingsResource.data ? (
            <Panel
              title="Vulnerability findings"
              subtitle={`${findingsResource.data.total} findings reported for this scan · source ${findingsResource.data.scan.tool_name}${findingsResource.data.scan.tool_version ? ` ${findingsResource.data.scan.tool_version}` : ""}`}
              action={<span className="panel-count">{findingsResource.data.scan.state}</span>}
            >
              <div className="filter-toolbar">
                <input className="search-input" aria-label="Search vulnerabilities" placeholder="Search CVE or component" value={search} onChange={(event) => setSearch(event.target.value)} />
                <select aria-label="Filter severity" value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)}>
                  <option value="ALL">All severities</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>NEGLIGIBLE</option><option>UNKNOWN</option>
                </select>
                <select aria-label="Filter status" value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
                  <option value="ALL">All statuses</option><option value="NEW">NEW</option><option value="ACTIVE">ACTIVE</option><option value="FIXED">FIXED</option>
                </select>
                <span>Filters apply to this page</span>
              </div>
              <Table
                columns={["Vulnerability", "Severity / CVSS", "EPSS", "KEV", "Risk", "Component", "Fix", "Status"]}
                rows={visibleFindings.map((finding) => {
                  const kev = kevLabel(finding);
                  return {
                    key: finding.id,
                    cells: [
                      <div className="stack-cell"><strong className="mono">{finding.vulnerability_id}</strong><small>{finding.source ?? "Scanner source unavailable"}</small></div>,
                      <div className="stack-cell"><Severity value={finding.severity} /><small>{finding.cvss_score === null ? "CVSS unavailable" : `CVSS ${finding.cvss_score.toFixed(1)}`}</small></div>,
                      epssLabel(finding),
                      <Badge tone={kev.tone}>{kev.text}</Badge>,
                      finding.risk ? <div className="stack-cell"><strong>{finding.risk.score.toFixed(1)} / 100</strong><Badge tone={finding.risk.band}>{finding.risk.band}</Badge></div> : "Not assessed",
                      <div className="stack-cell"><span className="mono purl-text">{finding.component_purl}</span><small>{finding.installed_version ? `Installed ${finding.installed_version}` : "Version unavailable"}</small></div>,
                      finding.fixed_version || finding.fixed_versions.join(", ") || "No fix listed",
                      <Badge tone={finding.status}>{finding.status}</Badge>,
                    ],
                  };
                })}
                emptyTitle="No vulnerability findings match"
                emptyDetail="Try clearing filters or select another scan."
              />
              <Pagination total={findingsResource.data.total} offset={offset} limit={PAGE_SIZE} onChange={setOffset} />
              {visibleFindings.some((finding) => finding.risk) ? (
                <div className="risk-explanation-note">
                  Risk is a deterministic contextual assessment, separate from scanner severity. Open a finding in the API to inspect its recorded factors, missing inputs, and explanation.
                </div>
              ) : null}
            </Panel>
          ) : null}
        </>
      ) : null}
    </>
  );
}

const SECRET_READ_ROLES: Role[] = ["OWNER", "ADMIN", "SECURITY_ANALYST"];
const SECRET_WRITE_ROLES: Role[] = ["OWNER", "ADMIN", "SECURITY_ANALYST"];

export function SecretsPage({
  token,
  tenantId,
  role,
}: {
  token: string;
  tenantId: string;
  role: Role;
}) {
  const canSuppress = SECRET_WRITE_ROLES.includes(role);
  const repositoriesResource = useLoad(`${tenantId}:${token}`, () => api.repositories(token, tenantId));
  const [repositoryId, setRepositoryId] = useState("");
  const [status, setStatus] = useState("ALL");
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState("");
  const [expandedId, setExpandedId] = useState("");
  const [justifications, setJustifications] = useState<Record<string, string>>({});
  const [actionError, setActionError] = useState("");
  const [busyId, setBusyId] = useState("");

  useEffect(() => {
    if (!repositoryId && repositoriesResource.data?.length) {
      setRepositoryId(repositoriesResource.data[0].id);
    }
  }, [repositoryId, repositoriesResource.data]);

  const findingsResource = useLoad(
    `${tenantId}:${repositoryId}:${status}:${offset}:${token}`,
    () =>
      repositoryId
        ? api.secretHistory(
            token,
            tenantId,
            repositoryId,
            PAGE_SIZE,
            offset,
            status === "ALL" ? undefined : status,
          )
        : Promise.reject(new Error("Select a repository to view secret findings.")),
  );
  const visibleFindings = useMemo(
    () =>
      (findingsResource.data?.findings ?? []).filter((finding) =>
        `${finding.finding_type} ${finding.file_path} ${finding.rule_id}`
          .toLowerCase()
          .includes(search.toLowerCase()),
      ),
    [findingsResource.data?.findings, search],
  );

  const suppress = async (finding: SecretFinding) => {
    const justification = justifications[finding.id]?.trim();
    if (!justification || justification.length < 8) {
      setActionError("A suppression justification of at least 8 characters is required.");
      return;
    }
    setBusyId(finding.id);
    setActionError("");
    try {
      await api.suppressSecret(token, tenantId, finding.id, justification);
      findingsResource.reload();
      setJustifications({ ...justifications, [finding.id]: "" });
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "The finding could not be suppressed.");
    } finally {
      setBusyId("");
    }
  };

  if (!SECRET_READ_ROLES.includes(role)) {
    return (
      <>
        <PageHeading eyebrow="Restricted security data" title="Secret detection" description="Secret findings are limited to authorized security roles." />
        <Panel title="Access restricted"><EmptyState title="Your role cannot view secret findings" detail="Contact a tenant owner or administrator if you need access." /></Panel>
      </>
    );
  }

  return (
    <>
      <PageHeading eyebrow="Credential exposure" title="Secret detection" description="Review redacted credential detections, locations, and suppression history. Secret values are never displayed." />
      {repositoriesResource.loading ? <Loading label="Loading repositories…" /> : null}
      {repositoriesResource.error ? <ErrorNotice message={repositoriesResource.error} onRetry={repositoriesResource.reload} /> : null}
      {repositoriesResource.data ? (
        <>
          <div className="toolbar">
            <Field label="Repository">
              <select value={repositoryId} onChange={(event) => { setRepositoryId(event.target.value); setOffset(0); }}>
                {repositoriesResource.data.map((repo: Repository) => <option key={repo.id} value={repo.id}>{repo.full_name}</option>)}
              </select>
            </Field>
            <Field label="Status">
              <select value={status} onChange={(event) => { setStatus(event.target.value); setOffset(0); }}>
                <option value="ALL">All statuses</option><option value="NEW">NEW</option><option value="ACTIVE">ACTIVE</option><option value="RESOLVED">RESOLVED</option>
              </select>
            </Field>
            <input className="search-input" placeholder="Filter loaded findings" value={search} onChange={(event) => setSearch(event.target.value)} />
            <span className="toolbar-caption">Search applies to this page</span>
          </div>
          {actionError ? <ErrorNotice message={actionError} /> : null}
          {findingsResource.loading ? <Loading label="Loading redacted findings…" /> : null}
          {findingsResource.error ? <ErrorNotice message={findingsResource.error} onRetry={findingsResource.reload} /> : null}
          {findingsResource.data ? (
            <Panel
              title="Secret findings"
              subtitle={`${findingsResource.data.total} records returned by the repository history API.`}
              action={<Badge tone="amber">Redacted evidence only</Badge>}
            >
              <Table
                columns={["Type / rule", "File location", "Status", "First / last seen", "Evidence", "History"]}
                rows={visibleFindings.map((finding) => ({
                  key: finding.id,
                  cells: [
                    <div className="stack-cell"><strong>{finding.finding_type.replaceAll("_", " ")}</strong><small>{finding.rule_id}</small></div>,
                    <span className="mono">{finding.file_path}:{finding.line_number}</span>,
                    <Badge tone={finding.suppressed ? "neutral" : finding.status}>{finding.suppressed ? "SUPPRESSED" : finding.status}</Badge>,
                    <div className="stack-cell"><small>First {formatDate(finding.first_seen_at)}</small><small>Last {formatDate(finding.last_seen_at)}</small></div>,
                    <code className="redacted-evidence">{finding.redacted_evidence}</code>,
                    <button className="button button-quiet button-small" onClick={() => setExpandedId(expandedId === finding.id ? "" : finding.id)} type="button">{expandedId === finding.id ? "Hide" : `${finding.occurrences.length} occurrences`}</button>,
                  ],
                }))}
                emptyTitle="No secret findings"
                emptyDetail="No matching secret detections were returned for this repository and status filter."
              />
              {visibleFindings.map((finding) =>
                expandedId === finding.id ? (
                  <div className="finding-detail" key={`detail-${finding.id}`}>
                    <div className="subsection-heading"><h3>Occurrence history</h3><span>{finding.occurrences.length} recorded occurrences</span></div>
                    <Table
                      columns={["Commit", "Path", "Line", "Detected", "Redacted evidence"]}
                      rows={finding.occurrences.map((occurrence, index) => ({
                        key: `${occurrence.scan_job_id}-${index}`,
                        cells: [<span className="mono">{shortSha(occurrence.commit_sha)}</span>, occurrence.file_path, occurrence.line_number, formatDate(occurrence.detected_at), <code className="redacted-evidence">{occurrence.redacted_evidence}</code>],
                      }))}
                    />
                    {canSuppress && !finding.suppressed ? (
                      <div className="suppression-form">
                        <Field label="False-positive / suppression justification">
                          <input minLength={8} placeholder="Explain why this detection is safe to suppress" value={justifications[finding.id] ?? ""} onChange={(event) => setJustifications({ ...justifications, [finding.id]: event.target.value })} />
                        </Field>
                        <button className="button button-secondary button-small" disabled={busyId === finding.id} onClick={() => suppress(finding)} type="button">{busyId === finding.id ? "Saving…" : "Suppress with justification"}</button>
                      </div>
                    ) : finding.suppressed ? (
                      <p className="suppression-reason">Suppression reason: {finding.suppression_justification ?? "No justification returned."}</p>
                    ) : null}
                  </div>
                ) : null,
              )}
              <Pagination total={findingsResource.data.total} offset={offset} limit={PAGE_SIZE} onChange={setOffset} />
            </Panel>
          ) : null}
        </>
      ) : null}
    </>
  );
}

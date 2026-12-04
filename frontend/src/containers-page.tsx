import { useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import { api } from "./api";
import type { ContainerFinding, ContainerScan, Repository, Role } from "./api";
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

const ADMIN_ROLES: Role[] = ["OWNER", "ADMIN"];
const SCAN_ROLES: Role[] = ["OWNER", "ADMIN", "SECURITY_ANALYST", "DEVELOPER"];
const REMEDIATE_ROLES: Role[] = ["OWNER", "ADMIN", "SECURITY_ANALYST"];
const PAGE_SIZE = 25;

export function ContainersPage({
  token,
  tenantId,
  role,
}: {
  token: string;
  tenantId: string;
  role: Role;
}) {
  const canRegister = ADMIN_ROLES.includes(role);
  const canScan = SCAN_ROLES.includes(role);
  const canRemediate = REMEDIATE_ROLES.includes(role);
  const repositoriesResource = useLoad(`${tenantId}:${token}`, () => api.repositories(token, tenantId));
  const [repositoryId, setRepositoryId] = useState("");
  const [imageId, setImageId] = useState("");
  const [scanId, setScanId] = useState("");
  const [showRegistration, setShowRegistration] = useState(false);
  const [form, setForm] = useState({
    reference: "",
    digest: "",
    registry_username: "",
    registry_password: "",
  });
  const [actionError, setActionError] = useState("");
  const [busy, setBusy] = useState(false);
  const [offset, setOffset] = useState(0);
  const [remediation, setRemediation] = useState<Record<string, { status: string; justification: string }>>({});
  const [remediationError, setRemediationError] = useState("");
  const [savingFinding, setSavingFinding] = useState("");

  useEffect(() => {
    if (!repositoryId && repositoriesResource.data?.length) {
      setRepositoryId(repositoriesResource.data[0].id);
    }
  }, [repositoryId, repositoriesResource.data]);

  const imagesResource = useLoad(
    `${tenantId}:${repositoryId}:${token}`,
    () => repositoryId
      ? api.containerImages(token, tenantId, repositoryId)
      : Promise.resolve([]),
  );
  useEffect(() => {
    if (imagesResource.data?.length && !imagesResource.data.some((image) => image.id === imageId)) {
      setImageId(imagesResource.data[0].id);
    } else if (imagesResource.data && !imagesResource.data.length) {
      setImageId("");
    }
  }, [imageId, imagesResource.data]);

  const scansResource = useLoad(
    `${tenantId}:${imageId}:${token}`,
    () => imageId
      ? api.containerScans(token, tenantId, imageId, 100, 0)
      : Promise.resolve({ total: 0, limit: 100, offset: 0, scans: [] as ContainerScan[] }),
  );
  useEffect(() => {
    if (scansResource.data?.scans.length && !scansResource.data.scans.some((scan) => scan.id === scanId)) {
      setScanId(scansResource.data.scans[0].id);
    } else if (scansResource.data && !scansResource.data.scans.length) {
      setScanId("");
    }
  }, [scanId, scansResource.data]);

  const findingsResource = useLoad(
    `${tenantId}:${scanId}:${offset}:${token}`,
    () => scanId
      ? api.containerFindings(token, tenantId, scanId, PAGE_SIZE, offset)
      : Promise.resolve(null),
  );
  const selectedImage = imagesResource.data?.find((image) => image.id === imageId);
  const selectedRepository = repositoriesResource.data?.find((repo) => repo.id === repositoryId);
  const latestScans = useMemo(() => scansResource.data?.scans ?? [], [scansResource.data?.scans]);

  const registerImage = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!repositoryId) return;
    setBusy(true);
    setActionError("");
    try {
      if (Boolean(form.registry_username) !== Boolean(form.registry_password)) {
        throw new Error("Provide both registry username and password, or leave both empty.");
      }
      const body: Record<string, string> = { reference: form.reference };
      if (form.digest.trim()) body.digest = form.digest.trim();
      if (form.registry_username) body.registry_username = form.registry_username;
      if (form.registry_password) body.registry_password = form.registry_password;
      const image = await api.createContainerImage(token, tenantId, repositoryId, body);
      setForm({ reference: "", digest: "", registry_username: "", registry_password: "" });
      setImageId(image.id);
      setShowRegistration(false);
      imagesResource.reload();
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "The image could not be registered.");
    } finally {
      setBusy(false);
    }
  };

  const requestScan = async () => {
    if (!imageId) return;
    setBusy(true);
    setActionError("");
    try {
      const scan = await api.containerScan(token, tenantId, imageId);
      setScanId(scan.id);
      scansResource.reload();
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Container scan could not be queued.");
    } finally {
      setBusy(false);
    }
  };

  const updateRemediation = async (finding: ContainerFinding) => {
    const value = remediation[finding.id] ?? {
      status: finding.remediation_status,
      justification: "",
    };
    if (value.justification.trim().length < 8) {
      setRemediationError("A remediation justification of at least 8 characters is required.");
      return;
    }
    setSavingFinding(finding.id);
    setRemediationError("");
    try {
      await api.updateContainerRemediation(token, tenantId, finding.id, value);
      findingsResource.reload();
    } catch (error) {
      setRemediationError(error instanceof Error ? error.message : "Remediation could not be updated.");
    } finally {
      setSavingFinding("");
    }
  };

  return (
    <>
      <PageHeading
        eyebrow="Container security"
        title="Container images"
        description="Track immutable image references, scan history, vulnerabilities, and configuration findings."
        action={canRegister ? (
          <button className="button button-primary" onClick={() => setShowRegistration(!showRegistration)} type="button">Register image</button>
        ) : null}
      />
      {repositoriesResource.loading ? <Loading label="Loading repositories…" /> : null}
      {repositoriesResource.error ? <ErrorNotice message={repositoriesResource.error} onRetry={repositoriesResource.reload} /> : null}
      {actionError ? <ErrorNotice message={actionError} /> : null}

      {showRegistration && canRegister ? (
        <Panel title="Register container image" subtitle="Images are inspected by Trivy; Sentinel does not start containers.">
          <form className="form-grid" onSubmit={registerImage}>
            <Field label="Associated repository">
              <select required value={repositoryId} onChange={(event) => { setRepositoryId(event.target.value); setImageId(""); }}>
                <option value="">Select repository</option>
                {(repositoriesResource.data ?? []).map((repo: Repository) => <option key={repo.id} value={repo.id}>{repo.full_name}</option>)}
              </select>
            </Field>
            <Field label="Image reference">
              <input required placeholder="registry.example.com/team/service:tag" value={form.reference} onChange={(event) => setForm({ ...form, reference: event.target.value })} />
            </Field>
            <Field label="Immutable digest" hint="Optional; pinning an image digest is recommended.">
              <input placeholder="sha256:…" value={form.digest} onChange={(event) => setForm({ ...form, digest: event.target.value })} />
            </Field>
            <Field label="Registry username" hint="Optional; credentials are encrypted by the backend and never returned.">
              <input autoComplete="off" value={form.registry_username} onChange={(event) => setForm({ ...form, registry_username: event.target.value })} />
            </Field>
            <Field label="Registry password">
              <input type="password" autoComplete="new-password" value={form.registry_password} onChange={(event) => setForm({ ...form, registry_password: event.target.value })} />
            </Field>
            <div className="form-actions">
              <button className="button button-primary" disabled={busy || !repositoryId} type="submit">{busy ? "Registering…" : "Save image"}</button>
              <button className="button button-quiet" onClick={() => setShowRegistration(false)} type="button">Cancel</button>
            </div>
          </form>
        </Panel>
      ) : null}

      {repositoriesResource.data ? (
        <>
          <div className="toolbar">
            <Field label="Repository">
              <select value={repositoryId} onChange={(event) => { setRepositoryId(event.target.value); setImageId(""); setScanId(""); }}>
                {repositoriesResource.data.map((repo) => <option key={repo.id} value={repo.id}>{repo.full_name}</option>)}
              </select>
            </Field>
            <Field label="Image">
              <select value={imageId} onChange={(event) => { setImageId(event.target.value); setScanId(""); }}>
                {(imagesResource.data ?? []).map((image) => <option key={image.id} value={image.id}>{image.reference}{image.digest ? ` @ ${shortSha(image.digest)}` : ""}</option>)}
              </select>
            </Field>
            {canScan && imageId ? <button className="button button-secondary" disabled={busy} onClick={requestScan} type="button">{busy ? "Queueing…" : "Scan image"}</button> : null}
          </div>
          {imagesResource.loading ? <Loading label="Loading registered images…" /> : null}
          {imagesResource.error ? <ErrorNotice message={imagesResource.error} onRetry={imagesResource.reload} /> : null}
          {imagesResource.data && !imagesResource.data.length ? (
            <Panel title="No images registered"><EmptyState title="Register an image to begin" detail={canRegister ? "Associate an image with this repository. Private registry credentials are optional." : "Ask an administrator to register an image."} /></Panel>
          ) : null}
          {selectedImage ? (
            <>
              <div className="image-summary">
                <div className="image-summary-icon">IMG</div>
                <div><span className="eyebrow">{selectedRepository?.full_name ?? "Repository"}</span><strong>{selectedImage.reference}</strong><small>{selectedImage.digest ? `Pinned digest ${selectedImage.digest}` : "No immutable digest pinned"} · {selectedImage.registry_host}</small></div>
                <div className="image-summary-meta"><Badge tone={selectedImage.digest ? "success" : "warn"}>{selectedImage.digest ? "DIGEST PINNED" : "TAG REFERENCE"}</Badge>{selectedImage.has_registry_credentials ? <Badge>Private registry credentials configured</Badge> : null}</div>
              </div>
              {scansResource.loading ? <Loading label="Loading container scan history…" /> : null}
              {scansResource.error ? <ErrorNotice message={scansResource.error} onRetry={scansResource.reload} /> : null}
              <Panel
                title="Image scan history"
                subtitle={`${scansResource.data?.total ?? 0} scans returned`}
                action={<button className="button button-quiet button-small" onClick={scansResource.reload} type="button">Refresh</button>}
              >
                <Table
                  columns={["Scan", "Requested digest", "Scanned digest", "Status", "Findings", "Created"]}
                  rows={latestScans.map((scan) => ({
                    key: scan.id,
                    cells: [
                      <button className={`table-link${scan.id === scanId ? " selected" : ""}`} onClick={() => { setScanId(scan.id); setOffset(0); }} type="button">{shortSha(scan.id)}</button>,
                      <span className="mono">{scan.requested_digest ?? "Tag-resolved"}</span>,
                      <span className="mono">{scan.scanned_digest ?? "—"}</span>,
                      <Badge tone={scan.state}>{scan.state}</Badge>,
                      scan.findings_total,
                      formatDate(scan.created_at),
                    ],
                  }))}
                  emptyTitle="No image scans yet"
                  emptyDetail="Queue a scan to analyze this immutable image reference."
                />
              </Panel>
              {scanId ? (
                <>
                  {findingsResource.loading ? <Loading label="Loading container findings…" /> : null}
                  {findingsResource.error ? <ErrorNotice message={findingsResource.error} onRetry={findingsResource.reload} /> : null}
                  {remediationError ? <ErrorNotice message={remediationError} /> : null}
                  {findingsResource.data ? (
                    <Panel title="Container findings" subtitle={`${findingsResource.data.total} findings · scan ${shortSha(findingsResource.data.scan.id)}`}>
                      <Table
                        columns={["Finding", "Severity", "Package / target", "Version / fix", "Remediation", "Update status"]}
                        rows={findingsResource.data.findings.map((finding) => ({
                          key: finding.id,
                          cells: [
                            <div className="stack-cell"><strong className="mono">{finding.vulnerability_id}</strong><small>{finding.finding_type === "misconfiguration" ? finding.misconfiguration_type ?? "Misconfiguration" : finding.title ?? finding.finding_type}</small></div>,
                            <Severity value={finding.severity} />,
                            <div className="stack-cell"><strong>{finding.component_name ?? finding.target ?? "—"}</strong><small className="mono purl-text">{finding.component_purl ?? finding.package_type ?? "—"}</small></div>,
                            <div className="stack-cell"><small>{finding.installed_version ?? "Version unavailable"}</small><small>{finding.fixed_version ? `Fix ${finding.fixed_version}` : finding.resolution ?? "No fix listed"}</small></div>,
                            <Badge tone={finding.remediation_status}>{finding.remediation_status}</Badge>,
                            canRemediate ? <div className="remediation-controls">
                              <select aria-label={`Remediation state for ${finding.vulnerability_id}`} value={remediation[finding.id]?.status ?? finding.remediation_status} onChange={(event) => setRemediation({ ...remediation, [finding.id]: { status: event.target.value, justification: remediation[finding.id]?.justification ?? "" } })}>
                                <option value="OPEN">OPEN</option><option value="ACKNOWLEDGED">ACKNOWLEDGED</option><option value="RESOLVED">RESOLVED</option>
                              </select>
                              <input aria-label="Remediation justification" placeholder="Justification (8+ chars)" value={remediation[finding.id]?.justification ?? ""} onChange={(event) => setRemediation({ ...remediation, [finding.id]: { status: remediation[finding.id]?.status ?? finding.remediation_status, justification: event.target.value } })} />
                              <button className="button button-quiet button-small" disabled={savingFinding === finding.id} onClick={() => updateRemediation(finding)} type="button">{savingFinding === finding.id ? "Saving" : "Save"}</button>
                            </div> : "Admin/analyst only",
                          ],
                        }))}
                        emptyTitle="No findings in this image scan"
                        emptyDetail="The scan returned no container findings."
                      />
                      <Pagination total={findingsResource.data.total} offset={offset} limit={PAGE_SIZE} onChange={setOffset} />
                    </Panel>
                  ) : null}
                </>
              ) : null}
            </>
          ) : null}
        </>
      ) : null}
    </>
  );
}

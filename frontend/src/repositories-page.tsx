import { useMemo, useState } from "react";
import type { FormEvent } from "react";
import { api } from "./api";
import type { Role, ScanJob } from "./api";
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
  shortSha,
  Table,
  useLoad,
} from "./components";

const ADMIN_ROLES: Role[] = ["OWNER", "ADMIN"];

export function RepositoriesPage({
  token,
  tenantId,
  role,
  onOpenSbom,
  onOpenVulnerabilities,
}: {
  token: string;
  tenantId: string;
  role: Role;
  onOpenSbom: (scanId?: string) => void;
  onOpenVulnerabilities: (scanId?: string) => void;
}) {
  const canManage = ADMIN_ROLES.includes(role);
  const resource = useLoad(`${tenantId}:${token}`, async () => {
    const [repositories, jobs] = await Promise.all([
      api.repositories(token, tenantId),
      api.scanJobs(token, tenantId),
    ]);
    return { repositories, jobs };
  });
  const [selectedId, setSelectedId] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const [showCreate, setShowCreate] = useState(false);
  const [actionError, setActionError] = useState("");
  const [busy, setBusy] = useState(false);
  const [repositoryForm, setRepositoryForm] = useState({
    provider: "github",
    external_repository_id: "",
    full_name: "",
    clone_url: "",
    default_branch: "main",
    visibility: "private",
  });
  const [editForm, setEditForm] = useState({
    default_branch: "",
    visibility: "private",
  });
  const [scanForm, setScanForm] = useState({ commit_sha: "", branch: "" });

  const selected = resource.data?.repositories.find((repo) => repo.id === selectedId);
  const filtered = useMemo(
    () =>
      (resource.data?.repositories ?? []).filter((repo) =>
        `${repo.full_name} ${repo.provider} ${repo.default_branch}`
          .toLowerCase()
          .includes(search.toLowerCase()),
      ),
    [resource.data?.repositories, search],
  );
  const pageSize = 10;
  const currentPage = filtered.slice(offset, offset + pageSize);
  const repositoryJobs = (resource.data?.jobs ?? []).filter(
    (job) => job.repository_id === selectedId,
  );
  const selectedLatestJob = repositoryJobs[0];
  const dependencyResource = useLoad(
    `${tenantId}:${selectedId}:${token}`,
    () =>
      selectedId
        ? api.dependencyHistory(token, tenantId, selectedId, 10, 0)
        : Promise.resolve(null),
  );

  const handleCreate = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusy(true);
    setActionError("");
    try {
      const created = await api.createRepository(token, tenantId, repositoryForm);
      setSelectedId(created.id);
      setRepositoryForm({
        provider: "github",
        external_repository_id: "",
        full_name: "",
        clone_url: "",
        default_branch: "main",
        visibility: "private",
      });
      setShowCreate(false);
      resource.reload();
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Repository could not be registered.");
    } finally {
      setBusy(false);
    }
  };

  const handleUpdate = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!selected) return;
    setBusy(true);
    setActionError("");
    try {
      await api.updateRepository(token, tenantId, selected.id, editForm);
      resource.reload();
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Repository could not be updated.");
    } finally {
      setBusy(false);
    }
  };

  const handleRemove = async () => {
    if (!selected || !window.confirm(`Remove ${selected.full_name} from this tenant?`)) return;
    setBusy(true);
    setActionError("");
    try {
      await api.removeRepository(token, tenantId, selected.id);
      setSelectedId("");
      resource.reload();
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Repository association could not be removed.");
    } finally {
      setBusy(false);
    }
  };

  const handleScan = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!selected) return;
    setBusy(true);
    setActionError("");
    try {
      await api.createScanJob(token, tenantId, selected.id, scanForm);
      setScanForm({ ...scanForm, commit_sha: "" });
      resource.reload();
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Scan could not be queued.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeading
        eyebrow="Inventory"
        title="Repositories"
        description="Manage tenant repository associations, scan history, and dependency changes."
        action={canManage ? (
          <button className="button button-primary" onClick={() => setShowCreate(!showCreate)} type="button">
            <span className="button-icon">+</span> Register repository
          </button>
        ) : null}
      />
      {resource.loading ? <Loading label="Loading repositories…" /> : null}
      {resource.error ? <ErrorNotice message={resource.error} onRetry={resource.reload} /> : null}
      {actionError ? <ErrorNotice message={actionError} /> : null}

      {showCreate && canManage ? (
        <Panel title="Register a repository" subtitle="Associate a source repository with this tenant.">
          <form className="form-grid" onSubmit={handleCreate}>
            <Field label="Provider">
              <select value={repositoryForm.provider} onChange={(event) => setRepositoryForm({ ...repositoryForm, provider: event.target.value })}>
                <option value="github">GitHub</option><option value="gitlab">GitLab</option><option value="bitbucket">Bitbucket</option>
              </select>
            </Field>
            <Field label="External repository ID">
              <input required value={repositoryForm.external_repository_id} onChange={(event) => setRepositoryForm({ ...repositoryForm, external_repository_id: event.target.value })} />
            </Field>
            <Field label="Full name">
              <input required placeholder="organization/project" value={repositoryForm.full_name} onChange={(event) => setRepositoryForm({ ...repositoryForm, full_name: event.target.value })} />
            </Field>
            <Field label="HTTPS clone URL">
              <input required type="url" placeholder="https://github.com/org/project.git" value={repositoryForm.clone_url} onChange={(event) => setRepositoryForm({ ...repositoryForm, clone_url: event.target.value })} />
            </Field>
            <Field label="Default branch">
              <input required value={repositoryForm.default_branch} onChange={(event) => setRepositoryForm({ ...repositoryForm, default_branch: event.target.value })} />
            </Field>
            <Field label="Visibility">
              <select value={repositoryForm.visibility} onChange={(event) => setRepositoryForm({ ...repositoryForm, visibility: event.target.value })}>
                <option value="private">Private</option><option value="internal">Internal</option><option value="public">Public</option>
              </select>
            </Field>
            <div className="form-actions">
              <button className="button button-primary" disabled={busy} type="submit">{busy ? "Registering…" : "Register repository"}</button>
              <button className="button button-quiet" onClick={() => setShowCreate(false)} type="button">Cancel</button>
            </div>
          </form>
        </Panel>
      ) : null}

      {resource.data ? (
        <div className="content-grid repo-layout">
          <Panel
            title="Repository inventory"
            subtitle={`${resource.data.repositories.length} registered`}
            action={<input className="search-input" aria-label="Filter repositories" placeholder="Filter repositories" value={search} onChange={(event) => { setSearch(event.target.value); setOffset(0); }} />}
          >
            <Table
              columns={["Repository", "Provider", "Branch", "Visibility", "Latest scan"]}
              rows={currentPage.map((repo) => {
                const latest = resource.data?.jobs.find((job) => job.repository_id === repo.id);
                return {
                  key: repo.id,
                  cells: [
                    <button className={`table-link${selectedId === repo.id ? " selected" : ""}`} onClick={() => { setSelectedId(repo.id); setEditForm({ default_branch: repo.default_branch, visibility: repo.visibility }); setScanForm({ commit_sha: "", branch: repo.default_branch }); }} type="button">{repo.full_name}</button>,
                    <Badge>{repo.provider}</Badge>,
                    repo.default_branch,
                    repo.visibility,
                    latest ? <Badge tone={latest.state}>{latest.state}</Badge> : "No scans",
                  ],
                };
              })}
              emptyTitle="No repositories registered"
              emptyDetail={canManage ? "Register a repository to begin monitoring commits and dependencies." : "Ask a tenant administrator to associate a repository."}
            />
            <Pagination total={filtered.length} offset={offset} limit={pageSize} onChange={setOffset} />
          </Panel>

          <Panel
            title={selected?.full_name ?? "Repository details"}
            subtitle={selected ? `${selected.provider} · ${selected.visibility} · added ${formatDate(selected.created_at)}` : "Select a repository to inspect its scan history."}
            action={selected ? <Badge tone={selected.status}>{selected.status}</Badge> : null}
          >
            {!selected ? (
              <EmptyState title="Choose a repository" detail="Repository metadata, commits, and dependency changes will be shown here." compact />
            ) : (
              <div className="detail-stack">
                <div className="metadata-grid">
                  <div><small>Default branch</small><strong>{selected.default_branch}</strong></div>
                  <div><small>External ID</small><strong className="mono">{selected.external_repository_id}</strong></div>
                  <div className="metadata-wide"><small>Clone URL</small><strong className="mono url-text">{selected.clone_url}</strong></div>
                </div>
                {canManage ? (
                  <form className="inline-edit-form" onSubmit={handleUpdate}>
                    <Field label="Default branch"><input required value={editForm.default_branch} onChange={(event) => setEditForm({ ...editForm, default_branch: event.target.value })} /></Field>
                    <Field label="Visibility"><select value={editForm.visibility} onChange={(event) => setEditForm({ ...editForm, visibility: event.target.value })}><option value="private">Private</option><option value="internal">Internal</option><option value="public">Public</option></select></Field>
                    <div className="form-actions">
                      <button className="button button-secondary button-small" disabled={busy} type="submit">Save metadata</button>
                      <button className="button button-danger button-small" disabled={busy} onClick={handleRemove} type="button">Remove association</button>
                    </div>
                  </form>
                ) : null}
                {selectedLatestJob ? (
                  <div className="latest-scan-card">
                    <div><span className="eyebrow">Latest scan</span><strong className="mono">{shortSha(selectedLatestJob.commit_sha)}</strong><small>{selectedLatestJob.branch} · {formatDate(selectedLatestJob.created_at)}</small></div>
                    <Badge tone={selectedLatestJob.state}>{selectedLatestJob.state}</Badge>
                    <div className="inline-actions">
                      <button className="button button-quiet button-small" onClick={() => onOpenSbom(selectedLatestJob.id)} type="button">Explore SBOM</button>
                      <button className="button button-quiet button-small" onClick={() => onOpenVulnerabilities(selectedLatestJob.id)} type="button">Findings</button>
                    </div>
                  </div>
                ) : (
                  <EmptyState title="No scan history" detail="Submit a commit SHA to create a scan job." compact />
                )}
                {canManage || role === "SECURITY_ANALYST" || role === "DEVELOPER" ? (
                  <form className="scan-request-form" onSubmit={handleScan}>
                    <div><span className="eyebrow">Analyze commit</span><p>Queue an asynchronous scan for an immutable commit SHA.</p></div>
                    <Field label="Commit SHA"><input required pattern="[0-9a-fA-F]{40}" minLength={40} maxLength={40} placeholder="40-character commit SHA" value={scanForm.commit_sha} onChange={(event) => setScanForm({ ...scanForm, commit_sha: event.target.value })} /></Field>
                    <Field label="Branch"><input required value={scanForm.branch} onChange={(event) => setScanForm({ ...scanForm, branch: event.target.value })} /></Field>
                    <button className="button button-primary" disabled={busy} type="submit">{busy ? "Queueing…" : "Queue scan"}</button>
                  </form>
                ) : null}
                <div>
                  <div className="subsection-heading"><h3>Commit history</h3><span>{repositoryJobs.length} recent jobs</span></div>
                  <Table
                    columns={["Commit", "Branch", "Status", "Created"]}
                    rows={repositoryJobs.slice(0, 6).map((job: ScanJob) => ({
                      key: job.id,
                      cells: [<span className="mono">{shortSha(job.commit_sha)}</span>, job.branch, <Badge tone={job.state}>{job.state}</Badge>, formatDate(job.created_at)],
                    }))}
                    emptyTitle="No commits scanned"
                    emptyDetail="A scan job will appear after a commit is submitted."
                  />
                </div>
                <div>
                  <div className="subsection-heading"><h3>Dependency changes</h3><span>Latest comparison records</span></div>
                  {dependencyResource.loading ? <Loading label="Loading dependency history…" /> : null}
                  {dependencyResource.error ? <ErrorNotice message={dependencyResource.error} onRetry={dependencyResource.reload} /> : null}
                  {dependencyResource.data ? (
                    <Table
                      columns={["Change", "Dependency", "Version", "Classification"]}
                      rows={dependencyResource.data.changes.slice(0, 5).map((change) => ({
                        key: change.id,
                        cells: [change.change_kind.replaceAll("_", " "), change.component_name, `${change.old_version ?? "—"} → ${change.new_version ?? "—"}`, <Badge tone={change.classification}>{change.classification.replaceAll("_", " ")}</Badge>],
                      }))}
                      emptyTitle="No dependency changes recorded"
                      emptyDetail="Consecutive scans of the same branch are compared when SBOMs are available."
                    />
                  ) : null}
                </div>
              </div>
            )}
          </Panel>
        </div>
      ) : null}
    </>
  );
}

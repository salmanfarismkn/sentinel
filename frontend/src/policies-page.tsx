import { useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import { api } from "./api";
import type {
  Policy,
  PolicyDefinition,
  PolicyRule,
  PolicyVersion,
  Role,
  ScanJob,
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
  shortSha,
  Table,
  useLoad,
} from "./components";

const ADMIN_ROLES: Role[] = ["OWNER", "ADMIN"];
const POLICY_SAMPLE = `{
  "name": "your-policy-name",
  "rules": [
    {
      "id": "rule-id",
      "condition": {
        "field": "severity",
        "operator": "equals",
        "value": "CRITICAL"
      },
      "action": "BLOCK",
      "on_missing": "WARN"
    }
  ]
}`;

function isPolicyDefinition(value: unknown): value is PolicyDefinition {
  if (typeof value !== "object" || value === null || !("name" in value) || !("rules" in value)) {
    return false;
  }
  const definition = value as { name?: unknown; rules?: unknown };
  if (typeof definition.name !== "string" || !Array.isArray(definition.rules) || !definition.rules.length) {
    return false;
  }
  return definition.rules.every((item: unknown) => {
    if (typeof item !== "object" || item === null) return false;
    const rule = item as Partial<PolicyRule>;
    return (
      typeof rule.id === "string" &&
      typeof rule.condition === "object" &&
      rule.condition !== null &&
      typeof rule.condition.field === "string" &&
      typeof rule.condition.operator === "string" &&
      rule.action !== undefined &&
      rule.on_missing !== undefined
    );
  });
}

function parseDefinition(source: string): PolicyDefinition {
  let value: unknown;
  try {
    value = JSON.parse(source) as unknown;
  } catch {
    throw new Error("Policy definition is not valid JSON.");
  }
  if (!isPolicyDefinition(value)) {
    throw new Error("Policy definition must include a name and at least one valid rule.");
  }
  return value;
}

function dateInputTomorrow(): string {
  const date = new Date(Date.now() + 24 * 60 * 60 * 1000);
  date.setMinutes(date.getMinutes() - date.getTimezoneOffset());
  return date.toISOString().slice(0, 16);
}

export function PoliciesPage({
  token,
  tenantId,
  role,
}: {
  token: string;
  tenantId: string;
  role: Role;
}) {
  const canManage = ADMIN_ROLES.includes(role);
  const policiesResource = useLoad(`${tenantId}:${token}`, () => api.policies(token, tenantId));
  const repositoriesResource = useLoad(`${tenantId}:${token}:repositories`, () => api.repositories(token, tenantId));
  const jobsResource = useLoad(`${tenantId}:${token}:jobs`, () => api.scanJobs(token, tenantId));
  const [policyId, setPolicyId] = useState("");
  const [tab, setTab] = useState<"versions" | "exceptions" | "decisions">("versions");
  const [selectedVersion, setSelectedVersion] = useState(0);
  const [definitionText, setDefinitionText] = useState("");
  const [showCreate, setShowCreate] = useState(false);
  const [actionError, setActionError] = useState("");
  const [busy, setBusy] = useState(false);
  const [newException, setNewException] = useState({
    rule_id: "",
    repository_id: "",
    justification: "",
    expires_at: dateInputTomorrow(),
  });
  const [evaluationRepository, setEvaluationRepository] = useState("");
  const [evaluationScan, setEvaluationScan] = useState("");
  const [decisionOffset, setDecisionOffset] = useState(0);
  const [latestDecision, setLatestDecision] = useState<{
    decision: string;
    commit_sha: string;
    policy_version: number;
  } | null>(null);

  useEffect(() => {
    if (!policyId && !showCreate && policiesResource.data?.policies.length) {
      setPolicyId(policiesResource.data.policies[0].id);
    }
  }, [policyId, policiesResource.data, showCreate]);
  useEffect(() => {
    if (!evaluationRepository && repositoriesResource.data?.length) {
      setEvaluationRepository(repositoriesResource.data[0].id);
    }
  }, [evaluationRepository, repositoriesResource.data]);
  useEffect(() => {
    if (!evaluationScan && jobsResource.data) {
      const completed = jobsResource.data.find(
        (job) => job.state === "completed" && (!evaluationRepository || job.repository_id === evaluationRepository),
      );
      if (completed) setEvaluationScan(completed.id);
    }
  }, [evaluationRepository, evaluationScan, jobsResource.data]);

  const versionsResource = useLoad(
    `${tenantId}:${policyId}:${token}:versions`,
    () => policyId ? api.policyVersions(token, tenantId, policyId) : Promise.resolve([] as PolicyVersion[]),
  );
  const exceptionsResource = useLoad(
    `${tenantId}:${policyId}:${token}:exceptions`,
    () => policyId ? api.policyExceptions(token, tenantId, policyId) : Promise.resolve({ exceptions: [] }),
  );
  const decisionsResource = useLoad(
    `${tenantId}:${evaluationRepository}:${decisionOffset}:${token}:decisions`,
    () => evaluationRepository
      ? api.policyDecisions(token, tenantId, evaluationRepository, 25, decisionOffset)
      : Promise.resolve({ total: 0, limit: 25, offset: 0, decisions: [] }),
  );

  const selectedPolicy = policiesResource.data?.policies.find((policy) => policy.id === policyId);
  const activeVersion = versionsResource.data?.find((version) => version.version === selectedVersion)
    ?? versionsResource.data?.[0];
  const latestDefinition = useMemo(
    () => versionsResource.data?.find((version) => version.version === selectedPolicy?.latest_version)?.definition,
    [selectedPolicy?.latest_version, versionsResource.data],
  );
  const selectedRepositoryJobs = (jobsResource.data ?? []).filter(
    (job) => job.repository_id === evaluationRepository && job.state === "completed",
  );
  const activeRules = latestDefinition?.rules ?? [];

  useEffect(() => {
    if (activeVersion) {
      setSelectedVersion(activeVersion.version);
      setDefinitionText(JSON.stringify(activeVersion.definition, null, 2));
    }
  }, [activeVersion?.id]);

  const saveDefinition = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusy(true);
    setActionError("");
    try {
      const definition = parseDefinition(definitionText);
      if (policyId) {
        await api.createPolicyVersion(token, tenantId, policyId, definition);
      } else {
        const created = await api.createPolicy(token, tenantId, definition);
        setPolicyId(created.id);
      }
      setShowCreate(false);
      policiesResource.reload();
      if (policyId) versionsResource.reload();
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Policy could not be saved.");
    } finally {
      setBusy(false);
    }
  };

  const deactivate = async () => {
    if (!policyId || !window.confirm("Deactivate this policy? Its version and decision history will be preserved.")) return;
    setBusy(true);
    setActionError("");
    try {
      await api.deactivatePolicy(token, tenantId, policyId);
      policiesResource.reload();
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Policy could not be deactivated.");
    } finally {
      setBusy(false);
    }
  };

  const createException = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!policyId) return;
    setBusy(true);
    setActionError("");
    try {
      await api.createPolicyException(token, tenantId, policyId, {
        rule_id: newException.rule_id,
        ...(newException.repository_id ? { repository_id: newException.repository_id } : {}),
        justification: newException.justification,
        expires_at: new Date(newException.expires_at).toISOString(),
      });
      setNewException({ ...newException, justification: "" });
      exceptionsResource.reload();
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Exception could not be created.");
    } finally {
      setBusy(false);
    }
  };

  const revokeException = async (exceptionId: string) => {
    setBusy(true);
    setActionError("");
    try {
      await api.revokePolicyException(token, tenantId, exceptionId);
      exceptionsResource.reload();
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Exception could not be revoked.");
    } finally {
      setBusy(false);
    }
  };

  const evaluate = async () => {
    if (!policyId || !evaluationScan) return;
    setBusy(true);
    setActionError("");
    try {
      const result = await api.evaluatePolicy(token, tenantId, evaluationScan, policyId);
      setLatestDecision({
        decision: result.decision,
        commit_sha: result.commit_sha,
        policy_version: result.policy_version,
      });
      decisionsResource.reload();
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Policy evaluation failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeading
        eyebrow="Governance"
        title="Security policies"
        description="Define deterministic security rules, manage expiring exceptions, and review immutable decisions."
        action={canManage ? (
          <button className="button button-primary" onClick={() => { setShowCreate(!showCreate); setPolicyId(""); setDefinitionText(""); }} type="button">Create policy</button>
        ) : null}
      />
      {actionError ? <ErrorNotice message={actionError} /> : null}
      {policiesResource.loading ? <Loading label="Loading tenant policies…" /> : null}
      {policiesResource.error ? <ErrorNotice message={policiesResource.error} onRetry={policiesResource.reload} /> : null}
      {showCreate && canManage ? (
        <Panel title={policyId ? "Create a policy version" : "Create a policy"} subtitle="Policies use a constrained JSON rule schema; arbitrary code is not accepted.">
          <form onSubmit={saveDefinition}>
            <Field label="Policy definition JSON" hint="A valid definition requires a name and one or more rules. The backend validates every field and operator.">
              <textarea className="code-textarea" rows={17} spellCheck={false} placeholder={POLICY_SAMPLE} value={definitionText} onChange={(event) => setDefinitionText(event.target.value)} />
            </Field>
            <div className="form-actions">
              <button className="button button-primary" disabled={busy} type="submit">{busy ? "Saving…" : policyId ? "Publish new version" : "Create policy"}</button>
              <button className="button button-quiet" onClick={() => setShowCreate(false)} type="button">Cancel</button>
            </div>
          </form>
        </Panel>
      ) : null}
      {policiesResource.data ? (
        <div className="content-grid policy-layout">
          <Panel title="Policies" subtitle={`${policiesResource.data.policies.length} defined`}>
            <Table
              columns={["Policy", "Latest version", "State"]}
              rows={policiesResource.data.policies.map((policy: Policy) => ({
                key: policy.id,
                cells: [
                  <button className={`table-link${policyId === policy.id ? " selected" : ""}`} onClick={() => { setPolicyId(policy.id); setShowCreate(false); setSelectedVersion(policy.latest_version); }} type="button">{policy.name}</button>,
                  `v${policy.latest_version}`,
                  <Badge tone={policy.active ? "success" : "neutral"}>{policy.active ? "ACTIVE" : "INACTIVE"}</Badge>,
                ],
              }))}
              emptyTitle="No policies configured"
              emptyDetail={canManage ? "Create an organization policy to define deterministic security gates." : "A tenant administrator can create policies."}
            />
          </Panel>
          <Panel
            title={selectedPolicy?.name ?? "Policy workspace"}
            subtitle={selectedPolicy ? `Version ${selectedPolicy.latest_version} · created ${formatDate(selectedPolicy.created_at)}` : "Select or create a policy to view its versions and history."}
            action={selectedPolicy ? <Badge tone={selectedPolicy.active ? "success" : "neutral"}>{selectedPolicy.active ? "ACTIVE" : "INACTIVE"}</Badge> : null}
          >
            {!selectedPolicy ? (
              <EmptyState title="Choose a policy" detail="Policy versions, exceptions, and evaluation history will be shown here." compact />
            ) : (
              <div className="detail-stack">
                <div className="tab-switch policy-tabs">
                  <button className={tab === "versions" ? "active" : ""} onClick={() => setTab("versions")} type="button">Versions</button>
                  <button className={tab === "exceptions" ? "active" : ""} onClick={() => setTab("exceptions")} type="button">Exceptions</button>
                  <button className={tab === "decisions" ? "active" : ""} onClick={() => setTab("decisions")} type="button">Decision history</button>
                </div>
                {tab === "versions" ? (
                  <>
                    {versionsResource.loading ? <Loading label="Loading policy versions…" /> : null}
                    {versionsResource.error ? <ErrorNotice message={versionsResource.error} onRetry={versionsResource.reload} /> : null}
                    <Field label="Version">
                      <select value={activeVersion?.version ?? selectedPolicy.latest_version} onChange={(event) => setSelectedVersion(Number(event.target.value))}>
                        {(versionsResource.data ?? []).map((version) => <option key={version.id} value={version.version}>Version {version.version} · {formatDate(version.created_at)}</option>)}
                      </select>
                    </Field>
                    {activeVersion ? (
                      <div className="version-definition">
                        <div className="subsection-heading"><h3>Rules in version {activeVersion.version}</h3>{canManage && selectedPolicy.active ? <button className="button button-secondary button-small" onClick={() => { setDefinitionText(JSON.stringify(activeVersion.definition, null, 2)); setShowCreate(true); }} type="button">Edit as new version</button> : null}</div>
                        <Table
                          columns={["Rule ID", "Condition", "Action", "Missing evidence"]}
                          rows={activeVersion.definition.rules.map((rule) => ({
                            key: rule.id,
                            cells: [rule.id, `${rule.condition.field} ${rule.condition.operator} ${JSON.stringify(rule.condition.value)}`, <Badge tone={rule.action}>{rule.action}</Badge>, <Badge tone={rule.on_missing}>{rule.on_missing}</Badge>],
                          }))}
                        />
                      </div>
                    ) : null}
                    {canManage && selectedPolicy.active ? <button className="button button-danger button-small" disabled={busy} onClick={deactivate} type="button">Deactivate policy</button> : null}
                  </>
                ) : null}
                {tab === "exceptions" ? (
                  <>
                    {exceptionsResource.loading ? <Loading label="Loading policy exceptions…" /> : null}
                    {exceptionsResource.error ? <ErrorNotice message={exceptionsResource.error} onRetry={exceptionsResource.reload} /> : null}
                    {canManage && selectedPolicy.active ? (
                      <form className="form-grid exception-form" onSubmit={createException}>
                        <Field label="Rule">
                          <select required value={newException.rule_id} onChange={(event) => setNewException({ ...newException, rule_id: event.target.value })}>
                            <option value="">Select a rule</option>
                            {activeRules.map((rule) => <option key={rule.id} value={rule.id}>{rule.id}</option>)}
                          </select>
                        </Field>
                        <Field label="Repository scope" hint="Leave empty for a tenant-wide exception.">
                          <select value={newException.repository_id} onChange={(event) => setNewException({ ...newException, repository_id: event.target.value })}>
                            <option value="">All repositories</option>
                            {(repositoriesResource.data ?? []).map((repo) => <option key={repo.id} value={repo.id}>{repo.full_name}</option>)}
                          </select>
                        </Field>
                        <Field label="Expires at">
                          <input type="datetime-local" required value={newException.expires_at} onChange={(event) => setNewException({ ...newException, expires_at: event.target.value })} />
                        </Field>
                        <Field label="Justification">
                          <input required minLength={8} value={newException.justification} onChange={(event) => setNewException({ ...newException, justification: event.target.value })} />
                        </Field>
                        <div className="form-actions"><button className="button button-secondary" disabled={busy} type="submit">Add expiring exception</button></div>
                      </form>
                    ) : null}
                    <Table
                      columns={["Rule", "Scope", "Justification", "Expires", "State", "Action"]}
                      rows={(exceptionsResource.data?.exceptions ?? []).map((exception) => {
                        const expired = new Date(exception.expires_at).getTime() <= Date.now();
                        const state = exception.revoked_at ? "REVOKED" : expired ? "EXPIRED" : "ACTIVE";
                        return {
                          key: exception.id,
                          cells: [
                            exception.rule_id,
                            exception.repository_id ? (repositoriesResource.data?.find((repo) => repo.id === exception.repository_id)?.full_name ?? shortSha(exception.repository_id)) : "All repositories",
                            exception.justification,
                            formatDate(exception.expires_at),
                            <Badge tone={state}>{state}</Badge>,
                            canManage && state === "ACTIVE" ? <button className="button button-quiet button-small" disabled={busy} onClick={() => revokeException(exception.id)} type="button">Revoke</button> : "—",
                          ],
                        };
                      })}
                      emptyTitle="No exceptions"
                      emptyDetail="Time-limited exceptions are recorded here with justification and expiry."
                    />
                  </>
                ) : null}
                {tab === "decisions" ? (
                  <>
                    <div className="evaluation-toolbar">
                      <Field label="Repository">
                        <select value={evaluationRepository} onChange={(event) => { setEvaluationRepository(event.target.value); setEvaluationScan(""); setDecisionOffset(0); }}>
                          {(repositoriesResource.data ?? []).map((repo) => <option key={repo.id} value={repo.id}>{repo.full_name}</option>)}
                        </select>
                      </Field>
                      <Field label="Completed scan">
                        <select value={evaluationScan} onChange={(event) => setEvaluationScan(event.target.value)}>
                          <option value="">Select a scan</option>
                          {selectedRepositoryJobs.map((job: ScanJob) => <option key={job.id} value={job.id}>{shortSha(job.commit_sha)} · {job.branch}</option>)}
                        </select>
                      </Field>
                      <button className="button button-primary" disabled={busy || !evaluationScan || !selectedPolicy.active} onClick={evaluate} type="button">{busy ? "Evaluating…" : "Evaluate policy"}</button>
                    </div>
                    {latestDecision ? <div className="decision-banner"><span>Latest evaluation · {shortSha(latestDecision.commit_sha)} · v{latestDecision.policy_version}</span><Badge tone={latestDecision.decision}>{latestDecision.decision}</Badge></div> : null}
                    {decisionsResource.loading ? <Loading label="Loading decision history…" /> : null}
                    {decisionsResource.error ? <ErrorNotice message={decisionsResource.error} onRetry={decisionsResource.reload} /> : null}
                    {decisionsResource.data ? (
                      <>
                        <Table
                          columns={["Decision", "Commit", "Version", "Triggered rules", "Rejected evidence", "Evaluated"]}
                          rows={decisionsResource.data.decisions.filter((decision) => decision.policy_id === policyId).map((decision) => ({
                            key: decision.id,
                            cells: [
                              <Badge tone={decision.decision}>{decision.decision}</Badge>,
                              <span className="mono">{shortSha(decision.commit_sha)}</span>,
                              `v${decision.policy_version}`,
                              String(decision.triggered_rules.length),
                              String(decision.rejected_evidence.length),
                              formatDate(decision.evaluated_at),
                            ],
                          }))}
                          emptyTitle="No decisions for this policy"
                          emptyDetail="Evaluate a completed scan to create immutable decision history."
                        />
                        <Pagination total={decisionsResource.data.total} offset={decisionOffset} limit={25} onChange={setDecisionOffset} />
                      </>
                    ) : null}
                  </>
                ) : null}
              </div>
            )}
          </Panel>
        </div>
      ) : null}
    </>
  );
}

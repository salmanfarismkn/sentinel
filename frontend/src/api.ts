const API_ROOT = "/api/v1";

export type Role =
  | "OWNER"
  | "ADMIN"
  | "SECURITY_ANALYST"
  | "DEVELOPER"
  | "VIEWER";

export interface ApiError extends Error {
  status: number;
}

export interface User {
  id: string;
  email: string;
}

export interface Tenant {
  id: string;
  name: string;
  created_at: string;
}

export interface Membership {
  id: string;
  tenant_id: string;
  user_id: string;
  email: string;
  role: Role;
  created_at: string;
}

export interface Repository {
  id: string;
  tenant_id: string;
  provider: "github" | "gitlab" | "bitbucket";
  external_repository_id: string;
  full_name: string;
  clone_url: string;
  default_branch: string;
  visibility: "private" | "internal" | "public";
  status: "active" | "removed";
  created_at: string;
  updated_at: string;
}

export interface ScanStage {
  id: string;
  attempt_number: number;
  stage_name: string;
  state: string;
  started_at: string;
  completed_at: string | null;
  duration_ms: number | null;
  error_code: string | null;
}

export interface ScanJob {
  id: string;
  tenant_id: string;
  repository_id: string;
  commit_sha: string;
  branch: string;
  scan_profile: string;
  source_event: string;
  state: string;
  attempt_count: number;
  max_attempts: number;
  last_error_code: string | null;
  created_at: string;
  queued_at: string | null;
  started_at: string | null;
  next_attempt_at: string | null;
  completed_at: string | null;
  stages: ScanStage[];
}

export interface SbomMetadata {
  id: string;
  scan_job_id: string;
  repository_id: string;
  commit_sha: string;
  generated_at: string;
  format: string;
  sha256: string;
  artifact_size_bytes: number;
  component_count: number;
  dependency_count: number;
  tool_name: string;
  tool_version: string;
}

export interface SbomComponent {
  id: string;
  bom_ref: string | null;
  name: string;
  version: string | null;
  type: string;
  purl: string | null;
  supplier: string | null;
  licenses: string[];
  hashes: Array<Record<string, string>>;
}

export interface SbomDependency {
  source_ref: string;
  target_ref: string;
}

export interface Page {
  total: number;
  limit: number;
  offset: number;
}

export interface SbomComponentPage extends Page {
  sbom: SbomMetadata;
  components: SbomComponent[];
}

export interface SbomDependencyPage extends Page {
  sbom: SbomMetadata;
  dependencies: SbomDependency[];
}

export interface VulnerabilityRisk {
  score: number;
  band: string;
  model_version: string;
  original_cvss_severity: string | null;
  factors: Array<Record<string, unknown>>;
  missing_inputs: string[];
  vex_resolution: string;
  input_evidence: Record<string, unknown>;
  explanation: string;
  calculated_at: string;
}

export interface VulnerabilityIntelligence {
  provider: string;
  status: string;
  matched_ids: string[];
  evidence: Record<string, unknown>;
  source_url: string | null;
  catalog_version: string | null;
  source_updated_at: string | null;
  checked_at: string;
  stale: boolean;
}

export interface VulnerabilityFinding {
  id: string;
  component_id: string;
  vulnerability_id: string;
  source: string | null;
  component_purl: string;
  installed_version: string | null;
  affected_range: string | null;
  affected_ranges: string[];
  fixed_version: string | null;
  fixed_versions: string[];
  severity: string | null;
  severity_raw: string | null;
  cvss_score: number | null;
  cvss_vector: string | null;
  cvss_metadata: Array<Record<string, string | number | null>>;
  published_at: string | null;
  modified_at: string | null;
  references: string[];
  intelligence_conflicts: Array<Record<string, unknown>>;
  status: string;
  closed_in_scan_id: string | null;
  intelligence: VulnerabilityIntelligence[];
  risk: VulnerabilityRisk | null;
}

export interface VulnerabilityPage extends Page {
  scan: {
    id: string;
    scan_job_id: string;
    repository_id: string;
    sbom_id: string;
    state: string;
    tool_name: string;
    tool_version: string | null;
    raw_output_sha256: string | null;
    raw_output_size_bytes: number | null;
    last_error_code: string | null;
    started_at: string;
    completed_at: string | null;
    findings_total: number;
  };
  findings: VulnerabilityFinding[];
}

export interface SecretOccurrence {
  scan_job_id: string;
  commit_sha: string;
  file_path: string;
  line_number: number;
  redacted_evidence: string;
  detected_at: string;
}

export interface SecretFinding {
  id: string;
  repository_id: string;
  scan_profile: string;
  branch: string;
  finding_type: string;
  file_path: string;
  line_number: number;
  rule_id: string;
  redacted_evidence: string;
  fingerprint: string;
  status: "NEW" | "ACTIVE" | "RESOLVED";
  first_seen_at: string;
  last_seen_at: string;
  suppressed: boolean;
  suppressed_at: string | null;
  suppression_justification: string | null;
  occurrences: SecretOccurrence[];
}

export interface SecretPage extends Page {
  findings: SecretFinding[];
}

export interface ContainerImage {
  id: string;
  repository_id: string;
  reference: string;
  digest: string | null;
  registry_host: string;
  status: string;
  has_registry_credentials: boolean;
  created_at: string;
  updated_at: string;
}

export interface ContainerScan {
  id: string;
  image_id: string;
  repository_id: string;
  requested_digest: string | null;
  scanned_digest: string | null;
  state: string;
  attempt_count: number;
  max_attempts: number;
  tool_version: string | null;
  report_sha256: string | null;
  report_size_bytes: number | null;
  last_error_code: string | null;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  findings_total: number;
}

export interface ContainerFinding {
  id: string;
  container_scan_id: string;
  fingerprint: string;
  finding_type: string;
  vulnerability_id: string;
  source: string | null;
  component_name: string | null;
  component_purl: string | null;
  installed_version: string | null;
  fixed_version: string | null;
  package_type: string | null;
  package_class: string | null;
  target: string | null;
  severity: string | null;
  severity_raw: string | null;
  cvss_score: number | null;
  cvss_vector: string | null;
  cvss_metadata: Array<Record<string, string | number | null>>;
  published_at: string | null;
  modified_at: string | null;
  title: string | null;
  description: string | null;
  references: string[];
  misconfiguration_type: string | null;
  resolution: string | null;
  remediation_status: "OPEN" | "ACKNOWLEDGED" | "RESOLVED";
  updated_by_user_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface ContainerFindingPage extends Page {
  scan: ContainerScan;
  findings: ContainerFinding[];
}

export interface DependencyChange {
  id: string;
  comparison_id: string;
  branch: string;
  previous_commit_sha: string;
  current_commit_sha: string;
  scan_profile: string;
  recorded_at: string;
  change_kind: string;
  classification: string;
  component_identity: string;
  component_name: string;
  ecosystem: string | null;
  old_purl: string | null;
  new_purl: string | null;
  old_version: string | null;
  new_version: string | null;
  old_supplier: string | null;
  new_supplier: string | null;
  old_hashes: Array<Record<string, string>> | null;
  new_hashes: Array<Record<string, string>> | null;
  old_direct: boolean | null;
  new_direct: boolean | null;
  relationship_source: string | null;
  relationship_target: string | null;
  anomaly_indicators: Array<Record<string, string>>;
}

export interface DependencyHistory {
  repository_id: string;
  total: number;
  comparison_total: number;
  limit: number;
  offset: number;
  comparisons: Array<{
    id: string;
    branch: string;
    scan_profile: string;
    previous_commit_sha: string;
    current_commit_sha: string;
    recorded_at: string;
    change_count: number;
  }>;
  changes: DependencyChange[];
}

export interface PolicyRule {
  id: string;
  condition: {
    field: string;
    operator: string;
    value: string | number | boolean | Array<string | number | boolean>;
  };
  action: "PASS" | "WARN" | "BLOCK";
  on_missing: "PASS" | "WARN" | "BLOCK";
}

export interface PolicyDefinition {
  name: string;
  rules: PolicyRule[];
}

export interface Policy {
  id: string;
  tenant_id: string;
  name: string;
  latest_version: number;
  active: boolean;
  created_at: string;
  updated_at: string;
}

export interface PolicyVersion {
  id: string;
  policy_id: string;
  version: number;
  definition: PolicyDefinition;
  created_by_user_id: string | null;
  created_at: string;
}

export interface PolicyException {
  id: string;
  policy_id: string;
  rule_id: string;
  repository_id: string | null;
  finding_id: string | null;
  justification: string;
  expires_at: string;
  revoked_at: string | null;
  created_by_user_id: string | null;
  created_at: string;
}

export interface PolicyDecision {
  id: string;
  tenant_id: string;
  repository_id: string;
  scan_id: string;
  container_scan_id: string | null;
  commit_sha: string;
  policy_id: string;
  policy_version: number;
  decision: "PASS" | "WARN" | "BLOCK";
  triggered_rules: Array<Record<string, unknown>>;
  rejected_evidence: Array<Record<string, unknown>>;
  relevant_findings: Array<Record<string, unknown>>;
  evaluated_at: string;
}

export interface PolicyDecisionPage extends Page {
  decisions: PolicyDecision[];
}

export interface AuditEvent {
  id: string;
  tenant_id: string | null;
  actor_user_id: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  event_metadata: Record<string, unknown>;
  created_at: string;
}

async function request<T>(
  path: string,
  token: string | null,
  init: RequestInit = {},
): Promise<T> {
  const headers = new Headers(init.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const response = await fetch(`${API_ROOT}${path}`, { ...init, headers });
  if (response.status === 401 && token) {
    window.dispatchEvent(new Event("sentinel:unauthorized"));
  }
  if (response.status === 204) return undefined as T;

  const contentType = response.headers.get("content-type") ?? "";
  const body: unknown = contentType.includes("application/json")
    ? await response.json()
    : await response.text();
  if (!response.ok) {
    const detail =
      typeof body === "object" &&
      body !== null &&
      "detail" in body &&
      typeof body.detail === "string"
        ? body.detail
        : response.status >= 500
          ? "The service could not complete this request."
          : `Request failed (${response.status}).`;
    const error = new Error(detail) as ApiError;
    error.status = response.status;
    throw error;
  }
  return body as T;
}

function query(values: Record<string, string | number | undefined>): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(values)) {
    if (value !== undefined) params.set(key, String(value));
  }
  const encoded = params.toString();
  return encoded ? `?${encoded}` : "";
}

const json = (method: string, value?: unknown): RequestInit => ({
  method,
  ...(value === undefined ? {} : { body: JSON.stringify(value) }),
});

export const api = {
  register: (email: string, password: string) =>
    request<User>("/auth/register", null, json("POST", { email, password })),
  login: (email: string, password: string) =>
    request<{ access_token: string; token_type: string; expires_in: number }>(
      "/auth/token",
      null,
      json("POST", { email, password }),
    ),
  me: (token: string) => request<User>("/auth/me", token),
  tenants: (token: string) => request<Tenant[]>("/tenants", token),
  createTenant: (token: string, name: string) =>
    request<Tenant>("/tenants", token, json("POST", { name })),
  membership: (token: string, tenantId: string) =>
    request<Membership>(`/tenants/${tenantId}/memberships/me`, token),
  repositories: (token: string, tenantId: string) =>
    request<Repository[]>(`/tenants/${tenantId}/repositories`, token),
  createRepository: (token: string, tenantId: string, body: unknown) =>
    request<Repository>(`/tenants/${tenantId}/repositories`, token, json("POST", body)),
  updateRepository: (token: string, tenantId: string, id: string, body: unknown) =>
    request<Repository>(
      `/tenants/${tenantId}/repositories/${id}`,
      token,
      json("PATCH", body),
    ),
  removeRepository: (token: string, tenantId: string, id: string) =>
    request<void>(`/tenants/${tenantId}/repositories/${id}`, token, json("DELETE")),
  scanJobs: (token: string, tenantId: string, limit = 100) =>
    request<ScanJob[]>(`/tenants/${tenantId}/scan-jobs${query({ limit })}`, token),
  createScanJob: (token: string, tenantId: string, repositoryId: string, body: unknown) =>
    request<ScanJob>(
      `/tenants/${tenantId}/repositories/${repositoryId}/scan-jobs`,
      token,
      json("POST", body),
    ),
  sbomComponents: (token: string, tenantId: string, scanId: string, limit: number, offset: number) =>
    request<SbomComponentPage>(
      `/tenants/${tenantId}/scan-jobs/${scanId}/sbom/components${query({ limit, offset })}`,
      token,
    ),
  sbomDependencies: (
    token: string,
    tenantId: string,
    scanId: string,
    limit: number,
    offset: number,
  ) =>
    request<SbomDependencyPage>(
      `/tenants/${tenantId}/scan-jobs/${scanId}/sbom/dependencies${query({ limit, offset })}`,
      token,
    ),
  downloadSbom: async (token: string, tenantId: string, scanId: string) => {
    const response = await fetch(`${API_ROOT}/tenants/${tenantId}/scan-jobs/${scanId}/sbom`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (response.status === 401) window.dispatchEvent(new Event("sentinel:unauthorized"));
    if (!response.ok) throw new Error("SBOM download is unavailable.");
    return response.blob();
  },
  vulnerabilities: (
    token: string,
    tenantId: string,
    scanId: string,
    limit: number,
    offset: number,
  ) =>
    request<VulnerabilityPage>(
      `/tenants/${tenantId}/scan-jobs/${scanId}/vulnerabilities${query({ limit, offset })}`,
      token,
    ),
  secretHistory: (
    token: string,
    tenantId: string,
    repositoryId: string,
    limit: number,
    offset: number,
    findingStatus?: string,
  ) =>
    request<SecretPage>(
      `/tenants/${tenantId}/repositories/${repositoryId}/secret-history${query({
        limit,
        offset,
        finding_status: findingStatus,
      })}`,
      token,
    ),
  suppressSecret: (
    token: string,
    tenantId: string,
    findingId: string,
    justification: string,
  ) =>
    request<SecretFinding>(
      `/tenants/${tenantId}/secret-findings/${findingId}/suppress`,
      token,
      json("POST", { justification }),
    ),
  dependencyHistory: (
    token: string,
    tenantId: string,
    repositoryId: string,
    limit: number,
    offset: number,
  ) =>
    request<DependencyHistory>(
      `/tenants/${tenantId}/repositories/${repositoryId}/dependency-history${query({
        limit,
        offset,
      })}`,
      token,
    ),
  containerImages: (token: string, tenantId: string, repositoryId: string) =>
    request<ContainerImage[]>(
      `/tenants/${tenantId}/repositories/${repositoryId}/container-images`,
      token,
    ),
  createContainerImage: (token: string, tenantId: string, repositoryId: string, body: unknown) =>
    request<ContainerImage>(
      `/tenants/${tenantId}/repositories/${repositoryId}/container-images`,
      token,
      json("POST", body),
    ),
  containerScan: (token: string, tenantId: string, imageId: string) =>
    request<ContainerScan>(`/tenants/${tenantId}/container-images/${imageId}/scans`, token, json("POST")),
  containerScans: (
    token: string,
    tenantId: string,
    imageId: string,
    limit: number,
    offset: number,
  ) =>
    request<{ total: number; limit: number; offset: number; scans: ContainerScan[] }>(
      `/tenants/${tenantId}/container-images/${imageId}/scans${query({ limit, offset })}`,
      token,
    ),
  containerFindings: (
    token: string,
    tenantId: string,
    scanId: string,
    limit: number,
    offset: number,
  ) =>
    request<ContainerFindingPage>(
      `/tenants/${tenantId}/container-scans/${scanId}/findings${query({ limit, offset })}`,
      token,
    ),
  updateContainerRemediation: (
    token: string,
    tenantId: string,
    findingId: string,
    body: { status: string; justification: string },
  ) =>
    request<ContainerFinding>(
      `/tenants/${tenantId}/container-findings/${findingId}/remediation`,
      token,
      json("PATCH", body),
    ),
  policies: (token: string, tenantId: string) =>
    request<{ policies: Policy[] }>(`/tenants/${tenantId}/policies`, token),
  createPolicy: (token: string, tenantId: string, definition: PolicyDefinition) =>
    request<Policy>(`/tenants/${tenantId}/policies`, token, json("POST", definition)),
  createPolicyVersion: (
    token: string,
    tenantId: string,
    policyId: string,
    definition: PolicyDefinition,
  ) =>
    request<PolicyVersion>(
      `/tenants/${tenantId}/policies/${policyId}`,
      token,
      json("PUT", definition),
    ),
  deactivatePolicy: (token: string, tenantId: string, policyId: string) =>
    request<void>(`/tenants/${tenantId}/policies/${policyId}`, token, json("DELETE")),
  policyVersions: (token: string, tenantId: string, policyId: string) =>
    request<PolicyVersion[]>(`/tenants/${tenantId}/policies/${policyId}/versions`, token),
  policyExceptions: (token: string, tenantId: string, policyId: string) =>
    request<{ exceptions: PolicyException[] }>(
      `/tenants/${tenantId}/policies/${policyId}/exceptions`,
      token,
    ),
  createPolicyException: (
    token: string,
    tenantId: string,
    policyId: string,
    body: unknown,
  ) =>
    request<PolicyException>(
      `/tenants/${tenantId}/policies/${policyId}/exceptions`,
      token,
      json("POST", body),
    ),
  revokePolicyException: (token: string, tenantId: string, exceptionId: string) =>
    request<PolicyException>(
      `/tenants/${tenantId}/policy-exceptions/${exceptionId}/revoke`,
      token,
      json("POST"),
    ),
  evaluatePolicy: (token: string, tenantId: string, scanId: string, policyId: string) =>
    request<PolicyDecision>(
      `/tenants/${tenantId}/scan-jobs/${scanId}/policy-decisions`,
      token,
      json("POST", { policy_id: policyId }),
    ),
  policyDecisions: (
    token: string,
    tenantId: string,
    repositoryId: string,
    limit: number,
    offset: number,
  ) =>
    request<PolicyDecisionPage>(
      `/tenants/${tenantId}/repositories/${repositoryId}/policy-decisions${query({
        limit,
        offset,
      })}`,
      token,
    ),
  auditEvents: (token: string, tenantId: string, limit: number, offset: number) =>
    request<AuditEvent[]>(
      `/tenants/${tenantId}/audit-events${query({ limit, offset })}`,
      token,
    ),
};

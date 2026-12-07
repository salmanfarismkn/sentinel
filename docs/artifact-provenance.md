# Application artifact provenance

Sentinel application-level artifact verification is distinct from Cosign
signatures and GitHub attestations on Sentinel's own release container images.
This feature verifies the CycloneDX SBOM artifact associated with a completed
tenant scan job.

## Trust and verification flow

1. A tenant owner or administrator requests verification for a completed scan
   job and names a workflow identity.
2. Sentinel resolves the scan job, tenant-owned GitHub repository, exact commit
   SHA, stored SBOM row, and artifact path from PostgreSQL. These values are
   not accepted from the request.
3. Sentinel recomputes the artifact's SHA-256 and compares it with the
   immutable SBOM digest.
4. The pinned GitHub CLI `gh attestation verify` retrieves the GitHub
   attestation and cryptographically checks the Sigstore signature and
   attestation. Sentinel requires the repository, exact allowlisted signer
   workflow, SLSA provenance v1 predicate, source commit, and artifact subject
   digest to match.
5. Sentinel appends a verification result. Failed or malformed evidence is
   persisted as `REJECTED`; verifier timeout or absence is `ERROR`. Raw CLI
   output, credentials, and internal errors are never returned.
6. `collect_scan_facts` reads only the latest persisted verification for the
   same tenant, repository, scan, commit, and SBOM digest. It also requires the
   signer still be present in the operator allowlist. No API accepts a
   frontend-provided `provenance_verified` boolean.

The SLSA predicate body is retained as evidence, but is not by itself treated
as trusted identity: workflow-supplied predicate values can be user-controlled.
Signer identity and source commit restrictions are enforced by the verified
certificate through GitHub CLI flags. A `VERIFIED` result means the trusted
verifier accepted the artifact, signer, source repository/commit, and
predicate; it is not a general guarantee that the build workflow itself is
free from compromise.

## Configure trusted identities

Pin the accepted workflow identities in the API environment, for example:

```dotenv
SENTINEL_PROVENANCE_TRUSTED_WORKFLOWS=["acme/service/.github/workflows/release.yml"]
```

The Sentinel release workflow also generates a source-tree CycloneDX SBOM and
attests that exact file with GitHub build provenance. For Sentinel's own
source SBOM, the allowlist entry is:

```dotenv
SENTINEL_PROVENANCE_TRUSTED_WORKFLOWS=["salmanfarismkn/sentinel/.github/workflows/release-artifacts.yml"]
```

The source SBOM is included in the `release-sboms` workflow artifact. To
verify it through a Sentinel scan job, submit those exact bytes using the
repository-scoped CI `scan:submit` credential and matching immutable commit,
then request provenance verification for the resulting scan job. Do not
regenerate the SBOM before submission: its bytes and SHA-256 must remain
identical to the attested subject. The release workflow must complete
successfully before the attestation is available.

For a non-release verification exercise, the
`sentinel-provenance-self-test.yml` workflow runs only on pushes to
`provenance-test/**` branches. It generates and attests a source SBOM without
building or publishing images. Configure the exact workflow identity
`salmanfarismkn/sentinel/.github/workflows/sentinel-provenance-self-test.yml`
in the test Sentinel instance's allowlist only; do not broaden a production
allowlist for this test.

Configure `SENTINEL_GITHUB_ATTESTATION_TOKEN` as a deployment secret with the
minimum GitHub permissions needed to read the repository and attestations.
The verifier subprocess uses this token or a deliberately provisioned GitHub
CLI configuration; it does not inherit arbitrary environment variables.
Public repositories also need an authenticated GitHub CLI context. Never
commit the token to `.env.example`, a Docker image, or workflow logs.
For production Compose, inject the token through the deployment environment;
the production configuration passes it only to the API and excludes it from
migration, dispatcher, and worker containers. Do not add it to the shared
`.env.production` file.

The API image installs GitHub CLI 2.97.0 from the upstream release archive and
verifies its architecture-specific SHA-256 during the image build. The verifier
timeout is controlled by `SENTINEL_GITHUB_ATTESTATION_TIMEOUT_SECONDS`
(default 120 seconds).

## API

All endpoints are tenant-scoped:

```text
POST /api/v1/tenants/{tenant_id}/scan-jobs/{scan_job_id}/provenance/verify
GET  /api/v1/tenants/{tenant_id}/scan-jobs/{scan_job_id}/provenance?limit=50&offset=0
```

The POST body contains only the requested signer identity:

```json
{
  "workflow_identity": "acme/service/.github/workflows/release.yml"
}
```

The identity must exactly match the operator allowlist. The repository and
commit are derived from the registered GitHub repository and immutable scan
job. The response includes a durable attempt ID, artifact digest, expected
identity, result status, safe error code, verifier version, and verified
evidence. Reads are available to tenant members; verification is restricted to
owners and admins. Attempts are append-only and listed newest first.

An attestation must cover the exact SBOM bytes Sentinel stored. If CI generates
and attests an SBOM, submit those same bytes to Sentinel; a separately
regenerated SBOM has a different digest and cannot reuse that attestation.
Missing attestations, wrong repository/workflow/commit, mismatched digest,
invalid signatures, and malformed provenance all fail closed. Policy
evaluation treats missing or rejected evidence according to each rule's
`on_missing` action.

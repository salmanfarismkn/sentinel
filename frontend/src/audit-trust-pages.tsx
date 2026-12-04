import { useMemo, useState } from "react";
import { api } from "./api";
import {
  Badge,
  ErrorNotice,
  formatDate,
  Icon,
  Loading,
  PageHeading,
  Panel,
  Table,
  useLoad,
} from "./components";

const PAGE_SIZE = 50;

export function AuditPage({
  token,
  tenantId,
}: {
  token: string;
  tenantId: string;
}) {
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState("");
  const resource = useLoad(
    `${tenantId}:${offset}:${token}`,
    () => api.auditEvents(token, tenantId, PAGE_SIZE, offset),
  );
  const visibleEvents = useMemo(
    () =>
      (resource.data ?? []).filter((event) =>
        `${event.action} ${event.resource_type} ${event.resource_id ?? ""} ${JSON.stringify(event.event_metadata)}`
          .toLowerCase()
          .includes(search.toLowerCase()),
      ),
    [resource.data, search],
  );

  return (
    <>
      <PageHeading eyebrow="Governance & accountability" title="Audit logs" description="Review recorded tenant activity, actors, targets, outcomes, and timestamps." />
      {resource.loading ? <Loading label="Loading audit events…" /> : null}
      {resource.error ? <ErrorNotice message={resource.error} onRetry={resource.reload} /> : null}
      {resource.data ? (
        <Panel
          title="Organization activity"
          subtitle={`Showing ${resource.data.length} events in this page. The audit API exposes offset pagination without a total count.`}
          action={<input className="search-input" placeholder="Filter loaded events" value={search} onChange={(event) => setSearch(event.target.value)} />}
        >
          <Table
            columns={["Actor", "Action", "Target", "Outcome", "Timestamp"]}
            rows={visibleEvents.map((event) => {
              const decision = event.event_metadata.decision;
              return {
                key: event.id,
                cells: [
                  <span className="mono">{event.actor_user_id ?? "System"}</span>,
                  <strong>{event.action.replaceAll(".", " ")}</strong>,
                  <div className="stack-cell"><span>{event.resource_type}</span><small className="mono">{event.resource_id ?? "—"}</small></div>,
                  typeof decision === "string" ? <Badge tone={decision}>{decision}</Badge> : "Recorded",
                  formatDate(event.created_at),
                ],
              };
            })}
            emptyTitle="No audit events found"
            emptyDetail={search ? "No events on this page match the filter." : "Activity will be recorded here as users and workers make changes."}
          />
          <div className="pagination">
            <span>Page starts at event {resource.data.length ? offset + 1 : 0}</span>
            <div>
              <button className="button button-quiet button-small" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))} type="button">Previous</button>
              <button className="button button-quiet button-small" disabled={resource.data.length < PAGE_SIZE} onClick={() => setOffset(offset + PAGE_SIZE)} type="button">Next</button>
            </div>
          </div>
        </Panel>
      ) : null}
    </>
  );
}

export function ArtifactTrustPage() {
  return (
    <>
      <PageHeading
        eyebrow="Artifact trust"
        title="Signatures & provenance"
        description="Verification evidence for signed artifacts and build provenance."
      />
      <Panel title="Verification capability" subtitle="No trust result is inferred from missing evidence.">
        <div className="unavailable-state">
          <div className="unavailable-icon"><Icon name="trust" size={28} /></div>
          <div>
            <Badge tone="warn">Not available from backend</Badge>
            <h3>Artifact verification is not yet exposed by Sentinel APIs</h3>
            <p>
              This deployment does not provide signature verification or GitHub attestation endpoints.
              Expected identity, signature status, and provenance evidence cannot be displayed until
              verification is implemented and persisted by the backend.
            </p>
            <p className="muted">
              Policy rules may require provenance evidence, but an unevaluated requirement is not proof
              that an artifact is verified.
            </p>
          </div>
        </div>
        <div className="trust-capability-list">
          <div><span>Signature verification</span><Badge tone="neutral">Not implemented</Badge></div>
          <div><span>GitHub attestation verification</span><Badge tone="neutral">Not implemented</Badge></div>
          <div><span>Expected signer identity</span><Badge tone="neutral">No API evidence</Badge></div>
          <div><span>Build provenance evidence</span><Badge tone="neutral">No API evidence</Badge></div>
        </div>
      </Panel>
    </>
  );
}

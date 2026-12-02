import { useEffect, useState } from "react";

type ReadinessResponse = {
  status: "ok" | "not_ready";
  dependencies?: Record<string, "ok" | "unavailable">;
};

export default function App() {
  const [readiness, setReadiness] = useState<ReadinessResponse | null>(null);

  useEffect(() => {
    let active = true;

    fetch("/health/ready")
      .then(async (response) => {
        const body = (await response.json()) as ReadinessResponse;
        if (active) setReadiness(body);
      })
      .catch(() => {
        if (active) setReadiness({ status: "not_ready" });
      });

    return () => {
      active = false;
    };
  }, []);

  const ready = readiness?.status === "ok";

  return (
    <main className="shell">
      <header className="topbar">
        <div className="brand-mark" aria-hidden="true">S</div>
        <span className="brand-name">Sentinel</span>
        <span className="phase-label">Platform foundation</span>
      </header>
      <section className="welcome">
        <p className="eyebrow">Software supply-chain security</p>
        <h1>Security posture,<br />with context.</h1>
        <p className="description">
          Sentinel’s development foundation is running. Scanning capabilities
          will be added in later phases.
        </p>
        <div className={`status ${ready ? "status-ready" : "status-waiting"}`}>
          <span className="status-dot" />
          {readiness === null
            ? "Checking platform services…"
            : ready
              ? "API, PostgreSQL and Redis are ready"
              : "Platform services are not ready"}
        </div>
        {readiness?.dependencies && (
          <ul className="dependencies">
            {Object.entries(readiness.dependencies).map(([name, state]) => (
              <li key={name}>
                <span>{name}</span>
                <span className={state === "ok" ? "dependency-ok" : "dependency-down"}>
                  {state}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
      <footer>Sentinel · Phase 0</footer>
    </main>
  );
}

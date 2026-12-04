import { useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import { api } from "./api";
import type { Membership, Role, Tenant, User } from "./api";
import {
  Badge,
  ErrorNotice,
  Field,
  Icon,
  Loading,
} from "./components";
import { AuditPage, ArtifactTrustPage } from "./audit-trust-pages";
import { ContainersPage } from "./containers-page";
import { OverviewPage } from "./overview";
import { PoliciesPage } from "./policies-page";
import { RepositoriesPage } from "./repositories-page";
import {
  SbomExplorerPage,
  SecretsPage,
  VulnerabilitiesPage,
} from "./security-data-pages";

type Screen =
  | "overview"
  | "repositories"
  | "sbom"
  | "vulnerabilities"
  | "secrets"
  | "containers"
  | "policies"
  | "trust"
  | "audit";

const SESSION_TOKEN_KEY = "sentinel_access_token";
const SESSION_EXPIRY_KEY = "sentinel_access_expires_at";
const TENANT_KEY = "sentinel_tenant_id";
const SECRET_ROLES: Role[] = ["OWNER", "ADMIN", "SECURITY_ANALYST"];
const AUDIT_ROLES: Role[] = ["OWNER", "ADMIN", "SECURITY_ANALYST"];

const NAV_ITEMS: Array<{ id: Screen; label: string; icon: string; group: string }> = [
  { id: "overview", label: "Overview", icon: "overview", group: "Workspace" },
  { id: "repositories", label: "Repositories", icon: "repos", group: "Workspace" },
  { id: "sbom", label: "SBOM explorer", icon: "boxes", group: "Security" },
  { id: "vulnerabilities", label: "Vulnerabilities", icon: "alert", group: "Security" },
  { id: "secrets", label: "Secret detection", icon: "key", group: "Security" },
  { id: "containers", label: "Container security", icon: "container", group: "Security" },
  { id: "policies", label: "Policy management", icon: "policy", group: "Governance" },
  { id: "trust", label: "Artifact trust", icon: "trust", group: "Governance" },
  { id: "audit", label: "Audit logs", icon: "audit", group: "Governance" },
];

function clearSession() {
  sessionStorage.removeItem(SESSION_TOKEN_KEY);
  sessionStorage.removeItem(SESSION_EXPIRY_KEY);
  sessionStorage.removeItem(TENANT_KEY);
}

function LoginScreen({
  onAuthenticated,
}: {
  onAuthenticated: (token: string, expiresIn: number) => void;
}) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      if (mode === "register") await api.register(email, password);
      const session = await api.login(email, password);
      setPassword("");
      onAuthenticated(session.access_token, session.expires_in);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Authentication failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="auth-page">
      <div className="auth-backdrop" />
      <section className="auth-card">
        <div className="auth-brand"><span className="brand-symbol">S</span><strong>Sentinel</strong></div>
        <div className="eyebrow">Software supply-chain security</div>
        <h1>{mode === "login" ? "Welcome back" : "Create your account"}</h1>
        <p className="auth-copy">
          {mode === "login"
            ? "Sign in to review your organization’s security posture."
            : "Register a user account to get started with Sentinel."}
        </p>
        {error ? <ErrorNotice message={error} /> : null}
        <form className="auth-form" onSubmit={submit}>
          <Field label="Work email">
            <input autoComplete="email" autoFocus required type="email" value={email} onChange={(event) => setEmail(event.target.value)} />
          </Field>
          <Field label="Password">
            <input autoComplete={mode === "login" ? "current-password" : "new-password"} required minLength={12} type="password" value={password} onChange={(event) => setPassword(event.target.value)} />
          </Field>
          <button className="button button-primary auth-submit" disabled={busy} type="submit">
            {busy ? "Please wait…" : mode === "login" ? "Sign in" : "Register and continue"}
          </button>
        </form>
        <div className="auth-switch">
          {mode === "login" ? "New to Sentinel?" : "Already have an account?"}
          <button className="text-button" onClick={() => { setError(""); setMode(mode === "login" ? "register" : "login"); }} type="button">
            {mode === "login" ? "Create account" : "Sign in"}
          </button>
        </div>
        <small className="auth-security-note">Sessions are short-lived access tokens stored for this browser tab only.</small>
      </section>
    </main>
  );
}

function TenantSetup({
  token,
  onCreated,
}: {
  token: string;
  onCreated: (tenant: Tenant) => void;
}) {
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      const tenant = await api.createTenant(token, name);
      onCreated(tenant);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Organization could not be created.");
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="setup-wrap">
      <section className="setup-card">
        <span className="setup-icon"><Icon name="policy" size={26} /></span>
        <div className="eyebrow">Workspace setup</div>
        <h1>Create your organization</h1>
        <p>Your new organization will be created under your account, with you as its owner.</p>
        {error ? <ErrorNotice message={error} /> : null}
        <form onSubmit={submit}>
          <Field label="Organization name"><input autoFocus required maxLength={120} value={name} onChange={(event) => setName(event.target.value)} placeholder="Acme Security" /></Field>
          <button className="button button-primary" disabled={busy} type="submit">{busy ? "Creating…" : "Create organization"}</button>
        </form>
      </section>
    </div>
  );
}

export default function App() {
  const [token, setToken] = useState<string | null>(() => sessionStorage.getItem(SESSION_TOKEN_KEY));
  const [user, setUser] = useState<User | null>(null);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [tenantId, setTenantId] = useState(() => sessionStorage.getItem(TENANT_KEY) ?? "");
  const [membership, setMembership] = useState<Membership | null>(null);
  const [screen, setScreen] = useState<Screen>("overview");
  const [selectedScanId, setSelectedScanId] = useState("");
  const [bootLoading, setBootLoading] = useState(Boolean(token));
  const [membershipLoading, setMembershipLoading] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [tenantMenuOpen, setTenantMenuOpen] = useState(false);
  const [navigationOpen, setNavigationOpen] = useState(false);
  const [sessionAttempt, setSessionAttempt] = useState(0);
  const [membershipAttempt, setMembershipAttempt] = useState(0);

  const role = membership?.role;
  const activeTenant = tenants.find((tenant) => tenant.id === tenantId);
  const availableItems = useMemo(
    () =>
      NAV_ITEMS.filter((item) => {
        if (item.id === "secrets") return role ? SECRET_ROLES.includes(role) : false;
        if (item.id === "audit") return role ? AUDIT_ROLES.includes(role) : false;
        return true;
      }),
    [role],
  );

  const endSession = () => {
    clearSession();
    setToken(null);
    setUser(null);
    setTenants([]);
    setTenantId("");
    setMembership(null);
    setScreen("overview");
    setLoadError("");
  };

  const startSession = (newToken: string, expiresIn: number) => {
    const expiresAt = Date.now() + expiresIn * 1000;
    sessionStorage.setItem(SESSION_TOKEN_KEY, newToken);
    sessionStorage.setItem(SESSION_EXPIRY_KEY, String(expiresAt));
    setToken(newToken);
    setTenantId(sessionStorage.getItem(TENANT_KEY) ?? "");
    setBootLoading(true);
    setLoadError("");
  };

  useEffect(() => {
    const onUnauthorized = () => endSession();
    window.addEventListener("sentinel:unauthorized", onUnauthorized);
    return () => window.removeEventListener("sentinel:unauthorized", onUnauthorized);
  }, []);

  useEffect(() => {
    if (!token) {
      setBootLoading(false);
      return;
    }
    let active = true;
    setBootLoading(true);
    setLoadError("");
    Promise.all([api.me(token), api.tenants(token)])
      .then(([nextUser, nextTenants]) => {
        if (!active) return;
        setUser(nextUser);
        setTenants(nextTenants);
        const preferred = sessionStorage.getItem(TENANT_KEY);
        const chosen = nextTenants.some((tenant) => tenant.id === preferred)
          ? preferred ?? ""
          : nextTenants[0]?.id ?? "";
        setTenantId(chosen);
        if (chosen) sessionStorage.setItem(TENANT_KEY, chosen);
        else sessionStorage.removeItem(TENANT_KEY);
      })
      .catch((reason: unknown) => {
        if (active) {
          setLoadError(reason instanceof Error ? reason.message : "Sentinel could not be reached.");
        }
      })
      .finally(() => {
        if (active) setBootLoading(false);
      });
    return () => {
      active = false;
    };
  }, [token, sessionAttempt]);

  useEffect(() => {
    if (!token || !tenantId) {
      setMembership(null);
      setMembershipLoading(false);
      return;
    }
    let active = true;
    setMembershipLoading(true);
    setMembership(null);
    api.membership(token, tenantId)
      .then((result) => {
        if (active) setMembership(result);
      })
      .catch((reason: unknown) => {
        if (active) {
          setLoadError(reason instanceof Error ? reason.message : "Tenant role could not be verified.");
        }
      })
      .finally(() => {
        if (active) setMembershipLoading(false);
      });
    return () => {
      active = false;
    };
  }, [membershipAttempt, tenantId, token]);

  useEffect(() => {
    if (!token) return;
    const expiresAt = Number(sessionStorage.getItem(SESSION_EXPIRY_KEY));
    if (!Number.isFinite(expiresAt)) return;
    const remaining = expiresAt - Date.now();
    if (remaining <= 0) {
      endSession();
      return;
    }
    const timer = window.setTimeout(endSession, remaining);
    return () => window.clearTimeout(timer);
  }, [token]);

  useEffect(() => {
    if (!availableItems.some((item) => item.id === screen)) setScreen("overview");
  }, [availableItems, screen]);

  if (!token) return <LoginScreen onAuthenticated={startSession} />;
  if (bootLoading) {
    return <main className="session-loading"><span className="brand-symbol">S</span><Loading label="Establishing your Sentinel session…" /></main>;
  }
  if (loadError && !user) {
    return (
      <main className="session-loading">
        <div className="session-error"><ErrorNotice message={loadError} onRetry={() => { setBootLoading(true); setSessionAttempt((attempt) => attempt + 1); }} /><button className="button button-quiet" onClick={endSession} type="button">Sign out</button></div>
      </main>
    );
  }
  if (!user) return <LoginScreen onAuthenticated={startSession} />;
  if (!tenants.length) {
    return <TenantSetup token={token} onCreated={(tenant) => { setTenants([tenant]); setTenantId(tenant.id); sessionStorage.setItem(TENANT_KEY, tenant.id); }} />;
  }
  if (!activeTenant) {
    return <main className="session-loading"><Loading label="Selecting your organization…" /></main>;
  }
  if (membershipLoading) {
    return <main className="session-loading"><Loading label="Verifying tenant membership…" /></main>;
  }
  if (!membership) {
    return (
      <main className="session-loading">
        <div className="session-error">
          <ErrorNotice message={loadError || "Tenant membership could not be verified. No tenant data is shown."} />
          <button className="button button-quiet" onClick={() => { setLoadError(""); setMembershipAttempt((attempt) => attempt + 1); }} type="button">Retry role check</button>
          <button className="button button-quiet" onClick={endSession} type="button">Sign out</button>
        </div>
      </main>
    );
  }

  const changeTenant = (nextTenantId: string) => {
    setTenantId(nextTenantId);
    sessionStorage.setItem(TENANT_KEY, nextTenantId);
    setTenantMenuOpen(false);
    setSelectedScanId("");
    setScreen("overview");
    setLoadError("");
  };

  return (
    <div className="app-shell">
      <aside className={`sidebar${navigationOpen ? " sidebar-open" : ""}`}>
        <div className="sidebar-brand">
          <span className="brand-symbol">S</span>
          <div><strong>Sentinel</strong><small>Security intelligence</small></div>
          <button className="mobile-close" aria-label="Close navigation" onClick={() => setNavigationOpen(false)} type="button"><Icon name="close" /></button>
        </div>
        <div className="sidebar-context">
          <span className="context-indicator" />
          <div><strong>{activeTenant.name}</strong><small>Organization workspace</small></div>
        </div>
        <nav className="main-nav" aria-label="Main navigation">
          {["Workspace", "Security", "Governance"].map((group) => {
            const items = availableItems.filter((item) => item.group === group);
            return items.length ? (
              <div className="nav-group" key={group}>
                <span className="nav-group-label">{group}</span>
                {items.map((item) => (
                  <button
                    className={`nav-item${screen === item.id ? " nav-item-active" : ""}`}
                    key={item.id}
                    onClick={() => { setScreen(item.id); setNavigationOpen(false); }}
                    type="button"
                  >
                    <Icon name={item.icon} size={17} />
                    <span>{item.label}</span>
                    {screen === item.id ? <span className="nav-active-mark" /> : null}
                  </button>
                ))}
              </div>
            ) : null;
          })}
        </nav>
        <div className="sidebar-footer">
          <div className="api-status"><span className="status-pulse" /><div><strong>API session active</strong><small>Role verified</small></div></div>
          <div className="sidebar-user">
            <span className="avatar">{user.email.slice(0, 1).toUpperCase()}</span>
            <div className="sidebar-user-copy"><strong>{user.email}</strong><small>{membership.role.replaceAll("_", " ")}</small></div>
            <button className="icon-button" aria-label="Sign out" title="Sign out" onClick={endSession} type="button"><Icon name="logout" size={16} /></button>
          </div>
        </div>
      </aside>
      {navigationOpen ? <button className="mobile-overlay" aria-label="Close menu" onClick={() => setNavigationOpen(false)} type="button" /> : null}
      <main className="main-area">
        <header className="topbar">
          <button className="mobile-menu" aria-label="Open navigation" onClick={() => setNavigationOpen(true)} type="button"><span /><span /><span /></button>
          <div className="breadcrumb"><span>Sentinel</span><Icon name="chevron" size={14} /><strong>{NAV_ITEMS.find((item) => item.id === screen)?.label ?? "Overview"}</strong></div>
          <div className="topbar-actions">
            <div className="tenant-switcher">
              <button className="tenant-button" aria-expanded={tenantMenuOpen} onClick={() => setTenantMenuOpen(!tenantMenuOpen)} type="button">
                <span className="tenant-avatar">{activeTenant.name.slice(0, 1).toUpperCase()}</span>
                <span className="tenant-button-copy"><small>Workspace</small><strong>{activeTenant.name}</strong></span>
                <span className="tenant-caret">⌄</span>
              </button>
              {tenantMenuOpen ? (
                <div className="tenant-menu">
                  {tenants.map((tenant) => (
                    <button className={tenant.id === tenantId ? "selected" : ""} key={tenant.id} onClick={() => changeTenant(tenant.id)} type="button">
                      <span className="tenant-avatar">{tenant.name.slice(0, 1).toUpperCase()}</span>
                      <span>{tenant.name}</span>
                      {tenant.id === tenantId ? <Badge tone="success">Current</Badge> : null}
                    </button>
                  ))}
                </div>
              ) : null}
            </div>
            <span className="role-chip">{membership.role.replaceAll("_", " ")}</span>
            <button className="topbar-user" onClick={endSession} title="Sign out" type="button"><span className="avatar">{user.email.slice(0, 1).toUpperCase()}</span></button>
          </div>
        </header>
        <div className="page-content">
          {screen === "overview" ? <OverviewPage token={token} tenantId={tenantId} role={membership.role} userEmail={user.email} /> : null}
          {screen === "repositories" ? (
            <RepositoriesPage
              token={token}
              tenantId={tenantId}
              role={membership.role}
              onOpenSbom={(scanId) => { setSelectedScanId(scanId ?? ""); setScreen("sbom"); }}
              onOpenVulnerabilities={(scanId) => { setSelectedScanId(scanId ?? ""); setScreen("vulnerabilities"); }}
            />
          ) : null}
          {screen === "sbom" ? <SbomExplorerPage token={token} tenantId={tenantId} initialScanId={selectedScanId} /> : null}
          {screen === "vulnerabilities" ? <VulnerabilitiesPage token={token} tenantId={tenantId} initialScanId={selectedScanId} /> : null}
          {screen === "secrets" ? <SecretsPage token={token} tenantId={tenantId} role={membership.role} /> : null}
          {screen === "containers" ? <ContainersPage token={token} tenantId={tenantId} role={membership.role} /> : null}
          {screen === "policies" ? <PoliciesPage token={token} tenantId={tenantId} role={membership.role} /> : null}
          {screen === "trust" ? <ArtifactTrustPage /> : null}
          {screen === "audit" ? <AuditPage token={token} tenantId={tenantId} /> : null}
        </div>
        <footer className="main-footer"><span>Sentinel Security Platform</span><span>{activeTenant.name} · Data from tenant-scoped APIs</span></footer>
      </main>
    </div>
  );
}

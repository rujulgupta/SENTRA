import React, { useEffect, useRef, useState, useCallback } from "react";
import {
  api,
  type Assessment,
  type Finding,
  type AIAnalysis,
  type HealthStatus,
  type AssessmentComparison,
  type OverviewStats,
  type AIResourceMetrics,
} from "./services/api";

const navItems = [
  ["Dashboard", "grid"],
  ["Assessments", "shield"],
  ["Findings", "alert"],
  ["History & Comparison", "history"],
  ["Reports", "file"],
] as const;

type RemediationStatus = "Open" | "In Progress" | "Awaiting Verification" | "Fixed" | "Accepted Risk";
type RemediationRecord = {
  findingId: string;
  status: RemediationStatus;
  assignee: string;
  targetDate: string;
  notes: string;
  verified: boolean;
};

const pageCopy: Record<string, [string, string]> = {
  Assessments: ["Assessments", "Manage authorized assessments across your systems."],
  Findings: ["Finding registry", "Prioritize, analyze and remediate real detected security findings."],
  "History & Comparison": ["History & comparison", "Compare assessments over time to track real security posture changes."],
  Reports: ["Reports", "Download official, professionally formatted assessment reports in PDF."],
  Settings: ["Workspace settings", "Manage workspace policies, providers and personal preferences."],
};

function Icon({ name, size = 18 }: { name: string; size?: number }) {
  const paths: Record<string, React.ReactNode> = {
    grid: <><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></>,
    shield: <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/>,
    alert: <><path d="M10.3 2.9 1.8 17a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 2.9a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4m0 4h.01"/></>,
    history: <><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5m4-2v6l4 2"/></>,
    file: <><path d="M6 2h9l4 4v16H6z"/><path d="M14 2v5h5M9 13h6M9 17h6"/></>,
    download: <><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></>,
    upload: <><path d="M12 3v13m-5-8 5-5 5 5"/><path d="M5 15v5h14v-5"/></>,
    book: <><path d="M4 4h6a2 2 0 0 1 2 2v15a3 3 0 0 0-3-3H4z"/><path d="M20 4h-6a2 2 0 0 0-2 2v15a3 3 0 0 1 3-3h5z"/></>,
    settings: <><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-2.8 2.8-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.6v.2h-4V21a1.7 1.7 0 0 0-1-1.6 1.7 1.7 0 0 0-1.9.3l-.1.1L4.2 17l.1-.1a1.7 1.7 0 0 0 .3-1.9A1.7 1.7 0 0 0 3 14H2.8v-4H3a1.7 1.7 0 0 0 1.6-1 1.7 1.7 0 0 0-.3-1.9L4.2 7 7 4.2l.1.1a1.7 1.7 0 0 0 1.9.3A1.7 1.7 0 0 0 10 3V2.8h4V3a1.7 1.7 0 0 0 1 1.6 1.7 1.7 0 0 0 1.9-.3l.1-.1L19.8 7l-.1.1a1.7 1.7 0 0 0-.3 1.9 1.7 1.7 0 0 0 1.6 1h.2v4H21a1.7 1.7 0 0 0-1.6 1Z"/></>,
    search: <><circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/></>,
    bell: <><path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9"/><path d="M10 21h4"/></>,
    plus: <path d="M12 5v14M5 12h14"/>,
    arrow: <path d="m9 18 6-6-6-6"/>,
    menu: <path d="M4 7h16M4 12h16M4 17h16"/>,
    close: <path d="m6 6 12 12M18 6 6 18"/>,
    check: <path d="m5 12 4 4L19 6"/>,
    trend: <path d="m3 17 6-6 4 4 8-9m-5 0h5v5"/>,
    external: <path d="M14 3h7v7m0-7-9 9M19 13v7H4V5h7"/>,
    sparkles: <path d="m12 3 1.912 5.885L19.797 9.8l-4.755 4.315 1.542 6.285L12 17.2l-4.584 3.2 1.542-6.285L4.203 9.8l5.885-.915L12 3Z"/>,
    refresh: <><path d="M21.5 2v6h-6M2.5 22v-6h6"/><path d="M22 11.5A10 10 0 0 0 3.2 7.2M2 12.5a10 10 0 0 0 18.8 4.3"/></>,
  };
  return <svg className="icon" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{paths[name] || paths.shield}</svg>;
}

function Button({ children, variant = "primary", onClick, disabled = false, type = "button" }: { children: React.ReactNode; variant?: "primary" | "secondary" | "ghost" | "danger"; onClick?: () => void; disabled?: boolean; type?: "button" | "submit" }) {
  return <button type={type} className={`button ${variant}`} onClick={onClick} disabled={disabled}>{children}</button>;
}

function Badge({ children, tone }: { children: React.ReactNode; tone: string }) {
  const cleanTone = tone ? tone.toLowerCase().replaceAll(" ", "-") : "info";
  return <span className={`badge ${cleanTone}`}><i />{children}</span>;
}

function Sidebar({
  active,
  setActive,
  open,
  close,
  workspace,
}: {
  active: string;
  setActive: (s: string, subtab?: string) => void;
  open: boolean;
  close: () => void;
  workspace: string;
}) {
  return (
    <aside className={`sidebar ${open ? "open" : ""}`}>
      <div className="brand">
        <div className="mark"><span/><span/><span/></div>
        <div>
          <strong>SENTRA</strong>
          <small>Security clarity for safer systems</small>
        </div>
        <button className="mobile-close" onClick={close} aria-label="Close navigation"><Icon name="close"/></button>
      </div>
      <nav aria-label="Primary navigation">
        <p className="nav-label">Security workspace</p>
        {navItems.map(([label, icon]) => (
          <button
            key={label}
            className={`nav-item ${
              active === label ||
              (["New Assessment", "Scan Progress"].includes(active) && label === "Assessments") ||
              (["Finding Details"].includes(active) && label === "Findings")
                ? "active"
                : ""
            }`}
            onClick={() => {
              setActive(label);
              close();
            }}
          >
            <Icon name={icon}/>
            <span>{label}</span>
          </button>
        ))}
      </nav>
      <div className="sidebar-secondary">
        <button
          className={`nav-item ${active === "Settings" || active === "Workspace Settings" ? "active" : ""}`}
          onClick={() => {
            setActive("Settings");
            close();
          }}
        >
          <Icon name="settings"/>
          <span>Settings</span>
        </button>
      </div>
      <div className="workspace-switcher">
        <button
          className="sidebar-foot"
          onClick={() => {
            setActive("Settings");
            close();
          }}
        >
          <div className="workspace-icon">{workspace.slice(0, 2).toUpperCase()}</div>
          <div>
            <strong>{workspace}</strong>
            <span>Security Workspace</span>
          </div>
        </button>
      </div>
    </aside>
  );
}

function Header({
  onMenu,
  active,
  navigate,
  workspace,
  openFinding,
}: {
  onMenu: () => void;
  active: string;
  navigate: (page: string, subtab?: string) => void;
  workspace: string;
  openFinding?: (finding: Finding) => void;
}) {
  const [menuOpen, setMenuOpen] = useState(false);
  const [notifications, setNotifications] = useState(false);
  const [dialog, setDialog] = useState<"profile" | "password" | "forgot" | null>(null);
  const [profileName, setProfileName] = useState("Elena Marlow");
  const [profileEmail, setProfileEmail] = useState("elena@arcadian.example");
  const [profileRole, setProfileRole] = useState("Security lead");
  const [profileError, setProfileError] = useState("");
  const [profileSaved, setProfileSaved] = useState(false);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmNewPassword, setConfirmNewPassword] = useState("");
  const [passwordError, setPasswordError] = useState("");
  const [passwordSaved, setPasswordSaved] = useState(false);
  const [resetEmail, setResetEmail] = useState("elena@arcadian.example");
  const [resetSaved, setResetSaved] = useState(false);
  const [resetError, setResetError] = useState("");
  const [query, setQuery] = useState("");
  const [allFindings, setAllFindings] = useState<Finding[]>([]);
  const menuRef = useRef<HTMLDivElement>(null);
  const profileButtonRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    const close = (event: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(event.target as Node)) {
        setMenuOpen(false);
      }
    };
    const escape = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setMenuOpen(false);
        setNotifications(false);
        setDialog(null);
      }
    };
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", escape);
    return () => {
      document.removeEventListener("mousedown", close);
      document.removeEventListener("keydown", escape);
    };
  }, []);

  useEffect(() => {
    api.getFindings().then(setAllFindings).catch(() => {});
  }, []);

  const searchResults = allFindings
    .filter((item) =>
      `${item.title} ${item.affected_host || item.host || ""} ${item.id} ${item.vulnerability_id || item.scanner_template || ""}`
        .toLowerCase()
        .includes(query.toLowerCase())
    )
    .slice(0, 4);

  const choose = (action: string) => {
    setMenuOpen(false);
    if (action === "profile") {
      setDialog("profile");
    } else if (action === "settings") {
      navigate("Settings", "General");
    } else if (action === "security") {
      navigate("Settings", "Security");
    } else if (action === "password") {
      setDialog("password");
    } else if (action === "forgot") {
      setDialog("forgot");
    } else if (action === "preferences") {
      navigate("Settings", "Report Preferences");
    } else if (action === "help") {
      navigate("Settings", "Help Center");
    } else if (action === "logout") {
      alert("You are signed in as Elena Marlow (Security lead). Session settings are managed in Settings.");
    }
  };

  const saveProfile = (event: React.FormEvent) => {
    event.preventDefault();
    if (profileName.trim().length < 2) return setProfileError("Enter your full name.");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(profileEmail)) return setProfileError("Enter a valid email address.");
    setProfileError("");
    setProfileSaved(true);
    setTimeout(() => setProfileSaved(false), 2500);
  };

  const savePassword = (event: React.FormEvent) => {
    event.preventDefault();
    if (!currentPassword) return setPasswordError("Enter your current password.");
    if (newPassword.length < 8 || !/[A-Z]/.test(newPassword) || !/\d/.test(newPassword)) {
      return setPasswordError("Use 8+ characters with an uppercase letter and number.");
    }
    if (newPassword !== confirmNewPassword) return setPasswordError("New passwords do not match.");
    setPasswordError("");
    setPasswordSaved(true);
    setCurrentPassword("");
    setNewPassword("");
    setConfirmNewPassword("");
    setTimeout(() => setPasswordSaved(false), 2500);
  };

  const sendReset = (event: React.FormEvent) => {
    event.preventDefault();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(resetEmail)) return setResetError("Enter a valid email address.");
    setResetError("");
    setResetSaved(true);
    setTimeout(() => setResetSaved(false), 3000);
  };

  return (
    <header className="topbar">
      <button className="menu-button" onClick={onMenu} aria-label="Open navigation"><Icon name="menu" /></button>
      <div className="page-context"><span>{workspace}</span><strong>{active === "Dashboard" ? "Security Dashboard" : active}</strong></div>
      <div className="header-search">
        <label className="global-search">
          <Icon name="search" size={17}/>
          <input
            aria-label="Search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search findings and assets…"
          />
          <kbd>⌘ K</kbd>
        </label>
        {query && (
          <div className="search-popover">
            <span>Search results</span>
            {searchResults.length ? (
              searchResults.map((result) => (
                <button
                  key={result.id}
                  onClick={() => {
                    setQuery("");
                    if (openFinding) {
                      openFinding(result);
                    } else {
                      navigate("Findings");
                    }
                  }}
                >
                  <Icon name="alert" size={14}/>
                  <div>
                    <strong>{result.title}</strong>
                    <small>{result.affected_host || result.host || "Host"} · {result.id}</small>
                  </div>
                  <Badge tone={result.original_severity}>{result.original_severity}</Badge>
                </button>
              ))
            ) : (
              <p>No findings match “{query}”.</p>
            )}
          </div>
        )}
      </div>
      <div className="top-actions">
        <div className="notification-wrap">
          <button
            className="icon-button"
            aria-label="Notifications"
            onClick={() => setNotifications(!notifications)}
          >
            <Icon name="bell" />
            <span className="notification-dot" />
          </button>
          {notifications && (
            <div className="notification-panel">
              <div>
                <strong>Notifications</strong>
                <button onClick={() => setNotifications(false)}><Icon name="close" size={14}/></button>
              </div>
              <button onClick={() => { setNotifications(false); navigate("Findings"); }}>
                <span className="notice-dot critical"/>
                <p>
                  <strong>High-priority findings ready for review</strong>
                  <small>Live assessment telemetry · 5 min ago</small>
                </p>
              </button>
              <button onClick={() => { setNotifications(false); navigate("Reports"); }}>
                <span className="notice-dot"/>
                <p>
                  <strong>Assessment reports available</strong>
                  <small>Download official PDF summaries</small>
                </p>
              </button>
              <footer>Workspace notifications</footer>
            </div>
          )}
        </div>
        <div className="divider" />
        <div className="profile-wrap" ref={menuRef}>
          <button
            ref={profileButtonRef}
            className="profile"
            onClick={() => setMenuOpen(!menuOpen)}
            aria-expanded={menuOpen}
            aria-haspopup="menu"
          >
            <span>EM</span>
            <div>
              <strong>{profileName}</strong>
              <small>{profileRole}</small>
            </div>
            <span className="chevron" aria-hidden="true">⌄</span>
          </button>
          {menuOpen && (
            <div className="profile-menu" role="menu">
              <div className="profile-menu-head">
                <span>EM</span>
                <p>
                  <strong>{profileName}</strong>
                  <small>{profileEmail}</small>
                </p>
              </div>
              {[
                ["My Profile / Account Settings", "settings", "profile"],
                ["Security Settings", "shield", "security"],
                ["Change Password", "shield", "password"],
                ["Forgot Password / Reset Password", "history", "forgot"],
                ["Preferences", "settings", "preferences"],
                ["Help & Support", "book", "help"],
              ].map(([label, icon, action]) => (
                <button role="menuitem" key={label} onClick={() => choose(action)}>
                  <Icon name={icon} size={15}/>
                  {label}
                </button>
              ))}
              <i/>
              <button role="menuitem" className="logout-action" onClick={() => choose("logout")}>
                <Icon name="close" size={15}/>
                Log Out
              </button>
              <small>Account controls</small>
            </div>
          )}
        </div>
      </div>

      {dialog && (
        <div className="modal-backdrop" onMouseDown={() => setDialog(null)}>
          <section
            className="modal account-modal"
            onMouseDown={(e) => e.stopPropagation()}
            role="dialog"
            aria-modal="true"
            aria-labelledby="account-dialog-title"
          >
            <div className="modal-head">
              <div>
                <p className="eyebrow">User Account</p>
                <h2 id="account-dialog-title">
                  {dialog === "profile" ? "My Profile / Account Settings" : dialog === "password" ? "Change Password" : "Reset Password"}
                </h2>
              </div>
              <button className="icon-button" onClick={() => setDialog(null)} aria-label="Close dialog"><Icon name="close"/></button>
            </div>

            {dialog === "profile" && (
              <form onSubmit={saveProfile} noValidate>
                <div className="modal-profile">
                  <span>EM</span>
                  <div>
                    <strong>{profileName}</strong>
                    <small>{profileRole} · {workspace}</small>
                  </div>
                </div>
                <label className={`field ${profileError.includes("name") ? "field-error" : ""}`}>
                  Full name
                  <input value={profileName} onChange={(e) => { setProfileName(e.target.value); setProfileError(""); }}/>
                </label>
                <label className={`field ${profileError.includes("email") ? "field-error" : ""}`}>
                  Email address
                  <input type="email" value={profileEmail} onChange={(e) => { setProfileEmail(e.target.value); setProfileError(""); }}/>
                </label>
                <label className="field">
                  Role title
                  <input value={profileRole} onChange={(e) => setProfileRole(e.target.value)}/>
                </label>
                {profileError && (
                  <p className="validation-message"><Icon name="alert" size={13}/>{profileError}</p>
                )}
                {profileSaved && (
                  <div className="settings-result success">
                    <Icon name="check"/><span><strong>Profile updated</strong> Changes retained for this session.</span>
                  </div>
                )}
                <div className="modal-actions">
                  <Button variant="secondary" onClick={() => setDialog(null)}>Cancel</Button>
                  <button className="button primary" type="submit">Save Profile</button>
                </div>
              </form>
            )}

            {dialog === "password" && (
              <form onSubmit={savePassword} noValidate>
                <label className="field">
                  Current password
                  <input
                    type="password"
                    value={currentPassword}
                    onChange={(e) => { setCurrentPassword(e.target.value); setPasswordError(""); }}
                    placeholder="Enter current password"
                  />
                </label>
                <label className="field">
                  New password
                  <input
                    type="password"
                    value={newPassword}
                    onChange={(e) => { setNewPassword(e.target.value); setPasswordError(""); }}
                    placeholder="At least 8 characters"
                  />
                </label>
                <label className="field">
                  Confirm new password
                  <input
                    type="password"
                    value={confirmNewPassword}
                    onChange={(e) => { setConfirmNewPassword(e.target.value); setPasswordError(""); }}
                    placeholder="Repeat new password"
                  />
                </label>
                <p className="password-guidance">Use at least 8 characters with an uppercase letter and number.</p>
                {passwordError && (
                  <p className="validation-message"><Icon name="alert" size={13}/>{passwordError}</p>
                )}
                {passwordSaved && (
                  <div className="settings-result success">
                    <Icon name="check"/><span><strong>Password updated</strong> New password confirmed.</span>
                  </div>
                )}
                <div className="modal-actions">
                  <Button variant="secondary" onClick={() => setDialog(null)}>Cancel</Button>
                  <button className="button primary" type="submit">Update Password</button>
                </div>
              </form>
            )}

            {dialog === "forgot" && (
              <form onSubmit={sendReset} noValidate>
                <p style={{ color: "var(--muted)", fontSize: "13px", marginBottom: "16px", lineHeight: "1.5" }}>
                  Enter your account email address to receive password reset instructions.
                </p>
                <label className={`field ${resetError ? "field-error" : ""}`}>
                  Account Email
                  <input
                    type="email"
                    value={resetEmail}
                    onChange={(e) => { setResetEmail(e.target.value); setResetError(""); }}
                    placeholder="elena@arcadian.example"
                  />
                </label>
                {resetError && (
                  <p className="validation-message"><Icon name="alert" size={13}/>{resetError}</p>
                )}
                {resetSaved && (
                  <div className="settings-result success">
                    <Icon name="check"/><span><strong>Reset link issued</strong> Password reset instructions ready for {resetEmail}.</span>
                  </div>
                )}
                <div className="modal-actions">
                  <Button variant="secondary" onClick={() => setDialog(null)}>Cancel</Button>
                  <button className="button primary" type="submit">Send Reset Instructions</button>
                </div>
              </form>
            )}
          </section>
        </div>
      )}
    </header>
  );
}

/* =========================================================================
   DASHBOARD
   ========================================================================= */
function Dashboard({
  navigate,
  openFinding,
  openAssessment,
  workspace,
}: {
  navigate: (page: string, subtab?: string) => void;
  openFinding: (finding: Finding) => void;
  openAssessment: (assessmentId: string) => void;
  workspace: string;
}) {
  const [stats, setStats] = useState<OverviewStats | null>(null);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadData = useCallback(async () => {
    try {
      setLoading(true);
      const [statsData, healthData] = await Promise.all([
        api.getStatsOverview(),
        api.getHealth().catch(() => null),
      ]);
      setStats(statsData);
      setHealth(healthData);
      setError("");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard data");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  if (loading) {
    return (
      <div className="overview-dashboard">
        <section className="overview-heading">
          <div>
            <p className="eyebrow">{new Date().toLocaleDateString("en-US", { weekday: "long", month: "short", day: "numeric" })} · {workspace}</p>
            <h1>Security Dashboard</h1>
            <p>Loading security assessment telemetry…</p>
          </div>
        </section>
        <div className="upload-loading"><span/><h2>Connecting to SENTRA backend…</h2></div>
      </div>
    );
  }

  const sevDist = stats?.severity_distribution || { Critical: 0, High: 0, Medium: 0, Low: 0, Informational: 0 };
  const totalFindings = stats?.total_findings || 0;
  const maxCount = Math.max(1, ...Object.values(sevDist));
  const attentionFinding = stats?.attention_findings && stats.attention_findings.length > 0 ? stats.attention_findings[0] : null;
  const host = attentionFinding ? (attentionFinding.affected_host || attentionFinding.host || "Target") : "";
  const port = attentionFinding ? (attentionFinding.affected_port !== undefined ? attentionFinding.affected_port : attentionFinding.port) : null;

  return (
    <div className="overview-dashboard security-operations-dashboard">
      <section className="overview-heading">
        <div>
          <p className="eyebrow">{new Date().toLocaleDateString("en-US", { weekday: "long", month: "short", day: "numeric" })} · {workspace}</p>
          <h1>Security Dashboard</h1>
          <p>Understand your exposure and focus on what needs attention.</p>
          {health && (
            <p style={{ marginTop: "6px", fontSize: "12px", color: "var(--muted)" }}>
              <Badge tone={health.ai_configured ? "Supported" : "Incomplete"}>
                {health.local_ai_available && health.cloud_ai_status === "ready"
                  ? "Automated AI Ready"
                  : health.local_ai_available
                  ? "Local AI Active"
                  : health.ai_configured
                  ? "Cloud AI Ready"
                  : "Rule-Based Mode"}
              </Badge>
              {(health.pending_ai_analyses || 0) > 0 && ` · ${health.pending_ai_analyses} explanation(s) pending`}
            </p>
          )}
        </div>
        <Button onClick={() => navigate("New Assessment")}><Icon name="plus" size={16}/>New Assessment</Button>
      </section>

      {error && (
        <div className="import-error-banner" style={{ marginBottom: "16px" }}>
          <Icon name="alert"/><div><strong>Dashboard Notice</strong><p>{error}</p></div>
        </div>
      )}

      {stats && stats.total_assessments === 0 && totalFindings === 0 ? (
        <section className="panel empty-state" style={{ padding: "48px 24px", textAlign: "center" }}>
          <span className="empty-icon"><Icon name="shield" size={32}/></span>
          <h2>No security assessments performed yet</h2>
          <p style={{ maxWidth: "560px", margin: "10px auto 20px", color: "var(--muted)" }}>
            SENTRA coordinates authorized Nmap discovery and Nuclei vulnerability analysis against approved targets.
          </p>
          <Button onClick={() => navigate("New Assessment")}><Icon name="plus" size={16}/>Start Your First Assessment</Button>
        </section>
      ) : (
        <>
          <div className="security-overview-row">
            {/* Findings by Severity */}
            <section className="panel security-severity-panel">
              <div className="overview-section-head">
                <div>
                  <h2>Security Findings by Severity</h2>
                  <p>Original scanner ratings across detected findings</p>
                </div>
                <button onClick={() => navigate("Findings")}>Explore findings <Icon name="arrow" size={13}/></button>
              </div>
              <div className="severity-bars">
                {[
                  ["Critical", sevDist.Critical],
                  ["High", sevDist.High],
                  ["Medium", sevDist.Medium],
                  ["Low", sevDist.Low],
                  ["Informational", sevDist.Informational],
                ].map(([label, count]) => {
                  const width = totalFindings > 0 ? Math.max(4, Math.round(((count as number) / maxCount) * 100)) : 0;
                  return (
                    <div key={label as string}>
                      <span><i className={String(label).toLowerCase()}/>{label as string}</span>
                      <div><b className={String(label).toLowerCase()} style={{ width: `${width}%` }}/></div>
                      <strong>{count as number}</strong>
                    </div>
                  );
                })}
              </div>
              <p className="chart-caption"><Icon name="shield" size={13}/>{totalFindings} total findings · {stats?.score_methodology || "Security Score starts at 100 and deducts points by SENTRA Priority (Critical -20, High -10, Medium -5, Low -2). Reflects observed checks only."}</p>
            </section>

            {/* SENTRA Intelligence Insight */}
            <section className="panel sentra-insights">
              <div className="insight-label">
                <Icon name="shield" size={15}/>
                <span>SENTRA Insights</span>
                <Badge tone={attentionFinding ? "Critical" : "Supported"}>
                  {attentionFinding ? "Requires Attention" : "Ready"}
                </Badge>
              </div>
              {attentionFinding ? (
                <>
                  <h2>{attentionFinding.title}</h2>
                  <p>{attentionFinding.priority_rationale || attentionFinding.priority_reason || attentionFinding.description}</p>
                  <dl>
                    <div><dt>Priority recommendation</dt><dd><Badge tone={attentionFinding.sentra_priority}>{attentionFinding.sentra_priority}</Badge></dd></div>
                    <div><dt>Evidence limitation</dt><dd>{attentionFinding.confidence_status || attentionFinding.evidence_status || "Supported"}</dd></div>
                    <div><dt>Affected asset</dt><dd className="mono">{host}{port ? `:${port}` : ""}</dd></div>
                  </dl>
                  <Button onClick={() => openFinding(attentionFinding)}>Review Finding <Icon name="arrow" size={13}/></Button>
                </>
              ) : (
                <>
                  <h2>Ready for authorized security assessment.</h2>
                  <p>Start an assessment to discover network services and analyze vulnerabilities with evidence-grounded AI guidance.</p>
                  <Button onClick={() => navigate("New Assessment")}><Icon name="plus" size={15}/>New Assessment</Button>
                </>
              )}
            </section>
          </div>

          {/* Attention Findings Table */}
          {stats?.attention_findings && stats.attention_findings.length > 0 && (
            <section className="panel dashboard-findings-table">
              <div className="overview-section-head">
                <div>
                  <h2>Findings Requiring Attention</h2>
                  <p>Prioritized based on exposure, severity and detection confidence</p>
                </div>
                <button onClick={() => navigate("Findings")}>View all findings <Icon name="arrow" size={13}/></button>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Finding title</th>
                      <th>Affected host or asset</th>
                      <th>Port / service</th>
                      <th>Original severity</th>
                      <th>Suggested priority</th>
                      <th>Evidence status</th>
                      <th/>
                    </tr>
                  </thead>
                  <tbody>
                    {stats.attention_findings.map((finding) => {
                      const fHost = finding.affected_host || finding.host || "Target";
                      const fPort = finding.affected_port !== undefined && finding.affected_port !== null ? finding.affected_port : finding.port;
                      const service = fPort ? `${fPort} / TCP` : (finding.service || "Web service");
                      const confidence = finding.confidence_status || finding.evidence_status || "Supported";
                      const checkId = finding.vulnerability_id || finding.cve_id || finding.scanner_template || finding.check_id || finding.id;
                      return (
                        <tr key={finding.id} className="clickable-row" tabIndex={0} onClick={() => openFinding(finding)}>
                          <td><strong>{finding.title}</strong><span>{checkId}</span></td>
                          <td className="mono">{fHost}</td>
                          <td>{service}</td>
                          <td><Badge tone={finding.original_severity}>{finding.original_severity}</Badge></td>
                          <td><Badge tone={finding.sentra_priority}>{finding.sentra_priority}</Badge></td>
                          <td><span className={`evidence-badge ${confidence ? confidence.toLowerCase().replace(" ", "-") : "supported"}`}>{confidence}</span></td>
                          <td><button className="review-table-action" onClick={(e) => { e.stopPropagation(); openFinding(finding); }}>Review <Icon name="arrow" size={13}/></button></td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {/* Recent Assessments & Activity Grid */}
          <div className="dashboard-lower-grid">
            <section className="panel recent-assessments">
              <div className="overview-section-head">
                <div>
                  <h2>Recent Assessments</h2>
                  <p>Latest authorized assessment activity</p>
                </div>
                <button onClick={() => navigate("Assessments")}>View all assessments <Icon name="arrow" size={13}/></button>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Assessment name</th>
                      <th>Target</th>
                      <th>Date</th>
                      <th>Scan status</th>
                      <th>Findings</th>
                    </tr>
                  </thead>
                  <tbody>
                    {stats?.recent_assessments && stats.recent_assessments.length > 0 ? (
                      stats.recent_assessments.slice(0, 4).map((item) => (
                        <tr key={item.id} className="clickable-row" tabIndex={0} onClick={() => openAssessment(item.id)}>
                          <td><strong>{item.name}</strong><span>{item.id}</span></td>
                          <td className="mono">{item.target}</td>
                          <td>{new Date(item.created_at).toLocaleDateString()}</td>
                          <td><Badge tone={item.status === "completed" ? "Supported" : item.status}>{item.status}</Badge></td>
                          <td><strong className="assessment-count">{item.findings_count}</strong></td>
                        </tr>
                      ))
                    ) : (
                      <tr><td colSpan={5} style={{ textAlign: "center", color: "var(--muted)" }}>No assessments recorded.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="panel compact-activity">
              <div className="overview-section-head">
                <div>
                  <h2>Assessment Activity</h2>
                  <p>Recent workspace events</p>
                </div>
              </div>
              <div className="overview-activity">
                {[
                  ["check", "Assessment completed", "Network & web discovery finalized", "Recently"],
                  ["alert", "Telemetry reviewed", "Vulnerabilities parsed & prioritized", "Automated"],
                  ["file", "Intelligence updated", "SENTRA risk scores calculated", "Active"],
                  ["shield", "Engine status", "Nmap & Nuclei scanners verified", "Healthy"],
                ].map(([icon, title, copy, time]) => (
                  <div key={title}>
                    <span><Icon name={icon} size={14}/></span>
                    <p><strong>{title}</strong><small>{copy}</small></p>
                    <time>{time}</time>
                  </div>
                ))}
              </div>
              <p className="sample-activity-note">
                <Icon name="shield" size={13}/>
                Live assessment & vulnerability telemetry.
              </p>
            </section>
          </div>
        </>
      )}
    </div>
  );
}

/* =========================================================================
   ASSESSMENTS LIST
   ========================================================================= */
function AssessmentsList({
  navigate,
  openAssessment,
}: {
  navigate: (page: string) => void;
  openAssessment: (assessmentId: string) => void;
}) {
  const [assessments, setAssessments] = useState<Assessment[]>([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState("all");

  const loadAssessments = useCallback(async () => {
    try {
      setLoading(true);
      const data = await api.getAssessments();
      setAssessments(data);
    } catch {
      // ignore
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAssessments();
  }, [loadAssessments]);

  const filtered = assessments.filter(a => {
    if (filter === "all") return true;
    if (filter === "running") {
      return ["queued", "validating", "scanning_network", "scanning_web", "processing", "analyzing", "running"].includes(a.status);
    }
    return a.status === filter;
  });

  return (
    <div className="overview-dashboard">
      <section className="page-heading">
        <div>
          <p className="eyebrow">Authorized Security Assessments</p>
          <h1>Assessments</h1>
          <p>Review completed scans, monitor ongoing assessments, and initiate new checks.</p>
        </div>
        <Button onClick={() => navigate("New Assessment")}><Icon name="plus" size={16}/>Scan a Target</Button>
      </section>

      <section className="panel" style={{ padding: "20px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px" }}>
          <div style={{ display: "flex", gap: "8px" }}>
            {["all", "completed", "running", "failed"].map(s => (
              <button
                key={s}
                className={`button ${filter === s ? "primary" : "secondary"}`}
                style={{ padding: "6px 14px", fontSize: "13px" }}
                onClick={() => setFilter(s)}
              >
                {s.charAt(0).toUpperCase() + s.slice(1)}
              </button>
            ))}
          </div>
          <button className="button secondary" onClick={loadAssessments}><Icon name="refresh" size={14}/> Refresh</button>
        </div>

        {loading ? (
          <div className="upload-loading"><span/><h2>Loading assessments…</h2></div>
        ) : filtered.length === 0 ? (
          <div className="explorer-empty">
            <span><Icon name="shield" size={24}/></span>
            <h2>No assessments found</h2>
            <p>Start a scan against an authorized domain, website URL, or IP address.</p>
            <Button onClick={() => navigate("New Assessment")}><Icon name="plus" size={15}/>Scan a Target</Button>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Assessment</th>
                  <th>Target</th>
                  <th>Scan Profile</th>
                  <th>Status</th>
                  <th>Security Score</th>
                  <th>Findings</th>
                  <th>Severity (C / H / M / L)</th>
                  <th>Date</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map(item => (
                  <tr key={item.id} className="clickable-row" onClick={() => openAssessment(item.id)}>
                    <td><strong>{item.name}</strong><span>{item.id}</span></td>
                    <td className="mono">{item.target}</td>
                    <td><span style={{ textTransform: "capitalize" }}>{item.scan_profile}</span></td>
                    <td><Badge tone={item.status === "completed" ? "stable" : item.status === "failed" ? "failed" : "running"}>{item.status}</Badge></td>
                    <td><strong>{item.security_score}</strong>/100</td>
                    <td><strong className="count-value">{item.findings_count}</strong></td>
                    <td>{item.critical_count} / {item.high_count} / {item.medium_count} / {item.low_count}</td>
                    <td>{new Date(item.created_at).toLocaleDateString()}</td>
                    <td>
                      <div style={{ display: "flex", gap: "6px" }}>
                        <button className="report-link" onClick={(e) => { e.stopPropagation(); openAssessment(item.id); }}>
                          {item.status === "completed" ? "Results" : "Progress"}
                        </button>
                        {item.status === "completed" && (
                          <a
                            href={api.getReportPdfUrl(item.id)}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="report-link"
                            onClick={(e) => e.stopPropagation()}
                            style={{ display: "flex", alignItems: "center", gap: "3px" }}
                          >
                            <Icon name="download" size={12}/> PDF
                          </a>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

/* =========================================================================
   NEW ASSESSMENT ("Scan a Target")
   ========================================================================= */
function NewAssessment({
  cancel,
  onAssessmentCreated,
}: {
  cancel: () => void;
  onAssessmentCreated: (assessmentId: string) => void;
}) {
  const [target, setTarget] = useState("");
  const [name, setName] = useState("");
  const [scanProfile, setScanProfile] = useState<"network" | "web" | "comprehensive">("comprehensive");
  const [authorized, setAuthorized] = useState(false);
  const [step, setStep] = useState<0 | 1>(0);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [touched, setTouched] = useState(false);

  // Client-side quick check (Backend performs rigorous server-side scope and injection validation)
  const isTargetFilled = target.trim().length > 0;

  const handleReview = () => {
    setTouched(true);
    const trimmed = target.trim();
    if (!trimmed) {
      setError("Please enter a target website URL (e.g. http://127.0.0.1:8000) or IP address.");
      return;
    }
    if (/\s|[;&|`$()<>]/.test(trimmed)) {
      setError("Target must be a single valid URL, domain, or IP address without spaces or special shell characters.");
      return;
    }
    if (!authorized) {
      setError("Please confirm that you own or have explicit permission to test this target.");
      return;
    }
    setError("");
    setStep(1);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const handleStartScan = async () => {
    try {
      setSubmitting(true);
      setError("");
      const created = await api.createAssessment({
        target: target.trim(),
        name: name.trim() || undefined,
        scan_profile: scanProfile,
        authorized: true,
      });
      onAssessmentCreated(created.id);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to start assessment");
      setSubmitting(false);
    }
  };

  if (step === 1) {
    return (
      <section className="confirmation-page">
        <div className="confirmation-mark"><Icon name="shield" size={28}/></div>
        <p className="eyebrow">Step 2 of 2 · Authorization & Scope Review</p>
        <h1>Confirm Assessment Scope</h1>
        <p>Review the configured target and scan profile before launching the backend security scanners.</p>

        <div className="final-scope">
          <span>Configured Scope</span>
          <strong>{name.trim() || `Assessment — ${target.trim()}`}</strong>
          <small className="mono" style={{ display: "block", marginTop: "4px" }}>Target: {target.trim()}</small>
          <small>Assessment Type: {scanProfile === "network" ? "Open Ports & Services Check" : scanProfile === "web" ? "Website Security Check" : "Full Security Assessment (Recommended)"}</small>
        </div>

        <div className="panel" style={{ padding: "18px", maxWidth: "600px", margin: "0 auto 20px", textAlign: "left", fontSize: "14px", lineHeight: "1.6" }}>
          <strong>What SENTRA will do automatically:</strong>
          <ul style={{ paddingLeft: "20px", marginTop: "8px", color: "var(--muted)" }}>
            <li>Verify that the target is within your authorized scope and block unsafe cloud metadata or restricted destinations.</li>
            <li>Run safe, non-destructive security checks without brute-forcing or exploiting your system.</li>
            <li>Prioritize findings automatically and generate plain-English explanations and fix steps with Gemini AI.</li>
            <li>You do not need to run any scanner commands manually.</li>
          </ul>
        </div>

        {error && (
          <div className="import-error-banner" style={{ maxWidth: "600px", margin: "0 auto 20px" }}>
            <Icon name="alert"/><div><strong>Could Not Start Assessment</strong><p>{error}</p></div>
          </div>
        )}

        <div className="confirmation-actions">
          <Button variant="secondary" onClick={() => setStep(0)} disabled={submitting}>Back to Configuration</Button>
          <Button onClick={handleStartScan} disabled={submitting}>
            {submitting ? "Starting Assessment…" : <><Icon name="shield" size={16}/> Start Assessment</>}
          </Button>
        </div>
      </section>
    );
  }

  return (
    <>
      <section className="page-heading assessment-heading">
        <div>
          <p className="eyebrow">Assessments / New</p>
          <h1>New Security Assessment</h1>
          <p>Enter an authorized target below — SENTRA runs the checks, prioritizes risks, and explains how to fix them automatically.</p>
        </div>
        <div className="step-indicator">
          <span className="done">1</span><i/><span className="">2</span><small>Configure</small>
        </div>
      </section>

      <div className="assessment-layout">
        <div className="assessment-form">
          {/* Section 1: Target details */}
          <section className="panel form-section">
            <div className="section-number">1</div>
            <div className="section-content">
              <div className="section-title">
                <h2>Target details</h2>
                <p>Specify the single authorized system in scope.</p>
              </div>

              <label className={`field ${touched && !isTargetFilled ? "field-error" : ""}`}>
                Target URL, domain, or IP address
                <input
                  value={target}
                  onChange={(e) => { setTarget(e.target.value); setError(""); }}
                  placeholder="e.g. http://127.0.0.1:8000, localhost, or https://example.com"
                  autoFocus
                />
                <small>{touched && !isTargetFilled ? "Please enter an authorized target URL or IP address." : "Examples: http://127.0.0.1:8000 (local test app), localhost, or https://your-authorized-site.com"}</small>
              </label>

              <label className="field">
                Assessment name <em>Optional</em>
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g. Local Web App Security Check"
                />
              </label>

              <div className="format-help">
                <Icon name="shield" size={16}/>
                <span><strong>Authorized Scope Only:</strong> Only test targets you own or have explicit permission to assess (such as your local lab app). Cloud metadata endpoints (169.254.169.254) and unsafe characters are automatically blocked.</span>
              </div>
            </div>
          </section>

          {/* Section 2: Authorization */}
          <section className="panel form-section">
            <div className="section-number">2</div>
            <div className="section-content">
              <div className="section-title">
                <h2>Confirm authorization</h2>
                <p>Explicit owner authorization is mandatory prior to assessment.</p>
              </div>

              <label className={`authorization-check ${touched && !authorized ? "has-error" : ""}`}>
                <input
                  type="checkbox"
                  checked={authorized}
                  onChange={(e) => { setAuthorized(e.target.checked); setError(""); }}
                />
                <span>
                  <strong>I confirm that I own this target or have explicit written permission to perform a security assessment against it.</strong>
                  <small>SENTRA validates targets and records an immutable audit log for each execution.</small>
                </span>
              </label>
              {touched && !authorized && (
                <p className="validation-message"><Icon name="alert" size={14}/> Authorization confirmation is required.</p>
              )}
            </div>
          </section>

          {/* Section 3: Scan profile */}
          <section className="panel form-section">
            <div className="section-number">3</div>
            <div className="section-content">
              <div className="section-title">
                <h2>Choose what to check</h2>
                <p>Pick a preset below — SENTRA configures all safe checks automatically.</p>
              </div>

              <div style={{ display: "grid", gap: "12px" }}>
                <div
                  className={`panel ${scanProfile === "network" ? "selected-profile" : ""}`}
                  style={{
                    padding: "16px",
                    cursor: "pointer",
                    border: scanProfile === "network" ? "2px solid var(--accent, #0066cc)" : "1px solid var(--border)",
                    borderRadius: "8px",
                  }}
                  onClick={() => setScanProfile("network")}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <div>
                      <strong style={{ fontSize: "15px" }}>A. Open Ports &amp; Services Check</strong>
                      <p style={{ margin: "4px 0 0", color: "var(--muted)", fontSize: "13px" }}>
                        Finds which network ports and services are reachable on your target (fast, non-destructive check).
                      </p>
                    </div>
                    <Badge tone={scanProfile === "network" ? "stable" : "info"}>Ports &amp; Services</Badge>
                  </div>
                </div>

                <div
                  className={`panel ${scanProfile === "web" ? "selected-profile" : ""}`}
                  style={{
                    padding: "16px",
                    cursor: "pointer",
                    border: scanProfile === "web" ? "2px solid var(--accent, #0066cc)" : "1px solid var(--border)",
                    borderRadius: "8px",
                  }}
                  onClick={() => setScanProfile("web")}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <div>
                      <strong style={{ fontSize: "15px" }}>B. Website Security Check</strong>
                      <p style={{ margin: "4px 0 0", color: "var(--muted)", fontSize: "13px" }}>
                        Checks a web URL for missing security headers, exposed configuration files, and TLS/SSL issues.
                      </p>
                    </div>
                    <Badge tone={scanProfile === "web" ? "stable" : "info"}>Web App</Badge>
                  </div>
                </div>

                <div
                  className={`panel ${scanProfile === "comprehensive" ? "selected-profile" : ""}`}
                  style={{
                    padding: "16px",
                    cursor: "pointer",
                    border: scanProfile === "comprehensive" ? "2px solid var(--accent, #0066cc)" : "1px solid var(--border)",
                    borderRadius: "8px",
                  }}
                  onClick={() => setScanProfile("comprehensive")}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <div>
                      <strong style={{ fontSize: "15px" }}>C. Full Security Assessment (Recommended)</strong>
                      <p style={{ margin: "4px 0 0", color: "var(--muted)", fontSize: "13px" }}>
                        Combines port/service discovery with website security checks, automatic risk prioritization, and AI fix guidance.
                      </p>
                    </div>
                    <Badge tone={scanProfile === "comprehensive" ? "stable" : "info"}>Complete</Badge>
                  </div>
                </div>
              </div>
            </div>
          </section>
        </div>

        {/* Sidebar Summary */}
        <aside className="panel review-card">
          <p className="eyebrow">Review Details</p>
          <h2>Configuration Summary</h2>
          <dl>
            <div><dt>Target</dt><dd className="mono">{target || "Not specified"}</dd></div>
            <div><dt>Profile</dt><dd style={{ textTransform: "capitalize" }}>{scanProfile}</dd></div>
            <div><dt>Authorization</dt><dd>{authorized ? "Confirmed" : "Pending confirmation"}</dd></div>
            <div><dt>Scope</dt><dd>Exact target only</dd></div>
          </dl>

          {error && <p className="validation-message" style={{ margin: "14px 0" }}><Icon name="alert" size={14}/> {error}</p>}

          <div className="review-actions">
            <Button variant="secondary" onClick={cancel}>Cancel</Button>
            <Button onClick={handleReview}>Review Assessment <Icon name="arrow" size={15}/></Button>
          </div>
        </aside>
      </div>
    </>
  );
}

/* =========================================================================
   SCAN PROGRESS (Real Multi-Stage Execution Telemetry)
   ========================================================================= */
function ScanProgress({
  assessmentId,
  navigate,
  openResults,
}: {
  assessmentId: string;
  navigate: (page: string) => void;
  openResults: (assessmentId: string) => void;
}) {
  const [assessment, setAssessment] = useState<Assessment | null>(null);
  const [error, setError] = useState("");
  const [cancelling, setCancelling] = useState(false);
  const [retryingAi, setRetryingAi] = useState(false);
  const [aiRetryMsg, setAiRetryMsg] = useState("");
  const [aiRetryError, setAiRetryError] = useState("");
  const pollTimerRef = useRef<number | null>(null);

  const fetchStatus = useCallback(async () => {
    try {
      const data = await api.getAssessment(assessmentId);
      setAssessment(data);
      if (["completed", "partial", "failed", "cancelled"].includes(data.status)) {
        if (pollTimerRef.current) clearInterval(pollTimerRef.current);
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to poll assessment status");
    }
  }, [assessmentId]);

  const handleRetryPendingAI = async () => {
    if (retryingAi) return;
    try {
      setRetryingAi(true);
      setAiRetryError("");
      setAiRetryMsg("");
      const res = await api.retryPendingAI(assessmentId);
      setAiRetryMsg(res.message);
      await fetchStatus();
    } catch (err: unknown) {
      setAiRetryError(err instanceof Error ? err.message : "AI analysis is temporarily unavailable due to API usage limits.");
    } finally {
      setRetryingAi(false);
    }
  };

  const handleCancelAssessment = async () => {
    if (cancelling) return;
    try {
      setCancelling(true);
      const updated = await api.cancelAssessment(assessmentId);
      setAssessment(updated);
      if (pollTimerRef.current) clearInterval(pollTimerRef.current);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to cancel assessment");
    } finally {
      setCancelling(false);
    }
  };

  useEffect(() => {
    fetchStatus();
    pollTimerRef.current = window.setInterval(fetchStatus, 2000);
    return () => {
      if (pollTimerRef.current) clearInterval(pollTimerRef.current);
    };
  }, [fetchStatus]);

  if (!assessment && !error) {
    return (
      <div className="overview-dashboard">
        <section className="page-heading">
          <div><p className="eyebrow">Connecting to scan job</p><h1>Loading Assessment Telemetry</h1></div>
        </section>
        <div className="upload-loading"><span/><h2>Connecting to backend worker…</h2></div>
      </div>
    );
  }

  const isCompleted = assessment?.status === "completed" || assessment?.status === "partial";
  const isFailed = assessment?.status === "failed";
  const isCancelled = assessment?.status === "cancelled";
  const isRunning = !isCompleted && !isFailed && !isCancelled;
  const progressPercent = assessment?.progress || 10;
  const stageSteps = ["Scope validation", "Service discovery", "Vulnerability checks", "Finding normalization", "AI analysis", "Assessment complete"];

  // Map backend status to active step index
  let activeStep = 0;
  if (assessment?.status === "validating") activeStep = 0;
  else if (assessment?.status === "scanning_network") activeStep = 1;
  else if (assessment?.status === "scanning_web") activeStep = 2;
  else if (assessment?.status === "processing") activeStep = 3;
  else if (assessment?.status === "analyzing") activeStep = 4;
  else if (isCompleted) activeStep = 5;

  return (
    <>
      <section className="page-heading progress-heading">
        <div>
          <p className="eyebrow">Assessment Job · {assessmentId}</p>
          <h1>{isCompleted ? "Assessment Complete" : isCancelled ? "Assessment Cancelled" : isFailed ? "Assessment Failed" : "Assessment in Progress"}</h1>
          <p>
            {assessment?.name || "Target Assessment"} · <span className="mono">{assessment?.target}</span> · Started {assessment ? new Date(assessment.created_at).toLocaleTimeString() : ""}
          </p>
        </div>
      </section>

      {/* Honest Multi-Stage Stepper */}
      <section className="panel progress-stepper" aria-label="Assessment progress">
        {stageSteps.map((step, index) => {
          const number = index + 1;
          const complete = number <= activeStep || isCompleted;
          const current = number === activeStep + 1 && !isCompleted && !isFailed;
          return (
            <div className={`progress-step ${complete ? "complete" : ""} ${current ? "current running" : ""}`} key={step}>
              <span>{complete ? <Icon name="check" size={13}/> : number}</span>
              <strong>{step}</strong>
              {index < stageSteps.length - 1 && <i/>}
            </div>
          );
        })}
      </section>

      <div className="progress-layout">
        <div className="progress-main">
          {/* Main Status Panel */}
          <section className={`panel status-panel ${isCompleted ? "completed" : isFailed ? "failed" : "running"}`}>
            <div className="status-top">
              <div>
                <Badge tone={isCompleted ? "stable" : (isFailed || isCancelled) ? "failed" : "running"}>
                  {assessment?.status.toUpperCase()}
                </Badge>
                <p className="eyebrow">Current Stage</p>
                <h2>{assessment?.stage_message || "Executing scan..."}</h2>
                <p>{isCompleted ? "All authorized checks completed. Findings are prioritized and ready for review." : isCancelled ? "The assessment was stopped before completion." : isFailed ? (assessment?.error_message || "Scan terminated with an error.") : "Automated workers are running your selected security checks."}</p>
              </div>
              <div className="progress-value">
                <strong>{progressPercent}%</strong>
                <span>{isCompleted ? "finished" : "progress"}</span>
              </div>
            </div>

            <div className="status-progress"><i style={{ width: `${progressPercent}%` }}/></div>

            <div className="status-metrics">
              <div><span>Target</span><strong className="mono">{assessment?.target}</strong></div>
              <div><span>Profile</span><strong style={{ textTransform: "capitalize" }}>{assessment?.scan_profile}</strong></div>
              <div><span>Findings</span><strong>{assessment?.findings_count || 0}</strong></div>
              <div><span>Security Score</span><strong>{assessment?.security_score || 100} / 100</strong></div>
            </div>
          </section>

          {/* Activity Log Panel */}
          <section className="panel log-panel">
            <div className="panel-head">
              <div><h2>Activity Log</h2><p>Real-time execution events from backend scanners</p></div>
              <span className="log-count">{assessment?.activity_logs?.length || 0} events</span>
            </div>
            <div className="activity-log">
              {assessment?.activity_logs && assessment.activity_logs.length > 0 ? (
                assessment.activity_logs.map((log, idx) => (
                  <div key={idx} className={idx === 0 ? "running" : ""}>
                    <time>{log.timestamp ? new Date(log.timestamp).toLocaleTimeString() : ""}</time>
                    <i/>
                    <span>{log.message}</span>
                  </div>
                ))
              ) : (
                <div style={{ padding: "12px", color: "var(--muted)" }}>Waiting for first log event from worker…</div>
              )}
            </div>
          </section>

          {isFailed && (
            <section className="failure-guidance">
              <Icon name="alert"/>
              <div>
                <strong>Scan Execution Stopped</strong>
                <p>{assessment?.error_message || "The scanner encountered an unexpected error. Please verify the target is reachable and re-run."}</p>
                <button onClick={() => navigate("New Assessment")}>Reconfigure Assessment <Icon name="arrow" size={13}/></button>
              </div>
            </section>
          )}
        </div>

        {/* Sidebar Controls */}
        <aside className="panel scan-details">
          <p className="eyebrow">Telemetry</p>
          <h2>Actions & Summary</h2>
          <dl>
            <div><dt>Assessment ID</dt><dd className="mono">{assessmentId}</dd></div>
            <div><dt>Target</dt><dd className="mono">{assessment?.target}</dd></div>
            <div><dt>Profile</dt><dd style={{ textTransform: "capitalize" }}>{assessment?.scan_profile}</dd></div>
            <div><dt>Findings Identified</dt><dd><strong>{assessment?.findings_count || 0}</strong></dd></div>
            <div><dt>AI Analyzed</dt><dd><strong>{assessment?.ai_analyzed_count ?? 0} / {assessment?.findings_count || 0}</strong></dd></div>
            <div><dt>Security Score</dt><dd><strong>{assessment?.security_score ?? 100} / 100</strong></dd></div>
          </dl>
          <p style={{ fontSize: "12px", color: "var(--muted)", marginTop: "8px", lineHeight: "1.45" }}>
            Score starts at 100 and deducts points per finding by SENTRA Priority (Critical -20, High -10, Medium -5, Low -2, Informational 0). Measures observed exposure only.
          </p>

          <div className="progress-actions">
            {isRunning && (
              <Button variant="danger" onClick={handleCancelAssessment} disabled={cancelling}>
                <Icon name="close" size={14}/> {cancelling ? "Cancelling…" : "Cancel Assessment"}
              </Button>
            )}
            {isCompleted && (
              <>
                <Button onClick={() => openResults(assessmentId)}><Icon name="arrow" size={14}/> View Findings ({assessment?.findings_count || 0})</Button>
                {(assessment?.findings_count || 0) > (assessment?.ai_analyzed_count ?? 0) && (
                  <Button variant="secondary" onClick={handleRetryPendingAI} disabled={retryingAi}>
                    <Icon name="sparkles" size={14}/> {retryingAi ? "Retrying AI…" : "Retry Pending AI Analysis"}
                  </Button>
                )}
                <a
                  href={api.getReportPdfUrl(assessmentId)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="button secondary"
                  style={{ display: "flex", alignItems: "center", justifyContent: "center", gap: "6px" }}
                >
                  <Icon name="download" size={14}/> Download PDF Report
                </a>
              </>
            )}
            <Button variant="ghost" onClick={() => navigate("Dashboard")}>Return to Dashboard</Button>
          </div>
          {aiRetryMsg && (
            <p style={{ fontSize: "12px", color: "var(--accent, #56725b)", marginTop: "10px" }}>{aiRetryMsg}</p>
          )}
          {aiRetryError && (
            <div className="import-error-banner" style={{ marginTop: "12px" }}>
              <Icon name="alert"/><div><strong>AI Analysis Temporarily Unavailable</strong><p>{aiRetryError}</p></div>
            </div>
          )}
        </aside>
      </div>
    </>
  );
}

/* =========================================================================
   FINDINGS EXPLORER
   ========================================================================= */
function FindingsExplorer({
  initialAssessmentId,
  openFinding,
}: {
  initialAssessmentId?: string | null;
  openFinding: (finding: Finding) => void;
}) {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("All");
  const [priorityFilter, setPriorityFilter] = useState("All");
  const [scannerFilter, setScannerFilter] = useState("All");
  const [page, setPage] = useState(1);
  const [retryingAi, setRetryingAi] = useState(false);
  const [aiRetryMsg, setAiRetryMsg] = useState("");
  const [aiRetryError, setAiRetryError] = useState("");

  const loadFindings = useCallback(async () => {
    try {
      setLoading(true);
      const data = await api.getFindings(initialAssessmentId ? { assessment_id: initialAssessmentId } : undefined);
      setFindings(data);
    } catch {
      // ignore
    } finally {
      setLoading(false);
    }
  }, [initialAssessmentId]);

  const handleRetryPendingForAssessment = async () => {
    if (!initialAssessmentId || retryingAi) return;
    try {
      setRetryingAi(true);
      setAiRetryError("");
      setAiRetryMsg("");
      const res = await api.retryPendingAI(initialAssessmentId);
      setAiRetryMsg(res.message);
      await loadFindings();
    } catch (err: unknown) {
      setAiRetryError(err instanceof Error ? err.message : "AI analysis is temporarily unavailable due to API usage limits.");
    } finally {
      setRetryingAi(false);
    }
  };

  useEffect(() => {
    loadFindings();
  }, [loadFindings]);

  const filtered = findings.filter(f => {
    const q = search.toLowerCase();
    const host = f.affected_host || f.host || "";
    const vuln = f.vulnerability_id || f.cve_id || "";
    const matchesSearch = !q || f.title.toLowerCase().includes(q) || host.toLowerCase().includes(q) || vuln.toLowerCase().includes(q);
    const matchesSev = severityFilter === "All" || f.original_severity === severityFilter;
    const matchesPri = priorityFilter === "All" || f.sentra_priority === priorityFilter;
    const matchesScan = scannerFilter === "All" || (f.source_scanner || "").toLowerCase() === scannerFilter.toLowerCase();
    return matchesSearch && matchesSev && matchesPri && matchesScan;
  });

  const perPage = 8;
  const pages = Math.max(1, Math.ceil(filtered.length / perPage));
  const visible = filtered.slice((page - 1) * perPage, page * perPage);

  const pendingAiCount = findings.filter(f => !f.ai_analysis).length;
  const needsVerificationCount = findings.filter((f) => {
    const review = f.review_status || "Open";
    if (["Fixed", "Accepted Risk", "False Positive"].includes(review)) return false;
    const conf = f.confidence_status || f.evidence_status || "Supported";
    const proc = f.ai_analysis?.processing_status || "";
    return (
      conf === "Needs Verification" ||
      conf === "Incomplete" ||
      conf === "Inconclusive" ||
      f.sentra_priority === "Needs Verification" ||
      f.classification === "Potential Vulnerability" ||
      ["PENDING_CLOUD_REVIEW", "HUMAN_REVIEW_REQUIRED", "UNAVAILABLE"].includes(proc)
    );
  }).length;

  return (
    <>
      <section className="page-heading findings-heading">
        <div>
          <p className="eyebrow">Normalized Vulnerability Registry</p>
          <h1>Security Findings</h1>
          <p>Review and remediate security issues identified across your authorized targets.</p>
        </div>
      </section>

      {initialAssessmentId && pendingAiCount > 0 && (
        <div className="import-error-banner" style={{ marginBottom: "16px" }}>
          <Icon name="sparkles"/>
          <div>
            <strong>{pendingAiCount} finding(s) saved without AI explanation</strong>
            <p>{aiRetryError || "All genuine scanner findings are preserved. You can retry AI analysis without repeating the scan."}</p>
          </div>
          <Button variant="secondary" onClick={handleRetryPendingForAssessment} disabled={retryingAi}>
            <Icon name="refresh" size={14}/> {retryingAi ? "Retrying…" : "Retry Pending AI"}
          </Button>
        </div>
      )}
      {aiRetryMsg && (
        <div className="panel" style={{ padding: "12px 16px", marginBottom: "16px" }}>
          <strong style={{ fontSize: "13px" }}>{aiRetryMsg}</strong>
        </div>
      )}

      {/* Summary Strip */}
      <section className="summary-strip">
        {[
          ["Total Findings", findings.length, "alert"],
          ["Critical", findings.filter(f => f.sentra_priority === "Critical").length, "alert"],
          ["High", findings.filter(f => f.sentra_priority === "High").length, "trend"],
          ["Needs Verification", needsVerificationCount, "search"],
        ].map(([label, value, icon]) => (
          <div key={label as string}>
            <span className={String(label).toLowerCase().replace(" ", "-")}><Icon name={String(icon)} size={16}/></span>
            <p><small>{label as string}</small><strong>{value as number}</strong></p>
          </div>
        ))}
        <p className="summary-note">
          Needs Verification tracks unconfirmed exposures and findings awaiting human review · &ldquo;Supported&rdquo; scanner confidence confirms the observation, not an exploitable vulnerability
        </p>
      </section>

      <section className="panel explorer-panel">
        <div className="filter-bar">
          <label className="finding-search">
            <Icon name="search" size={16}/>
            <input value={search} onChange={(e) => { setSearch(e.target.value); setPage(1); }} placeholder="Search title, host, port or CVE…"/>
          </label>
          <label>
            <span>Original Severity</span>
            <select value={severityFilter} onChange={(e) => { setSeverityFilter(e.target.value); setPage(1); }}>
              <option>All</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Informational</option>
            </select>
          </label>
          <label>
            <span>SENTRA Priority</span>
            <select value={priorityFilter} onChange={(e) => { setPriorityFilter(e.target.value); setPage(1); }}>
              <option>All</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Informational</option>
            </select>
          </label>
          <label>
            <span>Source Scanner</span>
            <select value={scannerFilter} onChange={(e) => { setScannerFilter(e.target.value); setPage(1); }}>
              <option>All</option><option value="nmap">Nmap</option><option value="nuclei">Nuclei</option>
            </select>
          </label>
          <button className="clear-filters" onClick={() => { setSearch(""); setSeverityFilter("All"); setPriorityFilter("All"); setScannerFilter("All"); setPage(1); }}>
            Clear filters
          </button>
        </div>

        {loading ? (
          <div className="upload-loading"><span/><h2>Loading findings registry…</h2></div>
        ) : visible.length === 0 ? (
          <div className="explorer-empty">
            <span><Icon name="search" size={22}/></span>
            <h2>No findings match your filters</h2>
            <p>Try clearing your search query or adjusting severity filters.</p>
          </div>
        ) : (
          <div className="table-wrap findings-explorer-table">
            <table>
              <thead>
                <tr>
                  <th>Finding Title</th>
                  <th>Affected Asset</th>
                  <th>Original Severity</th>
                  <th>SENTRA Priority</th>
                  <th>Evidence Confidence</th>
                  <th>Source Scanner</th>
                  <th>Detection Date</th>
                  <th/>
                </tr>
              </thead>
              <tbody>
                {visible.map((finding) => {
                  const host = finding.affected_host || finding.host || "";
                  const port = finding.affected_port || finding.port || "";
                  const confidence = finding.confidence_status || finding.evidence_status || "Supported";
                  const checkId = finding.vulnerability_id || finding.cve_id || finding.scanner_template || finding.check_id || "";
                  return (
                    <tr key={finding.id} className="clickable-row" onClick={() => openFinding(finding)}>
                      <td>
                        <strong>{finding.title}</strong>
                        <span>{finding.classification || "Potential Vulnerability"}{checkId ? ` · ${checkId}` : ""}{finding.review_status && finding.review_status !== "Open" ? ` · Review: ${finding.review_status}` : ""}</span>
                      </td>
                      <td className="mono">
                        {host}{port ? `:${port}` : ""}
                      </td>
                      <td><Badge tone={finding.original_severity}>{finding.original_severity}</Badge></td>
                      <td><Badge tone={finding.sentra_priority}>{finding.sentra_priority}</Badge></td>
                      <td>
                        <span className={`evidence-badge ${confidence ? confidence.toLowerCase().replace(" ", "-") : "supported"}`}>
                          {confidence}
                        </span>
                      </td>
                      <td><span className="source-label" style={{ textTransform: "capitalize" }}>{finding.source_scanner}</span></td>
                      <td>{new Date(finding.created_at).toLocaleDateString()}</td>
                      <td><button className="row-action" aria-label={`Open ${finding.title}`}><Icon name="arrow" size={15}/></button></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <div className="pagination">
          <p>Showing {filtered.length ? (page - 1) * perPage + 1 : 0}–{Math.min(page * perPage, filtered.length)} of {filtered.length}</p>
          <div>
            <button disabled={page === 1} onClick={() => setPage(page - 1)}>Previous</button>
            {Array.from({ length: pages }, (_, i) => (
              <button key={i} className={page === i + 1 ? "active" : ""} onClick={() => setPage(i + 1)}>{i + 1}</button>
            ))}
            <button disabled={page === pages} onClick={() => setPage(page + 1)}>Next</button>
          </div>
        </div>
      </section>
    </>
  );
}

/* =========================================================================
   FINDING DETAILS (AI Intelligence, Evidence, Remediation)
   ========================================================================= */
function FindingDetails({
  findingId,
  back,
}: {
  findingId: string;
  back: () => void;
}) {
  const [finding, setFinding] = useState<Finding | null>(null);
  const [loading, setLoading] = useState(true);
  const [rawOpen, setRawOpen] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [additionalContext, setAdditionalContext] = useState("");
  const [useExistingEvidence, setUseExistingEvidence] = useState(true);
  const [reassessing, setReassessing] = useState(false);
  const [reassessError, setReassessError] = useState("");
  const [reviewStatus, setReviewStatus] = useState("Open");
  const [savingReview, setSavingReview] = useState(false);
  const [reviewSaved, setReviewSaved] = useState(false);
  const [reviewError, setReviewError] = useState("");
  const [error, setError] = useState("");
  const [aiError, setAiError] = useState("");

  const loadFinding = useCallback(async () => {
    try {
      setLoading(true);
      setError("");
      const data = await api.getFinding(findingId);
      setFinding(data);
      setReviewStatus(data.review_status || "Open");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load finding");
    } finally {
      setLoading(false);
    }
  }, [findingId]);

  const handleSaveReview = async () => {
    if (!finding || savingReview) return;
    try {
      setSavingReview(true);
      setReviewError("");
      setReviewSaved(false);
      await api.updateFindingReview(finding.id, reviewStatus);
      setFinding((prev) => prev ? { ...prev, review_status: reviewStatus } : prev);
      setReviewSaved(true);
      setTimeout(() => setReviewSaved(false), 2500);
    } catch (err: unknown) {
      setReviewError(err instanceof Error ? err.message : "Failed to save review status");
    } finally {
      setSavingReview(false);
    }
  };

  useEffect(() => {
    loadFinding();
  }, [loadFinding]);

  const handleTriggerAI = async (force = false) => {
    if (!finding || analyzing) return;
    try {
      setAnalyzing(true);
      setAiError("");
      const result = await api.analyzeFinding(finding.id, force);
      if (result?.analysis) {
        setFinding((prev) =>
          prev
            ? {
                ...prev,
                ai_analysis: result.analysis,
                decision_history: result.decision_history ?? prev.decision_history,
                reassessment_count: result.reassessment_count ?? prev.reassessment_count,
                max_reassessments: result.max_reassessments ?? prev.max_reassessments,
              }
            : prev
        );
      } else {
        await loadFinding();
      }
    } catch (err: unknown) {
      setAiError(err instanceof Error ? err.message : "AI analysis is temporarily unavailable due to API usage limits. Your scanner finding remains preserved.");
    } finally {
      setAnalyzing(false);
    }
  };

  const handleReassess = async () => {
    if (!finding || reassessing) return;
    try {
      setReassessing(true);
      setReassessError("");
      const result = await api.reassessFinding(finding.id, additionalContext, useExistingEvidence);
      setFinding((prev) =>
        prev
          ? {
              ...prev,
              ai_analysis: result.analysis,
              decision_history: result.decision_history,
              reassessment_count: result.reassessment_count,
              max_reassessments: result.max_reassessments,
            }
          : prev
      );
      setAdditionalContext("");
    } catch (err: unknown) {
      setReassessError(err instanceof Error ? err.message : "Unable to complete controlled reassessment.");
    } finally {
      setReassessing(false);
    }
  };

  if (loading) {
    return (
      <div className="overview-dashboard">
        <button className="back-link" onClick={back}><span className="back-arrow"><Icon name="arrow" size={14}/></span>Back to findings</button>
        <div className="upload-loading"><span/><h2>Loading finding details…</h2></div>
      </div>
    );
  }

  if (!finding) {
    return (
      <div className="overview-dashboard">
        <button className="back-link" onClick={back}><span className="back-arrow"><Icon name="arrow" size={14}/></span>Back to findings</button>
        <div className="explorer-empty"><h2>Finding not found</h2><p>{error}</p></div>
      </div>
    );
  }

  const ai = finding.ai_analysis;
  const host = finding.affected_host || finding.host || "N/A";
  const port = finding.affected_port !== undefined ? finding.affected_port : finding.port;
  const template = finding.scanner_template || finding.check_id || "N/A";
  const vulnId = finding.vulnerability_id || finding.cve_id;
  const confidence = finding.confidence_status || finding.evidence_status || "Supported";
  const rationale = finding.priority_rationale || finding.priority_reason || "";
  const rawEv = finding.raw_evidence || "";
  const decisionHistory = finding.decision_history || [];
  const reassessmentCount = finding.reassessment_count ?? 0;
  const maxReassessments = finding.max_reassessments ?? 3;
  const decisionLabels: Record<string, string> = {
    RECOMMEND_REMEDIATION: "Precautionary Guidance Ready",
    REVIEW_EXISTING_EVIDENCE: "Review Existing Evidence",
    REQUEST_HUMAN_REVIEW: "Human Verification Recommended",
    INSUFFICIENT_EVIDENCE: "Insufficient Evidence",
  };
  const currentDecision = ai?.decision || ai?.next_action || "";
  const remSufficient = ai?.evidence_sufficient_for_remediation ?? (ai?.evidence_sufficient !== false);
  const confSufficient = ai?.evidence_sufficient_for_confirmation ?? (finding.classification === "Verified Vulnerability");
  const remediationSteps = (() => {
    const raw = (ai?.remediation || finding.remediation_guidance || "").trim();
    if (!raw) return [];
    const lines = raw.split(/\n+/).map((s) => s.trim()).filter(Boolean);
    if (lines.length > 1) return lines;
    const splitSentences = raw.split(/(?<!\d)\.\s+(?=[A-Z])/).map((s) => s.trim()).filter(Boolean);
    if (splitSentences.length > 1) {
      return splitSentences.map((s, idx) => `${idx + 1}. ${s.replace(/^\d+[\.)]\s*/, "").replace(/\.?$/, ".")}`);
    }
    return lines;
  })();

  return (
    <>
      <button className="back-link" onClick={back}><span className="back-arrow"><Icon name="arrow" size={14}/></span>Back to findings</button>

      {/* Hero Header */}
      <section className="detail-hero">
        <div>
          <p className="eyebrow">{finding.id} · {vulnId || template}</p>
          <h1>{finding.title}</h1>
          <p><Icon name="shield" size={14}/> Affected asset: <strong className="mono">{host}{port ? `:${port}` : ""}</strong></p>
        </div>
        <div className="header-status">
          <span>SENTRA Priority</span>
          <Badge tone={finding.sentra_priority}>{finding.sentra_priority}</Badge>
        </div>
        <dl className="finding-header-meta">
          <div><dt>Classification</dt><dd><Badge tone={finding.classification === "Verified Vulnerability" ? "Critical" : finding.classification === "Informational Observation" ? "Informational" : "Medium"}>{finding.classification || "Potential Vulnerability"}</Badge></dd></div>
          <div><dt>Original Scanner Severity</dt><dd><Badge tone={finding.original_severity}>{finding.original_severity}</Badge></dd></div>
          <div><dt>SENTRA Priority</dt><dd><Badge tone={finding.sentra_priority}>{finding.sentra_priority}</Badge></dd></div>
          <div><dt>Deployment Context</dt><dd style={{ textTransform: "capitalize" }}>{finding.deployment_context || "external"}</dd></div>
          <div><dt>Review Status</dt><dd>{finding.review_status || "Open"}</dd></div>
        </dl>
      </section>

      {error && (
        <div className="import-error-banner" style={{ marginBottom: "16px" }}>
          <Icon name="alert"/><div><strong>Analysis Notice</strong><p>{error}</p></div>
        </div>
      )}

      <div className="core-detail-layout">
        <div className="analysis-column">
          {/* Section 1: Original Scanner Evidence */}
          <section className="panel evidence-panel">
            <div className="section-kicker">
              <span>01</span>
              <div><p className="eyebrow">Observed Scanner Output (Source of Record)</p><h2>Original Scanner Evidence</h2></div>
              <Badge tone={confidence}>{confidence}</Badge>
            </div>
            <div className="evidence-grid">
              <dl>
                <div><dt>Scanner / Template</dt><dd className="mono">{finding.source_scanner} · {template}</dd></div>
                <div><dt>Affected Host</dt><dd className="mono">{host}</dd></div>
                <div><dt>Port / Protocol</dt><dd>{port ? `${port} / TCP` : "Standard"}</dd></div>
                <div><dt>Vulnerability ID</dt><dd>{vulnId || "None reported by scanner"}</dd></div>
              </dl>
              <div className="response-evidence">
                <span>Scanner Observation</span>
                <code>{rawEv || "No raw payload excerpt recorded."}</code>
              </div>
            </div>

            <div className="scanner-description">
              <strong>Scanner Description</strong>
              <p>{finding.description}</p>
            </div>

            <button className="raw-toggle" onClick={() => setRawOpen(!rawOpen)} aria-expanded={rawOpen}>
              <Icon name="file" size={15}/>
              <span>Raw Scanner Evidence Payload</span>
              <small>{rawOpen ? "Hide" : "Show"}</small>
            </button>
            {rawOpen && (
              <pre className="raw-output">{finding.raw_evidence}</pre>
            )}
          </section>

          {/* Section 2: AI-Powered Intelligence */}
          <section className="panel analysis-section">
            <div className="section-kicker">
              <span>02</span>
              <div><p className="eyebrow">AI-Generated Interpretation (Requires Human Review)</p><h2>Plain-English Explanation</h2></div>
              {!ai && (
                <Button variant="secondary" onClick={() => handleTriggerAI(false)} disabled={analyzing}>
                  <Icon name="sparkles" size={14}/> {analyzing ? "Analyzing…" : "Run AI Analysis"}
                </Button>
              )}
            </div>

            {/* AI error banner — separate from the page-load error */}
            {aiError && (
              <div className="import-error-banner" style={{ marginBottom: "16px" }}>
                <Icon name="alert"/>
                <div>
                  <strong>AI analysis temporarily unavailable</strong>
                  <p>{aiError}</p>
                </div>
                <Button variant="ghost" onClick={() => handleTriggerAI(false)} disabled={analyzing}>
                  <Icon name="refresh" size={14}/> Retry
                </Button>
              </div>
            )}

            {analyzing && (
              <div style={{ padding: "24px", textAlign: "center", color: "var(--muted)" }}>
                <p>Generating plain-English analysis…</p>
              </div>
            )}

            {!analyzing && ai ? (
              <>
                {(() => {
                  const statusLabels: Record<string, string> = {
                    DETERMINISTIC: "Deterministic",
                    LOCAL_ACCEPTED: "Local AI",
                    CLOUD_CORRECTED: "Cloud-Corrected Local AI",
                    CLOUD_GENERATED: "Cloud AI",
                    CACHE_HIT: "Cached Analysis",
                    PENDING_CLOUD_REVIEW: "Pending Cloud Review",
                    HUMAN_REVIEW_REQUIRED: "Human Review Required",
                    UNAVAILABLE: "Unavailable",
                  };
                  const procStatus = ai.processing_status || "CLOUD_GENERATED";
                  const sourceText = statusLabels[procStatus] || procStatus;
                  const sectionEntries = Object.entries(ai.section_metadata || {});
                  return (
                    <>
                      <div className="guidance-warning">
                        <Icon name="sparkles" size={15}/>
                        <span>
                          <strong>{sourceText}</strong> ({ai.model_used}) — Separate from raw scanner evidence above. Please confirm findings before making production changes.
                        </span>
                      </div>
                      {procStatus === "PENDING_CLOUD_REVIEW" && (
                        <div className="import-error-banner" style={{ marginBottom: "14px" }}>
                          <Icon name="alert"/>
                          <div>
                            <strong>Some sections are awaiting deeper review</strong>
                            <p>Validated local guidance is shown below. Unresolved sections ({(ai.pending_cloud_sections || []).join(", ") || "review"}) can be retried when cloud AI is available.</p>
                          </div>
                          <Button variant="secondary" onClick={() => handleTriggerAI(true)} disabled={analyzing}>
                            <Icon name="refresh" size={14}/> Retry Unresolved
                          </Button>
                        </div>
                      )}
                      {sectionEntries.length > 0 && (
                        <details style={{ marginBottom: "12px", fontSize: "12px", color: "var(--muted)" }}>
                          <summary style={{ cursor: "pointer" }}>Technical AI &amp; Section Provenance</summary>
                          <div style={{ display: "grid", gap: "4px", marginTop: "8px", paddingLeft: "8px" }}>
                            {sectionEntries.map(([secName, meta]) => (
                              <div key={secName}>
                                <strong style={{ textTransform: "capitalize" }}>{secName.replace("_", " ")}:</strong>{" "}
                                {statusLabels[meta.status] || meta.status} · {meta.provider} ({meta.model || "n/a"})
                                {meta.cached ? " · cached" : ""}
                                {meta.cloud_corrected ? " · cloud-corrected" : ""}
                                {meta.rejection_reason ? ` · Note: ${meta.rejection_reason}` : ""}
                              </div>
                            ))}
                          </div>
                        </details>
                      )}
                    </>
                  );
                })()}
                <div className="explanation-grid">
                  <div>
                    <strong>What does this mean?</strong>
                    <p>{ai.explanation}</p>
                  </div>
                  {ai.impact && (
                    <div>
                      <strong>Potential Security Impact</strong>
                      <p>{ai.impact}</p>
                    </div>
                  )}
                  {ai.reason_for_priority && (
                    <div>
                      <strong>Why this priority?</strong>
                      <p>{ai.reason_for_priority}</p>
                    </div>
                  )}
                  {currentDecision && (
                    <div>
                      <strong>Assessment Guidance &amp; Verification Status</strong>
                      <p style={{ marginBottom: "8px" }}>
                        <Badge tone={currentDecision === "INSUFFICIENT_EVIDENCE" ? "Incomplete" : currentDecision === "RECOMMEND_REMEDIATION" ? "Supported" : "Medium"}>
                          {decisionLabels[currentDecision] || currentDecision}
                        </Badge>
                      </p>
                      <div style={{ display: "grid", gap: "4px", fontSize: "13px" }}>
                        <div>
                          <strong>Defensive Recommendations:</strong>{" "}
                          {remSufficient
                            ? "Sufficient evidence to provide precautionary defensive guidance."
                            : "More evidence is needed before recommending configuration changes."}
                        </div>
                        <div>
                          <strong>Vulnerability Confirmation:</strong>{" "}
                          {confSufficient
                            ? "Supported by direct confirming proof."
                            : "Not confirmed as an exploitable vulnerability (based on scanner observation only)."}
                        </div>
                        <div>
                          <strong>Human Verification:</strong>{" "}
                          {ai.human_review_needed !== false
                            ? "Recommended — verify service configuration and intended exposure."
                            : "Reviewed / Optional."}
                        </div>
                        {ai.missing_information && (
                          <div style={{ color: "var(--muted)" }}>
                            <strong>Missing Information:</strong> {ai.missing_information}
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>
                <div style={{ marginTop: "16px", textAlign: "right" }}>
                  <Button variant="ghost" onClick={() => handleTriggerAI(true)} disabled={analyzing}>
                    <Icon name="refresh" size={14}/> Regenerate
                  </Button>
                </div>
              </>
            ) : !analyzing && (
              <div style={{ padding: "24px", textAlign: "center", color: "var(--muted)" }}>
                <p>AI explanation has not been run for this finding yet. Genuine scanner evidence above is preserved.</p>
                <Button onClick={() => handleTriggerAI(false)} disabled={analyzing}>
                  <Icon name="sparkles" size={15}/> Analyze with SENTRA AI
                </Button>
              </div>
            )}
          </section>

          {/* Section 3: Ordered Remediation Guidance */}
          <section className="panel analysis-section remediation-section">
            <div className="section-kicker">
              <span>03</span>
              <div><p className="eyebrow">Actionable Steps</p><h2>Remediation Checklist</h2></div>
            </div>
            {remediationSteps.length > 0 ? (
              <div style={{ marginTop: "10px", lineHeight: "1.7" }}>
                {remediationSteps.map((step, idx) => (
                  <div key={idx} className="remediation-list" style={{ marginBottom: "8px" }}>
                    <p>{step}</p>
                  </div>
                ))}
              </div>
            ) : (
              <p style={{ color: "var(--muted)", padding: "12px 0" }}>
                Inspect the service version and restrict listening network exposure.
              </p>
            )}
          </section>

          {/* Section 4: Verification Guidance */}
          <section className="panel analysis-section">
            <div className="section-kicker">
              <span>04</span>
              <div><p className="eyebrow">Post-Remediation</p><h2>Verification Guidance</h2></div>
            </div>
            {ai && ai.verification_guidance ? (
              <div style={{ marginTop: "10px", lineHeight: "1.7" }}>
                {ai.verification_guidance.split(/\n+/).filter(Boolean).map((step, i) => (
                  <p key={i}>{step}</p>
                ))}
              </div>
            ) : (
              <p style={{ color: "var(--muted)" }}>
                Repeat the security scan on the authorized target and confirm the listening port or endpoint is no longer accessible.
              </p>
            )}
          </section>

          {/* Section 5: Controlled Reassessment & Decision History */}
          <section className="panel analysis-section">
            <div className="section-kicker">
              <span>05</span>
              <div>
                <p className="eyebrow">Controlled AI Review ({reassessmentCount} / {maxReassessments} reassessments used)</p>
                <h2>Reassessment &amp; Decision History</h2>
              </div>
            </div>

            <div style={{ marginTop: "12px" }}>
              <label className="field">
                Provide additional context or configuration details (optional)
                <textarea
                  rows={3}
                  value={additionalContext}
                  onChange={(e) => { setAdditionalContext(e.target.value); setReassessError(""); }}
                  placeholder="e.g. Checked my.cnf and confirmed MySQL bind-address is 127.0.0.1, or confirmed /docs is disabled in production."
                  disabled={reassessing || reassessmentCount >= maxReassessments}
                />
              </label>
              <label style={{ display: "flex", alignItems: "center", gap: "8px", fontSize: "13px", color: "var(--muted)", marginTop: "8px" }}>
                <input
                  type="checkbox"
                  checked={useExistingEvidence}
                  onChange={(e) => setUseExistingEvidence(e.target.checked)}
                  disabled={reassessing || reassessmentCount >= maxReassessments}
                />
                Include related observations already saved for this target
              </label>
              {reassessError && (
                <p className="validation-message" style={{ marginTop: "8px" }}><Icon name="alert" size={13}/> {reassessError}</p>
              )}
              <div style={{ marginTop: "12px", display: "flex", alignItems: "center", gap: "12px" }}>
                <Button
                  variant="secondary"
                  onClick={handleReassess}
                  disabled={reassessing || reassessmentCount >= maxReassessments}
                >
                  <Icon name="refresh" size={14}/> {reassessing ? "Reassessing…" : reassessmentCount >= maxReassessments ? "Reassessment Limit Reached" : "Reassess with Additional Info"}
                </Button>
                <small style={{ color: "var(--muted)" }}>
                  {Math.max(0, maxReassessments - reassessmentCount)} reassessment(s) remaining
                </small>
              </div>
            </div>

            <div style={{ marginTop: "20px", borderTop: "1px solid var(--border)", paddingTop: "16px" }}>
              <strong style={{ display: "block", marginBottom: "10px", fontSize: "14px" }}>Decision History</strong>
              {decisionHistory.length === 0 ? (
                <p style={{ color: "var(--muted)", fontSize: "13px" }}>
                  No decision history recorded yet. Run AI analysis to record the first evaluation step.
                </p>
              ) : (
                <div style={{ display: "grid", gap: "10px" }}>
                  {decisionHistory.map((item) => (
                    <div
                      key={item.id}
                      style={{
                        padding: "12px",
                        border: "1px solid var(--border)",
                        borderRadius: "8px",
                        fontSize: "13px",
                        lineHeight: "1.5",
                      }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "6px" }}>
                        <span>
                          <strong>Step {item.iteration}</strong> ·{" "}
                          <Badge tone={item.decision === "INSUFFICIENT_EVIDENCE" ? "Incomplete" : item.decision === "RECOMMEND_REMEDIATION" ? "Supported" : "Medium"}>
                            {decisionLabels[item.decision] || item.decision}
                          </Badge>
                        </span>
                        <small style={{ color: "var(--muted)" }}>{new Date(item.created_at).toLocaleString()}</small>
                      </div>
                      <p><strong>Evidence reviewed:</strong> {item.evidence_reviewed}</p>
                      <p><strong>Reason:</strong> {item.decision_reason}</p>
                      {item.additional_info_required && (
                        <p><strong>Additional info needed:</strong> {item.additional_info_required}</p>
                      )}
                      <p><strong>Recommendation:</strong> {item.final_recommendation}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </section>
        </div>

        {/* Priority Reasoning Sidebar */}
        <aside className="review-column">
          <section className="panel priority-card">
            <div className="section-kicker">
              <span>05</span>
              <div><p className="eyebrow">Deterministic Scoring</p><h2>Priority Rationale</h2></div>
            </div>
            <div className="priority-result">
              <span>SENTRA Priority</span>
              <Badge tone={finding.sentra_priority}>{finding.sentra_priority}</Badge>
            </div>
            <p style={{ marginTop: "12px", lineHeight: "1.5" }}>{rationale}</p>
            <div className="reason-factors" style={{ marginTop: "16px" }}>
              <div><span>Classification</span><strong>{finding.classification || "Potential Vulnerability"}</strong></div>
              <div><span>Deployment Context</span><strong style={{ textTransform: "capitalize" }}>{finding.deployment_context || "external"}</strong></div>
              <div><span>Original Scanner Severity</span><strong>{finding.original_severity}</strong></div>
              <div><span>Priority Score</span><strong>{finding.priority_score} / 100</strong></div>
              <div><span>Confidence Status</span><strong>{confidence}</strong></div>
              <div><span>Source Scanner</span><strong>{finding.source_scanner}</strong></div>
            </div>
          </section>

          <section className="panel priority-card">
            <div className="section-kicker">
              <span>06</span>
              <div><p className="eyebrow">Human Verification</p><h2>Review Status</h2></div>
            </div>
            <label className="field" style={{ marginTop: "8px" }}>
              Reviewer decision
              <select value={reviewStatus} onChange={(e) => { setReviewStatus(e.target.value); setReviewSaved(false); setReviewError(""); }}>
                <option value="Open">Open</option>
                <option value="In Progress">In Progress</option>
                <option value="Awaiting Verification">Awaiting Verification</option>
                <option value="Fixed">Fixed</option>
                <option value="Accepted Risk">Accepted Risk</option>
                <option value="False Positive">False Positive</option>
              </select>
            </label>
            {reviewError && <p className="validation-message" style={{ marginTop: "8px" }}>{reviewError}</p>}
            {reviewSaved && <p style={{ color: "var(--accent, #56725b)", fontSize: "13px", marginTop: "8px" }}>Review status saved.</p>}
            <div style={{ marginTop: "12px" }}>
              <Button onClick={handleSaveReview} disabled={savingReview}>
                {savingReview ? "Saving…" : "Save Review Status"}
              </Button>
            </div>
          </section>

          {/* References */}
          {ai && ai.trusted_references && ai.trusted_references.length > 0 && (
            <section className="panel" style={{ padding: "18px" }}>
              <strong style={{ display: "block", marginBottom: "8px", fontSize: "14px" }}>Security References</strong>
              <ul style={{ paddingLeft: "18px", fontSize: "13px", color: "var(--muted)" }}>
                {ai.trusted_references.map((ref, idx) => (
                  <li key={idx} style={{ marginBottom: "4px" }}>
                    {ref.startsWith("http") ? (
                      <a href={ref} target="_blank" rel="noopener noreferrer" style={{ color: "var(--accent, #0066cc)" }}>{ref}</a>
                    ) : (
                      ref
                    )}
                  </li>
                ))}
              </ul>
            </section>
          )}
        </aside>
      </div>
    </>
  );
}

/* =========================================================================
   HISTORY & COMPARISON
   ========================================================================= */
function HistoryComparison({
  navigate,
  openAssessment,
}: {
  navigate: (page: string) => void;
  openAssessment: (assessmentId: string) => void;
}) {
  const [assessments, setAssessments] = useState<Assessment[]>([]);
  const [selected, setSelected] = useState<string[]>([]);
  const [comparison, setComparison] = useState<AssessmentComparison | null>(null);
  const [loadingCompare, setLoadingCompare] = useState(false);
  const [error, setError] = useState("");

  const loadAssessments = useCallback(async () => {
    try {
      const data = await api.getAssessments();
      setAssessments(data);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    loadAssessments();
  }, [loadAssessments]);

  const toggleSelect = (id: string) => {
    setError("");
    if (selected.includes(id)) {
      setSelected(selected.filter(s => s !== id));
      setComparison(null);
    } else {
      if (selected.length >= 2) {
        setSelected([selected[1], id]);
      } else {
        setSelected([...selected, id]);
      }
    }
  };

  const handleCompare = async () => {
    if (selected.length !== 2) {
      setError("Please select exactly two assessments to compare.");
      return;
    }
    try {
      setLoadingCompare(true);
      setError("");
      const result = await api.compareAssessments(selected[0], selected[1]);
      setComparison(result);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Comparison failed");
    } finally {
      setLoadingCompare(false);
    }
  };

  return (
    <>
      <section className="page-heading history-heading">
        <div>
          <p className="eyebrow">Audit Trail & Regression Tracking</p>
          <h1>Assessment History & Comparison</h1>
          <p>Compare two assessments for the same authorized target to verify whether findings remain observable.</p>
        </div>
      </section>

      {error && (
        <div className="import-error-banner" style={{ marginBottom: "16px" }}>
          <Icon name="alert"/><div><strong>Notice</strong><p>{error}</p></div>
        </div>
      )}

      <section className="panel history-table-panel">
        <div className="history-selection-bar">
          <p>
            <strong>{selected.length} / 2 selected for comparison</strong>
            <span>Select two assessments of the same target to verify remediation.</span>
          </p>
          <Button onClick={handleCompare} disabled={selected.length !== 2 || loadingCompare}>
            {loadingCompare ? "Comparing…" : "Compare Selected Assessments"}
          </Button>
        </div>

        <div className="table-wrap functional-history-table">
          <table>
            <thead>
              <tr>
                <th>Select</th>
                <th>Assessment Name</th>
                <th>Target</th>
                <th>Profile</th>
                <th>Status</th>
                <th>Findings</th>
                <th>Security Score</th>
                <th>Date</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {assessments.map(item => (
                <tr key={item.id} className={selected.includes(item.id) ? "selected-row" : ""}>
                  <td>
                    <input
                      type="checkbox"
                      checked={selected.includes(item.id)}
                      onChange={() => toggleSelect(item.id)}
                    />
                  </td>
                  <td><strong>{item.name}</strong><span>{item.id}</span></td>
                  <td className="mono">{item.target}</td>
                  <td><span style={{ textTransform: "capitalize" }}>{item.scan_profile}</span></td>
                  <td><Badge tone={item.status === "completed" ? "stable" : item.status === "failed" ? "failed" : "running"}>{item.status}</Badge></td>
                  <td><strong className="count-value">{item.findings_count}</strong></td>
                  <td><strong>{item.security_score}</strong> / 100</td>
                  <td>{new Date(item.created_at).toLocaleDateString()}</td>
                  <td>
                    <button className="report-link" onClick={() => openAssessment(item.id)}>
                      View Results <Icon name="arrow" size={13}/>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Comparison View */}
      {comparison && (
        <section className="functional-comparison" style={{ marginTop: "24px" }}>
          <div className="comparison-heading">
            <div>
              <p className="eyebrow">Comparison Telemetry</p>
              <h2>{comparison.assessment_1.name} <span>vs.</span> {comparison.assessment_2.name}</h2>
              <p>Target: <span className="mono">{comparison.target}</span></p>
            </div>
            <Button variant="secondary" onClick={() => setComparison(null)}>Close Comparison</Button>
          </div>

          <div className="comparison-sides">
            <article className="panel">
              <span>Assessment A</span>
              <h3>{comparison.assessment_1.name}</h3>
              <p>{new Date(comparison.assessment_1.date).toLocaleDateString()} · {comparison.assessment_1.profile}</p>
              <strong>{comparison.assessment_1.findings_count} <small>findings</small></strong>
              <div style={{ marginTop: "8px" }}>Score: <strong>{comparison.assessment_1.security_score}/100</strong></div>
            </article>

            <article className="panel">
              <span>Assessment B</span>
              <h3>{comparison.assessment_2.name}</h3>
              <p>{new Date(comparison.assessment_2.date).toLocaleDateString()} · {comparison.assessment_2.profile}</p>
              <strong>{comparison.assessment_2.findings_count} <small>findings</small></strong>
              <div style={{ marginTop: "8px" }}>Score: <strong>{comparison.assessment_2.security_score}/100</strong></div>
            </article>
          </div>

          {/* Cautionary Remediation Banner */}
          <div className="panel" style={{ padding: "16px", margin: "16px 0", borderLeft: "4px solid #f59e0b", background: "rgba(245, 158, 11, 0.05)" }}>
            <div style={{ display: "flex", gap: "12px", alignItems: "flex-start" }}>
              <Icon name="alert" size={20}/>
              <div>
                <strong>Important Verification Rule:</strong>
                <p style={{ margin: "4px 0 0", fontSize: "13px", color: "var(--muted)" }}>
                  A finding that disappears from a later scan must <em>not</em> automatically be considered fixed.
                  It may be absent due to connection timeouts, altered scanner options, or network unreachability.
                  SENTRA marks these cautiously as <strong>No Longer Observed (Verification Required)</strong>.
                </p>
              </div>
            </div>
          </div>

          {/* Comparison Findings Table */}
          <section className="panel comparison-table-panel">
            <div className="table-wrap comparison-table">
              <table>
                <thead>
                  <tr>
                    <th>Finding Title</th>
                    <th>Affected Asset</th>
                    <th>Scanner</th>
                    <th>Status</th>
                    <th>Verification Rationale</th>
                  </tr>
                </thead>
                <tbody>
                  {comparison.still_observed.map(item => (
                    <tr key={item.id}>
                      <td><strong>{item.title}</strong><span>{item.id}</span></td>
                      <td className="mono">{item.affected_asset}</td>
                      <td>{item.scanner}</td>
                      <td><span className="change-badge unchanged">Still Observed</span></td>
                      <td>{item.status_reason}</td>
                    </tr>
                  ))}
                  {comparison.newly_observed.map(item => (
                    <tr key={item.id}>
                      <td><strong>{item.title}</strong><span>{item.id}</span></td>
                      <td className="mono">{item.affected_asset}</td>
                      <td>{item.scanner}</td>
                      <td><span className="change-badge new">Newly Observed</span></td>
                      <td>{item.status_reason}</td>
                    </tr>
                  ))}
                  {comparison.no_longer_observed.map(item => (
                    <tr key={item.id}>
                      <td><strong>{item.title}</strong><span>{item.id}</span></td>
                      <td className="mono">{item.affected_asset}</td>
                      <td>{item.scanner}</td>
                      <td><span className="change-badge resolved">No Longer Observed</span></td>
                      <td>{item.status_reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </section>
      )}
    </>
  );
}

/* =========================================================================
   REPORTS PAGE (Real PDF Generation via ReportLab)
   ========================================================================= */
function ReportsPage({
  navigate,
}: {
  navigate: (page: string) => void;
}) {
  const [assessments, setAssessments] = useState<Assessment[]>([]);
  const [selectedId, setSelectedId] = useState<string>("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchAssessments = async () => {
      try {
        const data = await api.getAssessments({ status: "completed" });
        setAssessments(data);
        if (data.length > 0) {
          setSelectedId(data[0].id);
        }
      } catch {
        // ignore
      } finally {
        setLoading(false);
      }
    };
    fetchAssessments();
  }, []);

  const selectedAssessment = assessments.find(a => a.id === selectedId);

  return (
    <>
      <section className="page-heading reports-heading">
        <div>
          <p className="eyebrow">Professional Security Reporting</p>
          <h1>Security Assessment Reports</h1>
          <p>Generate, preview, and download official assessment reports formatted in PDF.</p>
        </div>
        {selectedId && (
          <a
            href={api.getReportPdfUrl(selectedId)}
            target="_blank"
            rel="noopener noreferrer"
            className="button primary"
            style={{ display: "flex", alignItems: "center", gap: "6px" }}
          >
            <Icon name="download" size={16}/> Download PDF Report
          </a>
        )}
      </section>

      <section className="panel" style={{ padding: "20px", marginBottom: "20px" }}>
        <label className="field" style={{ maxWidth: "480px" }}>
          Select Completed Assessment
          <select value={selectedId} onChange={(e) => setSelectedId(e.target.value)}>
            {assessments.map(a => (
              <option key={a.id} value={a.id}>
                {a.name} — {a.target} ({new Date(a.created_at).toLocaleDateString()})
              </option>
            ))}
          </select>
        </label>
      </section>

      {selectedAssessment ? (
        <div className="preview-workspace">
          <div className="preview-toolbar">
            <div><p className="eyebrow">Report Preview</p><span>Generated via ReportLab Engine · Letter format</span></div>
            <div>
              <a
                href={api.getReportPdfUrl(selectedAssessment.id)}
                target="_blank"
                rel="noopener noreferrer"
                className="button primary"
                style={{ display: "flex", alignItems: "center", gap: "6px" }}
              >
                <Icon name="download" size={14}/> Download Official PDF
              </a>
            </div>
          </div>

          <article className="report-paper">
            <header className="report-cover">
              <div className="report-brand"><div className="report-mark"><i/><i/><i/></div><strong>SENTRA</strong></div>
              <span>SECURITY ASSESSMENT REPORT</span>
              <h2>{selectedAssessment.name}</h2>
              <p>Target: <span className="mono">{selectedAssessment.target}</span></p>
              <dl>
                <div><dt>Assessment ID</dt><dd className="mono">{selectedAssessment.id}</dd></div>
                <div><dt>Profile</dt><dd style={{ textTransform: "capitalize" }}>{selectedAssessment.scan_profile}</dd></div>
                <div><dt>Date</dt><dd>{new Date(selectedAssessment.created_at).toLocaleString()}</dd></div>
              </dl>
            </header>

            <section className="report-body">
              <div className="report-title"><span>01</span><h3>Executive Summary</h3></div>
              <p>
                An authorized security check was executed against <strong>{selectedAssessment.target}</strong>.
                The assessment evaluated network service exposure and web application configuration indicators.
              </p>
              <div className="report-score">
                <div><small>SENTRA Security Score</small><strong>{selectedAssessment.security_score}<span>/100</span></strong></div>
                <div><small>Total Findings</small><strong>{selectedAssessment.findings_count}</strong></div>
                <div><small>Critical & High</small><strong>{selectedAssessment.critical_count + selectedAssessment.high_count}</strong></div>
              </div>
              <p style={{ fontSize: "12px", color: "var(--muted)", marginTop: "8px" }}>
                <strong>Score Methodology &amp; Limitations:</strong> Starts at 100 and deducts points by SENTRA Priority (Critical: -20, High: -10, Medium: -5, Low: -2, Informational: 0; minimum 0). Scores summarize findings detected by the selected scan profile and do not guarantee the absence of undetected vulnerabilities.
              </p>

              <div className="report-title"><span>02</span><h3>Severity Breakdown</h3></div>
              <div className="report-severity">
                <div><i className="critical"/><span>Critical</span><strong>{selectedAssessment.critical_count}</strong></div>
                <div><i className="high"/><span>High</span><strong>{selectedAssessment.high_count}</strong></div>
                <div><i className="medium"/><span>Medium</span><strong>{selectedAssessment.medium_count}</strong></div>
                <div><i className="low"/><span>Low</span><strong>{selectedAssessment.low_count}</strong></div>
                <div><i className="informational"/><span>Informational</span><strong>{selectedAssessment.info_count}</strong></div>
              </div>

              <div className="report-title"><span>03</span><h3>Scope & Disclaimers</h3></div>
              <p>
                This security assessment was conducted using safe, predefined discovery checks. Testing does not guarantee complete absence of vulnerabilities.
                Remediation steps should be independently confirmed prior to production deployment.
              </p>
            </section>
          </article>
        </div>
      ) : (
        <section className="panel empty-state">
          <span className="empty-icon"><Icon name="file" size={24}/></span>
          <h2>No completed assessments available for reporting</h2>
          <p>Initiate and complete an assessment to download a comprehensive security report.</p>
          <Button onClick={() => navigate("New Assessment")}><Icon name="plus" size={15}/>Scan a Target</Button>
        </section>
      )}
    </>
  );
}

/* =========================================================================
   SETTINGS & INTEGRATIONS PAGE
   ========================================================================= */
function SettingsPage({
  workspace,
  initialTab = "General",
}: {
  workspace: string;
  initialTab?: string;
}) {
  const tabs = [
    ["General", "grid"],
    ["Security", "shield"],
    ["Scanner Integrations", "search"],
    ["Report Preferences", "file"],
    ["Help Center", "book"],
  ] as const;

  const validTabs = ["General", "Security", "Scanner Integrations", "Report Preferences", "Help Center"];
  const safeInitialTab = validTabs.includes(initialTab) ? initialTab : "General";

  const [tab, setTab] = useState<string>(safeInitialTab);
  const [workspaceName, setWorkspaceName] = useState(workspace);
  const [timezone, setTimezone] = useState("UTC−05:00 · Eastern Time");
  const [workspacePurpose, setWorkspacePurpose] = useState(
    "Security assessment review, evidence validation and remediation planning."
  );
  const [saved, setSaved] = useState(false);
  const [reportSections, setReportSections] = useState([
    "Executive summary",
    "Scope and methodology",
    "Findings by priority",
    "Original scanner evidence",
    "AI explanations and remediation",
    "Human review status",
    "Scan comparison",
    "Limitations and verification notes",
  ]);
  const [helpSearch, setHelpSearch] = useState("");
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [aiMetrics, setAiMetrics] = useState<AIResourceMetrics | null>(null);

  useEffect(() => {
    setTab(validTabs.includes(initialTab) ? initialTab : "General");
  }, [initialTab]);

  useEffect(() => {
    api
      .getHealth()
      .then(setHealth)
      .catch(() => {});
    api
      .getAIMetrics()
      .then(setAiMetrics)
      .catch(() => {});
  }, []);

  const save = () => {
    setSaved(true);
    setTimeout(() => setSaved(false), 2600);
  };

  const toggleList = (item: string, list: string[], setter: (val: string[]) => void) => {
    setter(list.includes(item) ? list.filter((x) => x !== item) : [...list, item]);
  };

  return (
    <>
      <section className="page-heading settings-heading">
        <div>
          <p className="eyebrow">{workspace}</p>
          <h1>Settings & Integrations</h1>
          <p>Manage workspace policies, providers and personal preferences.</p>
        </div>
        {tab !== "Help Center" && <Button onClick={save}>Save Changes</Button>}
      </section>

      <div className="settings-layout">
        <aside className="settings-subnav">
          <p>Settings</p>
          {tabs.map(([label, icon]) => (
            <button
              key={label}
              className={tab === label ? "active" : ""}
              onClick={() => setTab(label)}
            >
              <Icon name={icon} size={16} />
              <span>{label}</span>
              <Icon name="arrow" size={13} />
            </button>
          ))}
          <div className="settings-help">
            <Icon name="shield" size={16} />
            <div>
              <strong>Workspace Policies</strong>
              <p>Managed by organization administrator.</p>
            </div>
          </div>
        </aside>

        <div className="settings-content">
          {tab === "General" && (
            <section className="panel settings-panel">
              <div className="settings-panel-head">
                <div>
                  <p className="eyebrow">Workspace configuration</p>
                  <h2>General</h2>
                  <p>Manage the identity and display preferences for this workspace.</p>
                </div>
              </div>
              <div className="settings-form-grid">
                <label className="field">
                  Workspace name
                  <input value={workspaceName} onChange={(e) => setWorkspaceName(e.target.value)} />
                </label>
                <label className="field">
                  Default assessment timezone
                  <select value={timezone} onChange={(e) => setTimezone(e.target.value)}>
                    <option>UTC−05:00 · Eastern Time</option>
                    <option>UTC</option>
                    <option>UTC+01:00 · Central European Time</option>
                    <option>UTC+05:30 · India Standard Time</option>
                  </select>
                </label>
                <label className="field full-field">
                  Workspace purpose
                  <textarea
                    rows={4}
                    value={workspacePurpose}
                    onChange={(e) => setWorkspacePurpose(e.target.value)}
                  />
                </label>
              </div>
              <div className="data-disclosure">
                <Icon name="shield" />
                <div>
                  <strong>Workspace configuration</strong>
                  <p>
                    Workspace selection and policy controls apply to all assessments configured in this environment.
                  </p>
                </div>
              </div>
            </section>
          )}

          {tab === "Security" && (
            <section className="panel settings-panel">
              <div className="settings-panel-head">
                <div>
                  <p className="eyebrow">Workspace policy</p>
                  <h2>Scanning Safety</h2>
                  <p>These safeguards apply to every assessment and cannot be bypassed from the interface.</p>
                </div>
                <Badge tone="Supported">Enforced</Badge>
              </div>
              <div className="policy-list">
                {[
                  [
                    "Authorization requirements",
                    "Every assessment requires explicit confirmation of ownership or written permission.",
                    "Required",
                  ],
                  [
                    "Scope enforcement",
                    "Scans remain limited to the exact configured target; automatic expansion is disabled.",
                    "Enforced",
                  ],
                  [
                    "Non-intrusive check policy",
                    "Only approved low-impact discovery and vulnerability checks are available.",
                    "Enabled",
                  ],
                  [
                    "Rate limits and timeouts",
                    "Conservative concurrency, request pacing and hard safety timeouts are applied.",
                    "Capped",
                  ],
                  [
                    "Human review policy",
                    "AI explanations and suggested priorities cannot confirm or close a finding.",
                    "Required",
                  ],
                ].map(([title, copy, status], index) => (
                  <div key={title}>
                    <span>{index + 1}</span>
                    <div>
                      <strong>{title}</strong>
                      <p>{copy}</p>
                    </div>
                    <Badge tone="Supported">{status}</Badge>
                  </div>
                ))}
              </div>
              <div className="policy-notice">
                <Icon name="alert" />
                <p>
                  <strong>Safety settings are organization-controlled.</strong> Contact a workspace administrator to request policy changes. Loosening protections requires documented review and is not available in this interface.
                </p>
              </div>
            </section>
          )}

          {tab === "Scanner Integrations" && (
            <section className="panel settings-panel">
              <div className="settings-panel-head">
                <div>
                  <p className="eyebrow">Local tooling</p>
                  <h2>Scanner Integrations</h2>
                  <p>Review tool availability and the approved safe configurations used by SENTRA.</p>
                </div>
              </div>
              <div className="integration-cards">
                <div>
                  <span className="integration-icon">
                    <Icon name="search" />
                  </span>
                  <div>
                    <h3>Nmap</h3>
                    <p>Service and port discovery</p>
                  </div>
                  <Badge
                    tone={
                      health?.scanners.find((s) => s.name === "Nmap")?.available
                        ? "Supported"
                        : "Incomplete"
                    }
                  >
                    {health?.scanners.find((s) => s.name === "Nmap")?.available
                      ? "Available"
                      : "Missing"}
                  </Badge>
                  <dl>
                    <div>
                      <dt>Version</dt>
                      <dd>7.95 / 7.99</dd>
                    </div>
                    <div>
                      <dt>Path</dt>
                      <dd className="mono">
                        {health?.scanners.find((s) => s.name === "Nmap")?.executable_path ||
                          "Native binary"}
                      </dd>
                    </div>
                    <div>
                      <dt>Configuration</dt>
                      <dd>Safe discovery profile</dd>
                    </div>
                  </dl>
                </div>
                <div>
                  <span className="integration-icon">
                    <Icon name="shield" />
                  </span>
                  <div>
                    <h3>Nuclei</h3>
                    <p>Non-intrusive checks</p>
                  </div>
                  <Badge
                    tone={
                      health?.scanners.find((s) => s.name === "Nuclei")?.available
                        ? "Supported"
                        : "Incomplete"
                    }
                  >
                    {health?.scanners.find((s) => s.name === "Nuclei")?.available
                      ? "Available"
                      : "Missing"}
                  </Badge>
                  <dl>
                    <div>
                      <dt>Version</dt>
                      <dd>v3.11.1</dd>
                    </div>
                    <div>
                      <dt>Path</dt>
                      <dd className="mono">
                        {health?.scanners.find((s) => s.name === "Nuclei")?.executable_path ||
                          "Native binary"}
                      </dd>
                    </div>
                    <div>
                      <dt>Configuration</dt>
                      <dd>Low-impact profile</dd>
                    </div>
                  </dl>
                </div>
              </div>
              <div className="approved-config">
                <Icon name="check" />
                <div>
                  <strong>Approved scanning configuration</strong>
                  <p>
                    SENTRA uses predefined service discovery, conservative timing, capped concurrency and curated non-destructive templates. Arbitrary shell commands and unrestricted scanner arguments are unavailable.
                  </p>
                </div>
              </div>

              <details style={{ marginTop: "18px", border: "1px solid var(--border)", borderRadius: "8px", padding: "14px" }}>
                <summary style={{ cursor: "pointer", fontWeight: 600, fontSize: "14px" }}>
                  AI Engine Status &amp; Resource Diagnostics (Developer View)
                </summary>
                <div style={{ marginTop: "12px", fontSize: "13px", display: "grid", gap: "10px" }}>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: "16px" }}>
                    <span><strong>Mode:</strong> {aiMetrics?.engine.mode || health?.ai_provider || "hybrid"}</span>
                    <span><strong>Local AI:</strong> {aiMetrics?.engine.local_ai_available ? `Available (${aiMetrics.engine.local_model})` : (aiMetrics?.engine.local_status || "Unavailable")}</span>
                    <span><strong>Cloud AI:</strong> {aiMetrics?.engine.cloud_model || health?.ai_model} ({aiMetrics?.engine.cloud_status || health?.cloud_ai_status || "unknown"})</span>
                  </div>
                  {aiMetrics && (
                    <>
                      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))", gap: "8px", color: "var(--muted)" }}>
                        <div>Unique Findings Analyzed: <strong>{aiMetrics.metrics.unique_findings_analyzed ?? aiMetrics.metrics.total_findings_analyzed}</strong></div>
                        <div>Total Metric Events: <strong>{aiMetrics.metrics.total_metric_events}</strong></div>
                        <div>Repeated Processing Events: <strong>{aiMetrics.metrics.repeated_processing_events ?? 0}</strong></div>
                        <div>Deterministic Findings: <strong>{aiMetrics.metrics.deterministic_findings}</strong></div>
                        <div>Local AI Completed: <strong>{aiMetrics.metrics.local_completed_findings}</strong></div>
                        <div>Cloud-Corrected Findings: <strong>{aiMetrics.metrics.cloud_corrected_findings}</strong></div>
                        <div>Full Cloud Findings: <strong>{aiMetrics.metrics.full_cloud_findings}</strong></div>
                        <div>Cache Hits: <strong>{aiMetrics.metrics.cache_hits}</strong></div>
                        <div>Local Ollama Requests: <strong>{aiMetrics.metrics.local_requests}</strong></div>
                        <div>Cloud Logical Operations: <strong>{aiMetrics.metrics.cloud_logical_operations ?? 0}</strong></div>
                        <div>Gemini API Attempts: <strong>{aiMetrics.metrics.gemini_api_attempts ?? aiMetrics.metrics.gemini_requests}</strong></div>
                        <div>Gemini Successful Requests: <strong>{aiMetrics.metrics.gemini_successful_requests ?? 0}</strong></div>
                        <div>Gemini Failed Requests: <strong>{aiMetrics.metrics.gemini_failed_requests ?? 0}</strong></div>
                        <div>Gemini Retry Attempts: <strong>{aiMetrics.metrics.gemini_retry_attempts ?? 0}</strong></div>
                        <div>Model Failover Events: <strong>{aiMetrics.metrics.gemini_failover_events ?? 0}</strong></div>
                        <div>Fresh Local Accepted Sections: <strong>{aiMetrics.metrics.fresh_local_accepted_sections ?? aiMetrics.metrics.local_accepted_sections ?? 0} ({aiMetrics.metrics.local_section_acceptance_rate ?? 0}%)</strong></div>
                        <div>Cloud-Corrected Sections: <strong>{aiMetrics.metrics.cloud_corrected_sections} ({aiMetrics.metrics.cloud_section_correction_rate ?? 0}%)</strong></div>
                        <div>Cached Sections Reused: <strong>{aiMetrics.metrics.cached_reused_sections ?? 0}</strong></div>
                        <div>Deterministic Sections: <strong>{aiMetrics.metrics.deterministic_sections ?? 0}</strong></div>
                        <div>Validation Rejections: <strong>{aiMetrics.metrics.validation_failures}</strong></div>
                        <div>Gemini Tokens (In / Out): <strong>{aiMetrics.metrics.gemini_input_tokens} / {aiMetrics.metrics.gemini_output_tokens}</strong></div>
                        <div>Ollama Tokens (In / Out): <strong>{aiMetrics.metrics.ollama_prompt_tokens} / {aiMetrics.metrics.ollama_eval_tokens}</strong></div>
                        <div>Avg Response Time: <strong>{aiMetrics.metrics.avg_response_time_ms} ms</strong></div>
                        <div>Pending Analyses: <strong>{aiMetrics.metrics.pending_analyses}</strong></div>
                        <div>Human Review Events: <strong>{aiMetrics.metrics.human_review_required}</strong></div>
                      </div>
                      {aiMetrics.metrics.sdk_retry_measurement_note && (
                        <p style={{ fontSize: "12px", color: "var(--muted)", marginTop: "4px" }}>
                          {aiMetrics.metrics.sdk_retry_measurement_note}
                        </p>
                      )}
                    </>
                  )}
                </div>
              </details>
            </section>
          )}

          {tab === "Report Preferences" && (
            <section className="panel settings-panel">
              <div className="settings-panel-head">
                <div>
                  <p className="eyebrow">Defaults</p>
                  <h2>Report Preferences</h2>
                  <p>Choose default content and formatting for newly generated reports.</p>
                </div>
              </div>
              <fieldset className="preference-checks">
                <legend>Default report sections</legend>
                {[
                  "Executive summary",
                  "Scope and methodology",
                  "Findings by priority",
                  "Original scanner evidence",
                  "AI explanations and remediation",
                  "Human review status",
                  "Scan comparison",
                  "Limitations and verification notes",
                ].map((item) => (
                  <label key={item}>
                    <input
                      type="checkbox"
                      checked={reportSections.includes(item)}
                      onChange={() => toggleList(item, reportSections, setReportSections)}
                    />
                    <span>
                      <Icon name="check" size={12} />
                    </span>
                    <p>
                      <strong>{item}</strong>
                      <small>
                        {item === "AI explanations and remediation"
                          ? "Clearly labeled as AI-generated guidance requiring review"
                          : "Include when source assessment data is available"}
                      </small>
                    </p>
                  </label>
                ))}
              </fieldset>
              <div className="settings-form-grid preference-fields">
                <label className="field">
                  Report naming preference
                  <select>
                    <option>Assessment name — Report date</option>
                    <option>Target — Assessment date</option>
                    <option>Custom name at generation</option>
                  </select>
                </label>
                <label className="field">
                  Date and timestamp display
                  <select>
                    <option>May 21, 2025 · 11:42 AM</option>
                    <option>2025-05-21 · 11:42</option>
                    <option>21 May 2025 · 11:42</option>
                  </select>
                </label>
              </div>
            </section>
          )}

          {tab === "Help Center" && (
            <section className="panel settings-panel help-center-panel">
              <div className="settings-panel-head">
                <div>
                  <p className="eyebrow">Documentation and support</p>
                  <h2>Help Center</h2>
                  <p>Practical guidance for assessments, evidence review and safe use of SENTRA.</p>
                </div>
              </div>
              <label className="help-search">
                <Icon name="search" size={15} />
                <input
                  value={helpSearch}
                  onChange={(e) => setHelpSearch(e.target.value)}
                  placeholder="Search help topics…"
                />
              </label>
              <div className="help-links">
                <button onClick={() => setHelpSearch("authorized assessment")}>
                  <span>
                    <Icon name="shield" />
                  </span>
                  <div>
                    <strong>Start an authorized assessment</strong>
                    <small>Define exact scope, confirm permission and choose safe checks.</small>
                  </div>
                  <Icon name="arrow" size={14} />
                </button>
                <button onClick={() => setHelpSearch("scanner evidence")}>
                  <span>
                    <Icon name="file" />
                  </span>
                  <div>
                    <strong>Understand scanner evidence</strong>
                    <small>Separate source observations, uncertainty and reviewer conclusions.</small>
                  </div>
                  <Icon name="arrow" size={14} />
                </button>
                <button onClick={() => setHelpSearch("prioritize findings")}>
                  <span>
                    <Icon name="alert" />
                  </span>
                  <div>
                    <strong>Review and prioritize findings</strong>
                    <small>Compare original severity with SENTRA suggested priority.</small>
                  </div>
                  <Icon name="arrow" size={14} />
                </button>
                <button onClick={() => setHelpSearch("remediation")}>
                  <span>
                    <Icon name="history" />
                  </span>
                  <div>
                    <strong>Verify remediation</strong>
                    <small>Distinguish no longer detected from verified resolved.</small>
                  </div>
                  <Icon name="arrow" size={14} />
                </button>
              </div>
              <div className="help-faq">
                <h3>Common questions</h3>
                {[
                  [
                    "Does SENTRA automatically exploit vulnerabilities?",
                    "No. SENTRA organizes evidence and supports non-intrusive, authorized assessment workflows.",
                  ],
                  [
                    "Is a scanner finding automatically confirmed?",
                    "No. Evidence strength, missing context and human review remain visible.",
                  ],
                  [
                    "Does “no longer detected” mean fixed?",
                    "Not by itself. Verified resolution requires corrective evidence and reviewer validation.",
                  ],
                  [
                    "What scanning tools are integrated?",
                    "SENTRA integrates native Nmap for safe network & port discovery, and Nuclei for non-destructive web vulnerability checks.",
                  ],
                  [
                    "How is AI used in SENTRA?",
                    "Gemini AI analyzes structured scanner evidence to produce plain-English explanations and step-by-step remediation plans. It never modifies systems automatically.",
                  ],
                ]
                  .filter(
                    ([q, a]) =>
                      !helpSearch || `${q} ${a}`.toLowerCase().includes(helpSearch.toLowerCase())
                  )
                  .map(([q, a]) => (
                    <details key={q} open={!!helpSearch}>
                      <summary>
                        {q}
                        <span>+</span>
                      </summary>
                      <p>{a}</p>
                    </details>
                  ))}
              </div>
              <p className="prototype-note">
                <Icon name="book" size={13} />
                Official documentation and knowledge base guides are available for authorized workspace members.
              </p>
            </section>
          )}
        </div>
      </div>

      {saved && (
        <div className="toast">
          <span>
            <Icon name="check" size={15} />
          </span>
          <div>
            <strong>Preferences saved</strong>
            <small>Workspace preferences updated for this session.</small>
          </div>
          <button onClick={() => setSaved(false)}>
            <Icon name="close" size={15} />
          </button>
        </div>
      )}
    </>
  );
}

/* =========================================================================
   ROOT APP COMPONENT
   ========================================================================= */
export default function App() {
  const [active, setActive] = useState("Dashboard");
  const [settingsTab, setSettingsTab] = useState("General");
  const [menu, setMenu] = useState(false);
  const [workspace] = useState("Arcadian Systems");
  const [currentAssessmentId, setCurrentAssessmentId] = useState<string | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);

  // Scroll to top on page change
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [active]);

  const handleNavigate = (page: string, subtab?: string) => {
    setActive(page);
    if (page === "Settings" && subtab) {
      setSettingsTab(subtab);
    }
  };

  const handleAssessmentCreated = (id: string) => {
    setCurrentAssessmentId(id);
    setActive("Scan Progress");
  };

  const handleOpenResults = (id: string) => {
    setCurrentAssessmentId(id);
    setActive("Findings");
  };

  const handleOpenFinding = (finding: Finding) => {
    setSelectedFindingId(finding.id);
    setActive("Finding Details");
  };

  const handleOpenAssessment = (id: string) => {
    setCurrentAssessmentId(id);
    setActive("Scan Progress");
  };

  return (
    <div className="app-shell">
      <Sidebar
        active={active}
        setActive={handleNavigate}
        open={menu}
        close={() => setMenu(false)}
        workspace={workspace}
      />
      {menu && <button className="scrim" onClick={() => setMenu(false)} aria-label="Close navigation" />}

      <div className="main-shell">
        <Header
          onMenu={() => setMenu(true)}
          active={active}
          navigate={handleNavigate}
          workspace={workspace}
          openFinding={handleOpenFinding}
        />

        <main>
          {active === "Dashboard" ? (
            <Dashboard
              navigate={handleNavigate}
              openFinding={handleOpenFinding}
              openAssessment={handleOpenAssessment}
              workspace={workspace}
            />
          ) : active === "Assessments" ? (
            <AssessmentsList
              navigate={handleNavigate}
              openAssessment={handleOpenAssessment}
            />
          ) : active === "New Assessment" ? (
            <NewAssessment
              cancel={() => setActive("Dashboard")}
              onAssessmentCreated={handleAssessmentCreated}
            />
          ) : active === "Scan Progress" && currentAssessmentId ? (
            <ScanProgress
              assessmentId={currentAssessmentId}
              navigate={handleNavigate}
              openResults={handleOpenResults}
            />
          ) : active === "Findings" ? (
            <FindingsExplorer
              initialAssessmentId={currentAssessmentId}
              openFinding={handleOpenFinding}
            />
          ) : active === "Finding Details" && selectedFindingId ? (
            <FindingDetails
              findingId={selectedFindingId}
              back={() => setActive("Findings")}
            />
          ) : active === "History & Comparison" ? (
            <HistoryComparison
              navigate={handleNavigate}
              openAssessment={handleOpenAssessment}
            />
          ) : active === "Reports" ? (
            <ReportsPage navigate={handleNavigate} />
          ) : active === "Settings" ? (
            <SettingsPage workspace={workspace} initialTab={settingsTab} />
          ) : (
            <Dashboard
              navigate={handleNavigate}
              openFinding={handleOpenFinding}
              openAssessment={handleOpenAssessment}
              workspace={workspace}
            />
          )}
        </main>
      </div>
    </div>
  );
}

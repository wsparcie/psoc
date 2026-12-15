import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../auth";

type IconName =
  | "grid"
  | "bug"
  | "radar"
  | "target"
  | "db"
  | "shield"
  | "flask"
  | "file"
  | "bolt"
  | "users"
  | "audit"
  | "threat"
  | "map";

function Icon({ name }: { name: IconName }) {
  const paths: Record<IconName, string> = {
    grid: "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z",
    bug: "M12 7a4 4 0 0 1 4 4v1h2v2h-2v1a4 4 0 0 1-8 0v-1H6v-2h2v-1a4 4 0 0 1 4-4zm-1-3h2v3h-2zM3 11h2M19 11h2M12 21v1",
    radar: "M12 12 19 5M12 3a9 9 0 1 0 9 9M12 7a5 5 0 1 0 5 5",
    target: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zm0 4a5 5 0 1 0 0 10 5 5 0 0 0 0-10zM12 11v2h2",
    db: "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zm0 0v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6",
    shield: "M12 3 5 6v6c0 4 3 7 7 9 4-2 7-5 7-9V6z",
    flask: "M9 3h6M10 3v6L5 18a2 2 0 0 0 2 3h10a2 2 0 0 0 2-3l-5-9V3M8 14h8",
    file: "M7 3h7l4 4v14H7zM14 3v4h4M9 12h6M9 16h6",
    bolt: "M13 2 4 14h6l-1 8 9-12h-6z",
    users: "M8 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zm8 0a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM2 20c0-3 2.7-5 6-5s6 2 6 5M14 15c3 0 6 1.6 6 5",
    audit: "M7 3h10v18H7zM9 7h6M9 11h6M9 15h4",
    threat: "M12 3l-1 5H6l4 3-1.5 5L12 13l3.5 3L14 11l4-3h-5zM12 21v-3",
    map: "M3 7l6-4 6 4 6-4v14l-6 4-6-4-6 4zM9 3v14M15 7v14",
  };
  return (
    <svg
      className="nav-icon"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={paths[name]} />
    </svg>
  );
}

const NAV: Array<{
  section: string;
  items: Array<{ to: string; label: string; icon: IconName; end?: boolean }>;
}> = [
  {
    section: "Overview",
    items: [{ to: "/", label: "Dashboard", icon: "grid", end: true }],
  },
  {
    section: "Assess",
    items: [
      { to: "/findings", label: "Findings", icon: "bug" },
      { to: "/recon", label: "Recon & Scans", icon: "radar" },
      { to: "/automation", label: "Automation", icon: "bolt" },
      { to: "/scope", label: "Scope", icon: "target" },
    ],
  },
  {
    section: "Intelligence",
    items: [{ to: "/intel", label: "CVE & Intel", icon: "db" }],
  },
  {
    section: "Defend",
    items: [
      { to: "/soc",    label: "SOC",         icon: "shield" },
      { to: "/threat", label: "Threat Intel", icon: "threat" },
      { to: "/map",    label: "Network Map",  icon: "map" },
    ],
  },
  {
    section: "Toolkit",
    items: [
      { to: "/lab", label: "Lab", icon: "flask" },
      { to: "/reports", label: "Reports", icon: "file" },
    ],
  },
];

const ADMIN_NAV = {
  section: "Admin",
  items: [
    { to: "/users", label: "Users", icon: "users" as IconName, end: false },
    { to: "/audit", label: "Audit log", icon: "audit" as IconName, end: false },
  ],
};

function titleFor(pathname: string): string {
  const flat = NAV.flatMap((group) => group.items);
  const match = flat
    .filter((item) => (item.end ? pathname === item.to : pathname.startsWith(item.to)))
    .sort((a, b) => b.to.length - a.to.length)[0];
  if (match) return match.label;
  if (pathname.startsWith("/findings/")) return "Finding";
  if (pathname.startsWith("/recon/jobs/")) return "Job";
  return "soc-center";
}

export default function Layout() {
  const { user, role, logout } = useAuth();
  const groups = role === "admin" ? [...NAV, ADMIN_NAV] : NAV;
  const navigate = useNavigate();
  const location = useLocation();
  const [theme, setTheme] = useState<"light" | "dark">(() =>
    localStorage.getItem("soc-theme") === "light" ? "light" : "dark",
  );

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("soc-theme", theme);
  }, [theme]);

  const onLogout = async () => {
    await logout();
    navigate("/login");
  };

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark">S</span>
          <div>
            <span className="brand-text">
              soc<span className="brand-accent">//</span>center
            </span>
            <span className="brand-jp">セキュリティ運用センター</span>
          </div>
        </div>
        <nav className="nav">
          {groups.map((group) => (
            <div key={group.section} className="nav-group">
              <span className="nav-section">{group.section}</span>
              {group.items.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  className={({ isActive }) =>
                    `nav-link${isActive ? " nav-link-active" : ""}`
                  }
                >
                  <Icon name={item.icon} />
                  <span>{item.label}</span>
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-foot">
          <span className="live-dot" />
          <span>{user ?? "—"}</span>
        </div>
      </aside>

      <div className="content">
        <header className="topbar">
          <div className="topbar-title">
            <h1>{titleFor(location.pathname)}</h1>
          </div>
          <div className="topbar-user">
            <span className="avatar">{user?.slice(0, 1).toUpperCase() ?? "?"}</span>
            <span className="muted">{user}</span>
            {role && <span className="badge">{role}</span>}
            <button
              className="ghost"
              onClick={() => setTheme(theme === "light" ? "dark" : "light")}
              aria-label="Toggle colour theme"
            >
              {theme === "light" ? "Dark" : "Light"}
            </button>
            <button className="ghost" onClick={onLogout}>
              Log out
            </button>
          </div>
        </header>
        <main className="page">
          <Outlet />
        </main>
      </div>
    </div>
  );
}

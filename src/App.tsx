import { Moon, ShieldCheck, Sun } from "lucide-react";
import { useEffect, useState } from "react";
import { FusionDashboard } from "./components/FusionDashboard";

type Theme = "light" | "dark";

function getInitialTheme(): Theme {
  const stored = localStorage.getItem("soc-fusion-theme");
  return stored === "dark" ? "dark" : "light";
}

export default function App() {
  const [theme, setTheme] = useState<Theme>(getInitialTheme);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("soc-fusion-theme", theme);
  }, [theme]);

  useEffect(() => {
    if (location.pathname === "/") {
      history.replaceState(null, "", "/fusion");
    }
  }, []);

  return (
    <div className="app-shell">
      <header className="topbar">
        <a className="brand" href="/fusion" aria-label="SOC Fusion Command Center">
          <span className="brand-mark">
            <ShieldCheck size={22} />
          </span>
          <span>
            <strong>SOC Fusion</strong>
            <small>Command Center</small>
          </span>
        </a>
        <nav className="nav-tabs" aria-label="Primary">
          <a className="active" href="/fusion">Fusion Dashboard</a>
          <a href="#source-results">Sources</a>
          <a href="#report">Report</a>
        </nav>
        <button
          className="icon-button"
          type="button"
          title={`Switch to ${theme === "light" ? "dark" : "light"} mode`}
          onClick={() => setTheme(theme === "light" ? "dark" : "light")}
        >
          {theme === "light" ? <Moon size={18} /> : <Sun size={18} />}
        </button>
      </header>
      <main>
        <FusionDashboard />
      </main>
    </div>
  );
}

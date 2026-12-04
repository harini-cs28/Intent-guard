// Shared IntentGuard constants, formatters, domain helpers, and Lucide SVG icons

export const DEFAULT_SETTINGS = {
  enabled: true,
  blocklist: [],
  trustedDomains: [],
  protectNewTabs: true,
  redirectGuard: true,
  warnSuspiciousClicks: true,
  detectVideoOverlays: true,
  popunderProtection: true,
  videoPopupProtection: true,
  interceptWindowOpen: true,
  silentMode: true,
  popunderWindowMs: 2000,
  sensitivity: "medium",
  showPopunderNotifications: false,
  showDesktopNotifications: false
};

export const DEFAULT_STATS = {
  blockedCount: 0,
  popupsBlocked: 0,
  redirectsPrevented: 0,
  overlaysDetected: 0,
  riskyDestinationsBlocked: 0,
  lastBlockedDestination: "",
  lastBlockedHost: "",
  lastBlockedAt: 0
};

export const DEFAULT_STORAGE = {
  ...DEFAULT_SETTINGS,
  popunderStats: DEFAULT_STATS,
  recentActivity: []
};

export const SENSITIVITY_WINDOW_MAP = {
  low: 1000,
  medium: 2000,
  high: 2800
};

export function safeHost(url) {
  if (!url) return "—";
  try {
    return new URL(url).hostname || url;
  } catch {
    return url;
  }
}

export function normalizeDomain(raw) {
  return String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/^www\./, "")
    .split("/")[0]
    .split(":")[0];
}

export function isValidDomain(domain) {
  return /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(domain);
}

export function matchesDomain(host, list) {
  if (!host || !Array.isArray(list)) return false;
  const h = host.toLowerCase();
  return list.some(rule => {
    const norm = String(rule).trim().toLowerCase().replace(/^\*\./, "");
    return norm && (h === norm || h.endsWith("." + norm));
  });
}

export function formatRelativeTime(timestamp) {
  if (!timestamp) return "—";
  const seconds = Math.max(0, Math.floor((Date.now() - timestamp) / 1000));
  if (seconds < 5) return "Just now";
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return new Date(timestamp).toLocaleDateString();
}

export function formatExactTime(timestamp) {
  if (!timestamp) return "";
  return new Date(timestamp).toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit"
  });
}

export function getActivityMeta(type) {
  switch (type) {
    case "popunder_blocked":
      return {
        label: "Blocked unwanted popup",
        shortLabel: "Blocked Pop-up",
        category: "popup",
        icon: "shieldCheck",
        tone: "emerald",
        pillClass: "ig-pill-purple"
      };
    case "redirect_detected":
    case "redirect_prevented":
    case "redirect_blocked":
      return {
        label: "Blocked suspicious redirect",
        shortLabel: "Blocked Redirect",
        category: "redirect",
        icon: "compass",
        tone: "amber",
        pillClass: "ig-pill-warning"
      };
    case "overlay_detected":
      return {
        label: "Suspicious video overlay detected",
        shortLabel: "Video Overlay",
        category: "overlay",
        icon: "layers",
        tone: "cyan",
        pillClass: "ig-pill-gold"
      };
    case "security_warning":
      return {
        label: "Browser security warning",
        shortLabel: "Security Warning",
        category: "warning",
        icon: "shieldAlert",
        tone: "amber",
        pillClass: "ig-pill-warning"
      };
    case "intentional_navigation":
    case "trusted_navigation":
      return {
        label: "Allowed intentional navigation",
        shortLabel: "Allowed Navigation",
        category: "allowed",
        icon: "checkCircle",
        tone: "emerald",
        pillClass: "ig-pill-success"
      };
    case "blocklist_blocked":
    case "risky_click_blocked":
      return {
        label: "Blocklist rule applied",
        shortLabel: "Blocked Site",
        category: "blocked",
        icon: "ban",
        tone: "rose",
        pillClass: "ig-pill-danger"
      };
    default:
      return {
        label: "Security event recorded",
        shortLabel: "Security Event",
        category: "popup",
        icon: "shield",
        tone: "cyan",
        pillClass: "ig-pill-purple"
      };
  }
}

export function computeOverviewStats(stats = {}, activity = []) {
  const s = { ...DEFAULT_STATS, ...(stats || {}) };
  const items = Array.isArray(activity) ? activity : [];

  const popups = Number(s.popupsBlocked ?? s.blockedCount ?? 0);
  const redirects = Number(s.redirectsPrevented ?? 0);
  const overlays = Number(s.overlaysDetected ?? 0);
  const risky = Number(s.riskyDestinationsBlocked ?? 0);

  return {
    popupsBlocked: popups || items.filter(i => i.type === "popunder_blocked").length,
    redirectsPrevented:
      redirects ||
      items.filter(
        i => i.type === "redirect_detected" || i.type === "redirect_prevented" || i.type === "redirect_blocked"
      ).length,
    overlaysDetected: overlays || items.filter(i => i.type === "overlay_detected").length,
    riskyDestinationsBlocked:
      risky || items.filter(i => i.type === "blocklist_blocked" || i.type === "risky_click_blocked").length,
    lastBlockedDestination: s.lastBlockedHost || s.lastBlockedDestination || "None yet",
    lastBlockedFull: s.lastBlockedDestination || "",
    lastBlockedAt: s.lastBlockedAt || 0
  };
}

// Crisp Lucide-style inline SVG icons (no external CDN scripts, full MV3 CSP compliance)
const ICON_PATHS = {
  shieldCheck: `<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>`,
  shieldAlert: `<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M12 8v4"/><path d="M12 16h.01"/>`,
  shield: `<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>`,
  layoutDashboard: `<rect width="7" height="9" x="3" y="3" rx="1"/><rect width="7" height="5" x="14" y="3" rx="1"/><rect width="7" height="9" x="14" y="12" rx="1"/><rect width="7" height="5" x="3" y="16" rx="1"/>`,
  activity: `<path d="M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2"/>`,
  ban: `<circle cx="12" cy="12" r="10"/><path d="m4.9 4.9 14.2 14.2"/>`,
  checkCircle: `<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><path d="m9 11 3 3L22 4"/>`,
  settings: `<path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/>`,
  externalLink: `<path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>`,
  globe: `<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>`,
  layers: `<path d="m12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83Z"/><path d="m22 17.65-9.17 4.16a2 2 0 0 1-1.66 0L2 17.65"/><path d="m22 12.65-9.17 4.16a2 2 0 0 1-1.66 0L2 12.65"/>`,
  mousePointerClick: `<path d="M14 4.1 12 6"/><path d="m5.1 8-2.9-.8"/><path d="m6 12-1.9 2"/><path d="M7.2 2.2 8 5.1"/><path d="M9.037 9.69a.498.498 0 0 1 .653-.653l11 4.5a.5.5 0 0 1-.074.949l-4.349 1.041a1 1 0 0 0-.74.739l-1.04 4.35a.5.5 0 0 1-.95.074z"/>`,
  trash2: `<path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/><line x1="10" x2="10" y1="11" y2="17"/><line x1="14" x2="14" y1="11" y2="17"/>`,
  plus: `<path d="M5 12h14"/><path d="M12 5v14"/>`,
  rotateCcw: `<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/>`,
  bell: `<path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/>`,
  alertTriangle: `<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/>`,
  arrowLeft: `<path d="m12 19-7-7 7-7"/><path d="M19 12H5"/>`,
  compass: `<circle cx="12" cy="12" r="10"/><polygon points="16.24 7.76 14.12 14.12 7.76 16.24 9.88 9.88 16.24 7.76"/>`,
  search: `<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>`,
  user: `<path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>`,
  sun: `<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/>`,
  moon: `<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9z"/>`,
  zap: `<path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"/>`,
  arrowUpRight: `<path d="M7 7h10v10"/><path d="M7 17 17 7"/>`
};

export function iconSvg(name, size = 18, className = "") {
  const path = ICON_PATHS[name] || ICON_PATHS.shield;
  const cls = className ? ` class="${className}"` : "";
  return `<svg${cls} width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${path}</svg>`;
}


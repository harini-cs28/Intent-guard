import {
  DEFAULT_STORAGE,
  computeOverviewStats,
  formatRelativeTime,
  getActivityMeta,
  iconSvg,
  matchesDomain,
  safeHost
} from "./shared.js";

const $ = id => document.getElementById(id);

let settings = { ...DEFAULT_STORAGE };
let currentTab = null;

function initStaticIcons() {
  $("siteIcon").innerHTML = iconSvg("globe", 15);
  $("alertIcon").innerHTML = iconSvg("alertTriangle", 17);
  $("dashboardIcon").innerHTML = iconSvg("layoutDashboard", 16);
}

function renderStatus() {
  const enabled = Boolean(settings.enabled);
  const banner = $("statusBanner");
  const badge = $("statusBadge");

  $("enabled").checked = enabled;
  $("videoPopupProtection").checked = Boolean(settings.videoPopupProtection);
  $("popunderProtection").checked = Boolean(settings.popunderProtection);
  $("silentMode").checked = Boolean(settings.silentMode);

  banner.classList.toggle("paused", !enabled);
  $("statusIcon").innerHTML = iconSvg(enabled ? "shieldCheck" : "shieldAlert", 19);
  $("statusTitle").textContent = enabled ? "You're Protected" : "Protection Paused";
  $("statusSubtitle").textContent = enabled
    ? "Active shields guarding your browsing intent"
    : "Enable protection to guard tabs and redirects";

  badge.textContent = enabled ? "Active" : "Paused";
  badge.className = `ig-pill ${enabled ? "ig-pill-success" : "ig-pill-warning"}`;
}

function renderStatsAndActivity() {
  const overview = computeOverviewStats(settings.popunderStats, settings.recentActivity);
  $("popupsBlockedCount").textContent = String(overview.popupsBlocked);
  $("redirectsBlockedCount").textContent = String(overview.redirectsPrevented);

  const list = $("recentList");
  const empty = $("recentEmpty");
  list.innerHTML = "";

  const items = Array.isArray(settings.recentActivity) ? settings.recentActivity.slice(0, 3) : [];
  if (!items.length) {
    empty.classList.remove("hidden");
    return;
  }
  empty.classList.add("hidden");

  for (const item of items) {
    const meta = getActivityMeta(item.type);
    const li = document.createElement("li");
    li.className = "recent-item";

    const main = document.createElement("div");
    main.className = "recent-main";

    const host = document.createElement("strong");
    host.className = "recent-host";
    host.textContent = item.destinationHost || item.sourceHost || "Unknown site";

    const sub = document.createElement("span");
    sub.className = "recent-sub";
    sub.textContent = `${meta.label} · ${formatRelativeTime(item.timestamp)}`;

    main.append(host, sub);

    const pill = document.createElement("span");
    pill.className = `ig-pill ${meta.pillClass}`;
    pill.textContent = meta.shortLabel || meta.label;

    li.append(main, pill);
    list.append(li);
  }
}

function renderCurrentSite(tab) {
  const host = tab?.url && (tab.url.startsWith("http") || tab.url.startsWith("file:"))
    ? safeHost(tab.url)
    : "Browser page";
  $("siteHost").textContent = host;

  const badge = $("siteTrustBadge");
  if (tab?.url?.startsWith("http")) {
    const siteHost = safeHost(tab.url);
    if (matchesDomain(siteHost, settings.blocklist)) {
      badge.textContent = "Blocked";
      badge.className = "ig-pill ig-pill-danger";
      return;
    }
    if (matchesDomain(siteHost, settings.trustedDomains)) {
      badge.textContent = "Trusted";
      badge.className = "ig-pill ig-pill-gold";
      return;
    }
  }
  badge.classList.add("hidden");
}

async function openDashboardPage(section = "overview") {
  const baseUrl = chrome.runtime.getURL("dashboard.html");
  const targetUrl = section && section !== "overview" ? `${baseUrl}#${section}` : baseUrl;
  const existing = await chrome.tabs.query({ url: `${baseUrl}*` }).catch(() => []);
  if (existing.length > 0 && existing[0].id != null) {
    await chrome.tabs.update(existing[0].id, { active: true, url: targetUrl });
    if (existing[0].windowId != null) {
      await chrome.windows.update(existing[0].windowId, { focused: true }).catch(() => {});
    }
  } else {
    await chrome.tabs.create({ url: targetUrl });
  }
  window.close();
}

async function load() {
  initStaticIcons();
  try {
    const t = await chrome.storage.local.get("theme");
    document.documentElement.setAttribute("data-theme", t?.theme === "light" ? "light" : "dark");
  } catch (_) {}
  settings = await chrome.storage.local.get(DEFAULT_STORAGE);
  renderStatus();
  renderStatsAndActivity();

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTab = tab || null;
  renderCurrentSite(currentTab);

  if (currentTab?.id != null) {
    const alertRes = await chrome.storage.session.get(`alert_${currentTab.id}`);
    const alert = alertRes[`alert_${currentTab.id}`];
    if (alert) {
      $("alert").classList.remove("hidden");
      $("alertText").textContent = `${safeHost(alert.from)} → ${safeHost(alert.to)}`;
    }
    chrome.runtime.sendMessage({ type: "CLEAR_BADGE", tabId: currentTab.id }).catch(() => {});
  }
}

$("enabled").addEventListener("change", async e => {
  settings.enabled = e.target.checked;
  await chrome.storage.local.set({ enabled: settings.enabled });
  renderStatus();
});

$("videoPopupProtection").addEventListener("change", async e => {
  settings.videoPopupProtection = e.target.checked;
  await chrome.storage.local.set({ videoPopupProtection: settings.videoPopupProtection });
});

$("popunderProtection").addEventListener("change", async e => {
  settings.popunderProtection = e.target.checked;
  await chrome.storage.local.set({ popunderProtection: settings.popunderProtection });
});

$("silentMode").addEventListener("change", async e => {
  settings.silentMode = e.target.checked;
  await chrome.storage.local.set({ silentMode: settings.silentMode });
});

$("recover").addEventListener("click", async () => {
  if (!currentTab?.id) return;
  const res = await chrome.storage.session.get(`original_${currentTab.id}`);
  const original = res[`original_${currentTab.id}`];
  if (original?.url) {
    await chrome.tabs.update(currentTab.id, { url: original.url });
    window.close();
  }
});

$("openDashboard").addEventListener("click", () => openDashboardPage("overview"));
$("viewAllActivity").addEventListener("click", () => openDashboardPage("activity"));

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  chrome.storage.local.get(DEFAULT_STORAGE).then(updated => {
    settings = updated;
    renderStatus();
    renderStatsAndActivity();
    if (currentTab) renderCurrentSite(currentTab);
  });
});

load();

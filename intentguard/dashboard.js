import {
  DEFAULT_SETTINGS,
  DEFAULT_STATS,
  DEFAULT_STORAGE,
  SENSITIVITY_WINDOW_MAP,
  computeOverviewStats,
  formatExactTime,
  formatRelativeTime,
  getActivityMeta,
  iconSvg,
  isValidDomain,
  matchesDomain,
  normalizeDomain,
  safeHost
} from "./shared.js";

const $ = id => document.getElementById(id);

const SECTIONS = {
  overview: { label: "Overview", icon: "layoutDashboard" },
  protection: { label: "Protection", icon: "shieldCheck" },
  activity: { label: "Activity History", icon: "activity" },
  blocked: { label: "Blocked Websites", icon: "ban" },
  trusted: { label: "Trusted Websites", icon: "checkCircle" },
  settings: { label: "Settings", icon: "settings" }
};

const PROTECTION_MODULES = [
  {
    key: "videoPopupProtection",
    title: "Video Player Pop-up Blocker",
    icon: "shieldCheck",
    description: "Silently prevents and closes ad tabs triggered when clicking video players, Play/Pause, Fullscreen, or timelines."
  },
  {
    key: "popunderProtection",
    title: "Pop-under Protection",
    icon: "shield",
    description: "Detects Close, Dismiss, and Skip button interactions and closes unwanted background or pop-up tabs."
  },
  {
    key: "redirectGuard",
    title: "Redirect Guard",
    icon: "compass",
    description: "Monitors unexpected cross-domain redirects and preserves the previous page for recovery."
  },
  {
    key: "warnSuspiciousClicks",
    title: "Suspicious Click Detection",
    icon: "mousePointerClick",
    description: "Detects deceptive external links disguised as Play, Download, or Close actions."
  },
  {
    key: "detectVideoOverlays",
    title: "Video Overlay Detector",
    icon: "layers",
    description: "Inspects video players for invisible or transparent click-intercepting layers without removing player controls."
  },
  {
    key: "protectNewTabs",
    title: "Unwanted New Tab Protection",
    icon: "externalLink",
    description: "Automatically closes newly opened tabs matching your Blocked Websites list."
  }
];

let state = { ...DEFAULT_STORAGE };
let activeSection = "overview";
let activeFilter = "all";
let searchQuery = "";
let protectedTabsCount = 0;
let currentWebsiteHost = "—";
let toastTimer = null;

function showToast(message) {
  const el = $("dashboardToast");
  el.textContent = message;
  el.classList.remove("hidden");
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 2500);
}

function initIconsAndNav() {
  document.querySelectorAll(".nav-link").forEach(btn => {
    const key = btn.dataset.section;
    const meta = SECTIONS[key];
    btn.innerHTML = `${iconSvg(meta.icon, 17)}<span>${meta.label}</span>`;
    btn.addEventListener("click", () => switchSection(key));
  });

  $("headerSearchBtn").innerHTML = iconSvg("search", 17);
  $("headerNotifyBtn").insertAdjacentHTML("afterbegin", iconSvg("bell", 17));
  $("headerProfileBtn").innerHTML = iconSvg("user", 17);
  const themeBtn = $("themeToggleBtn");
  if (themeBtn) themeBtn.innerHTML = iconSvg(document.documentElement.getAttribute("data-theme") === "light" ? "moon" : "sun", 17);

  document.querySelectorAll(".feature-card-icon[data-icon]").forEach(el => {
    el.innerHTML = iconSvg(el.getAttribute("data-icon"), 34);
  });

  $("statIconPopups").innerHTML = iconSvg("shieldAlert", 15);
  $("statIconRedirects").innerHTML = iconSvg("compass", 15);
  $("statIconTabs").innerHTML = iconSvg("layers", 15);
  $("statIconTrusted").innerHTML = iconSvg("checkCircle", 15);

  $("railIconSite").innerHTML = iconSvg("globe", 14);
  $("railIconRealtime").innerHTML = iconSvg("zap", 14);
  $("railIconBlocked").innerHTML = iconSvg("ban", 14);
  $("railIconSummary").innerHTML = iconSvg("shieldCheck", 14);

  $("overviewEmptyIcon").innerHTML = iconSvg("shieldCheck", 20);
  $("activityEmptyIcon").innerHTML = iconSvg("activity", 20);
}

function initHeroEffects() {
  const shield = $("heroShieldIcon");
  if (shield) shield.innerHTML = iconSvg("shieldCheck", 150);

  const particles = $("heroParticles");
  if (particles && !particles.childElementCount) {
    for (let i = 0; i < 18; i++) {
      const p = document.createElement("i");
      p.style.left = Math.random() * 100 + "%";
      p.style.top = (30 + Math.random() * 70) + "%";
      p.style.animationDelay = (Math.random() * 5).toFixed(2) + "s";
      p.style.animationDuration = (4 + Math.random() * 4).toFixed(2) + "s";
      particles.append(p);
    }
  }

  const hero = document.querySelector(".hero-section");
  const visual = $("heroVisual");
  if (hero && visual && window.matchMedia("(pointer:fine)").matches) {
    hero.addEventListener("mousemove", e => {
      const r = hero.getBoundingClientRect();
      const x = (e.clientX - r.left) / r.width - 0.5;
      const y = (e.clientY - r.top) / r.height - 0.5;
      visual.style.transform = `translate3d(${x * 12}px, ${y * 12}px, 0)`;
      hero.style.transform = `perspective(900px) rotateY(${x * 3}deg) rotateX(${-y * 3}deg)`;
    });
    hero.addEventListener("mouseleave", () => {
      visual.style.transform = "";
      hero.style.transform = "";
    });
  }
}

function switchSection(sectionKey) {
  if (!SECTIONS[sectionKey]) sectionKey = "overview";
  activeSection = sectionKey;
  if (location.hash !== `#${sectionKey}`) {
    history.replaceState(null, "", `#${sectionKey}`);
  }

  document.querySelectorAll(".nav-link").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.section === sectionKey);
  });
  document.querySelectorAll(".dashboard-view").forEach(view => {
    view.classList.toggle("hidden", view.id !== `view-${sectionKey}`);
  });

  const stage = document.querySelector(".main-stage");
  if (stage) stage.scrollTop = 0;
  window.scrollTo(0, 0);
}

async function refreshTabTelemetry() {
  try {
    const allTabs = await chrome.tabs.query({});
    const webTabs = allTabs.filter(t => t.url && /^https?:|^file:/i.test(t.url));
    protectedTabsCount = webTabs.length;

    const nonExtensionTabs = webTabs
      .slice()
      .sort((a, b) => (b.lastAccessed || 0) - (a.lastAccessed || 0));
    const latestTab = nonExtensionTabs[0];
    currentWebsiteHost = latestTab?.url ? safeHost(latestTab.url) : "No active web tab";
  } catch {
    protectedTabsCount = 0;
    currentWebsiteHost = "—";
  }

  $("statProtectedTabs").textContent = String(protectedTabsCount);
  $("railCurrentSite").textContent = currentWebsiteHost;

  const sitePill = $("railSiteStatus");
  if (currentWebsiteHost && currentWebsiteHost !== "—" && currentWebsiteHost !== "No active web tab") {
    if (matchesDomain(currentWebsiteHost, state.blocklist)) {
      sitePill.textContent = "Blocked domain";
      sitePill.className = "glass-pill danger";
    } else if (matchesDomain(currentWebsiteHost, state.trustedDomains)) {
      sitePill.textContent = "Trusted website";
      sitePill.className = "glass-pill success";
    } else {
      sitePill.textContent = state.enabled ? "Protected in real time" : "Protection paused";
      sitePill.className = `glass-pill ${state.enabled ? "success" : "warning"}`;
    }
  } else {
    sitePill.textContent = "Open any website tab";
    sitePill.className = "glass-pill";
  }
}

function renderMasterAndSettings() {
  const enabled = Boolean(state.enabled);
  const activeCount = PROTECTION_MODULES.filter(m => Boolean(state[m.key])).length;

  $("masterToggle").checked = enabled;
  $("settingEnabled").checked = enabled;
  $("settingSilentMode").checked = Boolean(state.silentMode);
  $("settingInterceptWindowOpen").checked = Boolean(state.interceptWindowOpen);
  $("settingPopunder").checked = Boolean(state.popunderProtection);
  $("settingOnPageNotify").checked = Boolean(state.showPopunderNotifications);
  $("settingDesktopNotify").checked = Boolean(state.showDesktopNotifications);

  $("sidebarDot").classList.toggle("paused", !enabled);
  $("sidebarStatusLabel").textContent = enabled ? "Shields Online" : "Shields Paused";
  $("sidebarShieldCount").textContent = enabled
    ? `${activeCount} of ${PROTECTION_MODULES.length} modules active`
    : "Protection paused";

  const mainCard = $("mainProtectionCard");
  mainCard.classList.toggle("paused", !enabled);
  $("mainShieldIcon").innerHTML = iconSvg(enabled ? "shieldCheck" : "shieldAlert", 28);
  $("mainProtectionTitle").textContent = enabled ? "Protection Active" : "Protection Paused";
  $("mainProtectionStatusPill").textContent = enabled
    ? "Status: You're protected"
    : "Status: Protection paused";
  $("mainProtectionDesc").textContent = enabled
    ? "Unwanted pop-up tabs are automatically detected and blocked."
    : "Turn on protection to resume silent pop-up and redirect defense.";

  const sensitivity = state.sensitivity || "medium";
  document.querySelectorAll(".sensitivity-option").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.sensitivity === sensitivity);
  });

  // Right-side Real-time Protection & Summary cards
  const realtimeItems = [
    { label: "Video Pop-up Guard", on: enabled && state.videoPopupProtection },
    { label: "Pop-under Trap", on: enabled && state.popunderProtection },
    { label: "Redirect Guard", on: enabled && state.redirectGuard },
    { label: "Silent Blocking", on: enabled && state.silentMode }
  ];
  const rtList = $("railRealtimeList");
  rtList.innerHTML = "";
  for (const item of realtimeItems) {
    const li = document.createElement("li");
    const nameSpan = document.createElement("span");
    nameSpan.textContent = item.label;
    const tag = document.createElement("span");
    tag.className = `state-tag${item.on ? "" : " off"}`;
    tag.textContent = item.on ? "ON" : "OFF";
    li.append(nameSpan, tag);
    rtList.append(li);
  }

  $("summaryShields").textContent = `${enabled ? activeCount : 0} / ${PROTECTION_MODULES.length}`;
  const sec = ((Number(state.popunderWindowMs) || 2000) / 1000).toFixed(1);
  $("summaryWindow").textContent = `${sec} s`;
  $("summaryBlocklist").textContent = String((state.blocklist || []).length);
}

function renderOverviewAndAnalytics() {
  const overview = computeOverviewStats(state.popunderStats, state.recentActivity);
  const trustedCount = Array.isArray(state.trustedDomains) ? state.trustedDomains.length : 0;

  $("statPopupsBlocked").textContent = String(overview.popupsBlocked);
  $("statSuspiciousRedirects").textContent = String(overview.redirectsPrevented);
  $("statProtectedTabs").textContent = String(protectedTabsCount);
  $("statTrustedWebsites").textContent = String(trustedCount);

  $("summaryOverlays").textContent = String(overview.overlaysDetected);
  $("railLastBlocked").textContent = overview.lastBlockedDestination || "None yet";
  $("railLastBlocked").title = overview.lastBlockedFull || "";
  $("railLastBlockedTime").textContent = overview.lastBlockedAt
    ? `Blocked ${formatRelativeTime(overview.lastBlockedAt)}`
    : "No unwanted domains intercepted yet";

  // Recent Activity in Overview
  const feed = $("overviewActivityList");
  const empty = $("overviewActivityEmpty");
  feed.innerHTML = "";

  const items = Array.isArray(state.recentActivity) ? state.recentActivity : [];
  $("notifyBadge").classList.toggle("hidden", items.length === 0);

  if (!items.length) {
    empty.classList.remove("hidden");
  } else {
    empty.classList.add("hidden");
    for (const item of items.slice(0, 5)) {
      const meta = getActivityMeta(item.type);
      const row = document.createElement("div");
      row.className = "activity-feed-item";

      const left = document.createElement("div");
      left.className = "activity-left";

      const iconWrap = document.createElement("div");
      iconWrap.className = `event-icon-pill ${meta.tone}`;
      iconWrap.innerHTML = iconSvg(meta.icon, 16);

      const copy = document.createElement("div");
      copy.className = "activity-text";
      const domainEl = document.createElement("strong");
      domainEl.textContent = item.destinationHost || item.sourceHost || "Unknown website";
      const descEl = document.createElement("small");
      descEl.textContent = meta.label;
      copy.append(domainEl, descEl);

      left.append(iconWrap, copy);

      const timeEl = document.createElement("span");
      timeEl.className = "activity-time";
      timeEl.textContent = formatRelativeTime(item.timestamp);
      timeEl.title = formatExactTime(item.timestamp);

      row.append(left, timeEl);
      feed.append(row);
    }
  }

  // Notifications popover list
  const popList = $("popoverList");
  const popEmpty = $("popoverEmpty");
  popList.innerHTML = "";
  if (!items.length) {
    popEmpty.classList.remove("hidden");
  } else {
    popEmpty.classList.add("hidden");
    for (const item of items.slice(0, 4)) {
      const meta = getActivityMeta(item.type);
      const box = document.createElement("div");
      box.className = "popover-item";
      const title = document.createElement("strong");
      title.textContent = `${meta.shortLabel}: ${item.destinationHost || item.sourceHost || "Unknown"}`;
      const sub = document.createElement("small");
      sub.textContent = `${formatRelativeTime(item.timestamp)} · ${item.triggerLabel || meta.label}`;
      box.append(title, sub);
      popList.append(box);
    }
  }
}

function renderProtectionGrid() {
  const grid = $("protectionGrid");
  grid.innerHTML = "";

  for (const mod of PROTECTION_MODULES) {
    const isOn = Boolean(state[mod.key]);
    const card = document.createElement("article");
    card.className = "glass-panel module-card";

    const top = document.createElement("div");
    top.className = "module-top";

    const titleGroup = document.createElement("div");
    titleGroup.className = "module-title-group";

    const iconBox = document.createElement("div");
    iconBox.className = "module-icon-box";
    iconBox.innerHTML = iconSvg(mod.icon, 19);

    const titleCopy = document.createElement("div");
    const h3 = document.createElement("h3");
    h3.textContent = mod.title;
    const pill = document.createElement("span");
    pill.className = `glass-pill ${isOn ? "success" : "warning"}`;
    pill.textContent = isOn ? "Enabled" : "Disabled";
    titleCopy.append(h3, pill);

    titleGroup.append(iconBox, titleCopy);

    const label = document.createElement("label");
    label.className = "liquid-switch";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.checked = isOn;
    input.setAttribute("aria-label", mod.title);
    input.addEventListener("change", async () => {
      state[mod.key] = input.checked;
      await chrome.storage.local.set({ [mod.key]: input.checked });
      renderProtectionGrid();
      renderMasterAndSettings();
      showToast(`${mod.title} ${input.checked ? "enabled" : "disabled"}`);
    });
    const track = document.createElement("span");
    track.className = "liquid-switch-track";
    label.append(input, track);

    top.append(titleGroup, label);

    const desc = document.createElement("p");
    desc.textContent = mod.description;

    card.append(top, desc);
    grid.append(card);
  }
}

function renderActivityHistory() {
  const tbody = $("activityTableBody");
  const table = $("activityTable");
  const empty = $("activityEmpty");
  tbody.innerHTML = "";

  const allItems = Array.isArray(state.recentActivity) ? state.recentActivity : [];
  const filtered = allItems.filter(item => {
    const meta = getActivityMeta(item.type);
    if (activeFilter !== "all" && meta.category !== activeFilter) return false;
    if (searchQuery) {
      const hay = `${item.destinationHost || ""} ${item.destinationUrl || ""} ${item.sourceHost || ""} ${item.triggerLabel || ""} ${meta.label}`.toLowerCase();
      if (!hay.includes(searchQuery)) return false;
    }
    return true;
  });

  if (!filtered.length) {
    table.classList.add("hidden");
    empty.classList.remove("hidden");
    return;
  }
  table.classList.remove("hidden");
  empty.classList.add("hidden");

  for (const item of filtered) {
    const meta = getActivityMeta(item.type);
    const tr = document.createElement("tr");

    const tdEvent = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = `glass-pill ${meta.tone === "rose" ? "danger" : meta.tone === "amber" ? "warning" : meta.tone === "emerald" ? "success" : ""}`;
    badge.innerHTML = `${iconSvg(meta.icon, 13)}<span>${meta.shortLabel}</span>`;
    tdEvent.append(badge);

    const tdDest = document.createElement("td");
    const destMain = document.createElement("div");
    destMain.className = "cell-primary";
    destMain.textContent = item.destinationHost || "Unknown";
    const destSub = document.createElement("div");
    destSub.className = "cell-secondary";
    destSub.textContent = item.destinationUrl || "";
    destSub.title = item.destinationUrl || "";
    tdDest.append(destMain, destSub);

    const tdOrigin = document.createElement("td");
    const originMain = document.createElement("div");
    originMain.className = "cell-primary";
    originMain.textContent = item.sourceHost || "Current tab";
    const originSub = document.createElement("div");
    originSub.className = "cell-secondary";
    originSub.textContent = item.triggerLabel || meta.label;
    tdOrigin.append(originMain, originSub);

    const tdTime = document.createElement("td");
    const timeMain = document.createElement("div");
    timeMain.className = "cell-primary";
    timeMain.textContent = formatRelativeTime(item.timestamp);
    const timeSub = document.createElement("div");
    timeSub.className = "cell-secondary";
    timeSub.textContent = formatExactTime(item.timestamp);
    tdTime.append(timeMain, timeSub);

    tr.append(tdEvent, tdDest, tdOrigin, tdTime);
    tbody.append(tr);
  }
}

function renderDomainList({ listKey, listElId, emptyElId, pillElId, iconName }) {
  const domains = Array.isArray(state[listKey]) ? state[listKey] : [];
  const listEl = $(listElId);
  const emptyEl = $(emptyElId);
  const pillEl = $(pillElId);

  pillEl.textContent = `${domains.length} ${domains.length === 1 ? "domain" : "domains"}`;
  listEl.innerHTML = "";

  if (!domains.length) {
    emptyEl.classList.remove("hidden");
    return;
  }
  emptyEl.classList.add("hidden");

  domains.forEach((domain, idx) => {
    const li = document.createElement("li");
    li.className = "glass-domain-item";

    const label = document.createElement("div");
    label.className = "domain-label";
    label.innerHTML = iconSvg(iconName, 16);
    const span = document.createElement("span");
    span.textContent = domain;
    label.append(span);

    const removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "glass-btn danger";
    removeBtn.innerHTML = `${iconSvg("trash2", 14)}<span>Remove</span>`;
    removeBtn.addEventListener("click", async () => {
      const next = domains.filter((_, i) => i !== idx);
      state[listKey] = next;
      await chrome.storage.local.set({ [listKey]: next });
      renderAllLists();
      renderOverviewAndAnalytics();
      renderMasterAndSettings();
      await refreshTabTelemetry();
      showToast(`Removed ${domain}`);
    });

    li.append(label, removeBtn);
    listEl.append(li);
  });
}

function renderAllLists() {
  renderDomainList({
    listKey: "blocklist",
    listElId: "blockedList",
    emptyElId: "blockedEmpty",
    pillElId: "blockedCountPill",
    iconName: "ban"
  });
  renderDomainList({
    listKey: "trustedDomains",
    listElId: "trustedList",
    emptyElId: "trustedEmpty",
    pillElId: "trustedCountPill",
    iconName: "checkCircle"
  });
}

function renderAll() {
  renderMasterAndSettings();
  renderOverviewAndAnalytics();
  renderProtectionGrid();
  renderActivityHistory();
  renderAllLists();
}

async function addDomainTo({ inputId, feedbackId, listKey, oppositeKey }) {
  const feedback = $(feedbackId);
  const domain = normalizeDomain($(inputId).value);
  feedback.classList.add("hidden");

  if (!domain || !isValidDomain(domain)) {
    feedback.textContent = "Please enter a valid domain name (for example: example.com).";
    feedback.classList.remove("hidden");
    return;
  }

  const current = Array.isArray(state[listKey]) ? [...state[listKey]] : [];
  if (current.includes(domain)) {
    feedback.textContent = `${domain} is already listed.`;
    feedback.classList.remove("hidden");
    return;
  }

  current.push(domain);
  const updates = { [listKey]: current };

  const opposite = Array.isArray(state[oppositeKey]) ? state[oppositeKey] : [];
  if (opposite.includes(domain)) {
    updates[oppositeKey] = opposite.filter(item => item !== domain);
    state[oppositeKey] = updates[oppositeKey];
  }

  state[listKey] = current;
  await chrome.storage.local.set(updates);
  $(inputId).value = "";
  renderAllLists();
  renderOverviewAndAnalytics();
  renderMasterAndSettings();
  await refreshTabTelemetry();
  showToast(`Added ${domain}`);
}

async function clearAllActivity() {
  await chrome.runtime.sendMessage({ type: "CLEAR_PROTECTION_ACTIVITY" });
  state.popunderStats = { ...DEFAULT_STATS };
  state.recentActivity = [];
  renderOverviewAndAnalytics();
  renderActivityHistory();
  showToast("Activity history cleared");
}

function applyTheme(theme) {
  const t = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", t);
  const btn = $("themeToggleBtn");
  if (btn) {
    btn.innerHTML = iconSvg(t === "light" ? "moon" : "sun", 17);
    btn.title = t === "light" ? "Switch to dark theme" : "Switch to light theme";
  }
}

async function initTheme() {
  let theme = "dark";
  try {
    const stored = await chrome.storage.local.get("theme");
    if (stored?.theme === "light" || stored?.theme === "dark") theme = stored.theme;
  } catch (_) {}
  applyTheme(theme);
  const btn = $("themeToggleBtn");
  if (btn) {
    btn.addEventListener("click", async () => {
      const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
      applyTheme(next);
      try { await chrome.storage.local.set({ theme: next }); } catch (_) {}
    });
  }
}

async function init() {
  await initTheme();
  initIconsAndNav();
  initHeroEffects();
  const initialHash = location.hash.replace(/^#/, "");
  if (SECTIONS[initialHash]) switchSection(initialHash);

  state = await chrome.storage.local.get(DEFAULT_STORAGE);
  await refreshTabTelemetry();
  renderAll();
  const stage = document.querySelector(".main-stage");
  if (stage) stage.scrollTop = 0;
  window.scrollTo(0, 0);
}

// Header controls
$("headerSearchBtn").addEventListener("click", () => {
  const wrap = $("headerSearchWrap");
  wrap.classList.toggle("hidden");
  if (!wrap.classList.contains("hidden")) {
    $("globalSearchInput").focus();
  }
});

$("globalSearchInput").addEventListener("input", e => {
  searchQuery = e.target.value.trim().toLowerCase();
  $("activitySearchInput").value = e.target.value;
  if (searchQuery && activeSection === "overview") {
    switchSection("activity");
  }
  renderActivityHistory();
});

$("headerNotifyBtn").addEventListener("click", e => {
  e.stopPropagation();
  $("notifyPopover").classList.toggle("hidden");
});

document.addEventListener("click", e => {
  const pop = $("notifyPopover");
  if (!pop.classList.contains("hidden") && !e.target.closest(".notify-anchor")) {
    pop.classList.add("hidden");
  }
});

$("popoverViewAllBtn").addEventListener("click", () => {
  $("notifyPopover").classList.add("hidden");
  switchSection("activity");
});

$("headerProfileBtn").addEventListener("click", () => {
  switchSection("settings");
});

// Master & Settings Toggles
$("masterToggle").addEventListener("change", async e => {
  state.enabled = e.target.checked;
  await chrome.storage.local.set({ enabled: state.enabled });
  renderMasterAndSettings();
  await refreshTabTelemetry();
  showToast(state.enabled ? "IntentGuard protection active" : "IntentGuard protection paused");
});

$("settingEnabled").addEventListener("change", async e => {
  state.enabled = e.target.checked;
  await chrome.storage.local.set({ enabled: state.enabled });
  renderMasterAndSettings();
  await refreshTabTelemetry();
});

$("settingSilentMode").addEventListener("change", async e => {
  state.silentMode = e.target.checked;
  await chrome.storage.local.set({ silentMode: state.silentMode });
  renderMasterAndSettings();
  showToast(state.silentMode ? "Silent Blocking Mode enabled" : "Silent Blocking Mode disabled");
});

$("settingInterceptWindowOpen").addEventListener("change", async e => {
  state.interceptWindowOpen = e.target.checked;
  await chrome.storage.local.set({ interceptWindowOpen: state.interceptWindowOpen });
  showToast("window.open() interception updated");
});

$("settingPopunder").addEventListener("change", async e => {
  state.popunderProtection = e.target.checked;
  await chrome.storage.local.set({ popunderProtection: state.popunderProtection });
  renderProtectionGrid();
  renderMasterAndSettings();
});

$("settingOnPageNotify").addEventListener("change", async e => {
  state.showPopunderNotifications = e.target.checked;
  await chrome.storage.local.set({ showPopunderNotifications: state.showPopunderNotifications });
  showToast("Notification setting saved");
});

$("settingDesktopNotify").addEventListener("change", async e => {
  state.showDesktopNotifications = e.target.checked;
  await chrome.storage.local.set({ showDesktopNotifications: state.showDesktopNotifications });
  showToast("Desktop notification setting saved");
});

$("sensitivityOptions").addEventListener("click", async e => {
  const btn = e.target.closest(".sensitivity-option");
  if (!btn) return;
  const level = btn.dataset.sensitivity;
  const windowMs = SENSITIVITY_WINDOW_MAP[level] || 2000;
  state.sensitivity = level;
  state.popunderWindowMs = windowMs;
  await chrome.storage.local.set({ sensitivity: level, popunderWindowMs: windowMs });
  renderMasterAndSettings();
  showToast(`Sensitivity set to ${level}`);
});

$("overviewViewAllBtn").addEventListener("click", () => switchSection("activity"));
$("railConfigureBtn").addEventListener("click", () => switchSection("protection"));

$("activityFilters").addEventListener("click", e => {
  const pill = e.target.closest(".filter-pill");
  if (!pill) return;
  activeFilter = pill.dataset.filter;
  document.querySelectorAll(".filter-pill").forEach(el => {
    el.classList.toggle("active", el === pill);
  });
  renderActivityHistory();
});

$("activitySearchInput").addEventListener("input", e => {
  searchQuery = e.target.value.trim().toLowerCase();
  $("globalSearchInput").value = e.target.value;
  renderActivityHistory();
});

$("clearActivityBtn").addEventListener("click", clearAllActivity);
$("settingsClearHistoryBtn").addEventListener("click", clearAllActivity);

$("resetSettingsBtn").addEventListener("click", async () => {
  const res = await chrome.runtime.sendMessage({ type: "RESET_SETTINGS" });
  state = { ...state, ...(res?.settings || DEFAULT_SETTINGS) };
  renderAll();
  await refreshTabTelemetry();
  showToast("Settings restored to defaults");
});

$("blockedForm").addEventListener("submit", e => {
  e.preventDefault();
  addDomainTo({
    inputId: "blockedInput",
    feedbackId: "blockedFeedback",
    listKey: "blocklist",
    oppositeKey: "trustedDomains"
  });
});

$("trustedForm").addEventListener("submit", e => {
  e.preventDefault();
  addDomainTo({
    inputId: "trustedInput",
    feedbackId: "trustedFeedback",
    listKey: "trustedDomains",
    oppositeKey: "blocklist"
  });
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  chrome.storage.local.get(DEFAULT_STORAGE).then(async updated => {
    state = updated;
    await refreshTabTelemetry();
    renderAll();
  });
});

// Live tab telemetry updates for Protected Tabs and Current Website
if (chrome.tabs?.onCreated) chrome.tabs.onCreated.addListener(() => refreshTabTelemetry());
if (chrome.tabs?.onRemoved) chrome.tabs.onRemoved.addListener(() => refreshTabTelemetry());
if (chrome.tabs?.onUpdated) {
  chrome.tabs.onUpdated.addListener((_id, changeInfo) => {
    if (changeInfo.url || changeInfo.status === "complete") refreshTabTelemetry();
  });
}

init();

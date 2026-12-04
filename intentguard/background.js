// IntentGuard background service worker (Manifest V3)
const DEFAULT_BLOCKLIST = [
  // Add exact hostnames here, for example: "unwanted-example.test"
];

const DEFAULTS = {
  enabled: true,
  blocklist: DEFAULT_BLOCKLIST,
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

const DEFAULT_STATS = {
  blockedCount: 0,
  popupsBlocked: 0,
  redirectsPrevented: 0,
  overlaysDetected: 0,
  riskyDestinationsBlocked: 0,
  lastBlockedDestination: "",
  lastBlockedHost: "",
  lastBlockedAt: 0
};

const MAX_ACTIVITY_ITEMS = 100;
const BLANK_TAB_GRACE_MS = 1500;
const NOOPENER_FALLBACK_WINDOW_MS = 500;
const INTENTIONAL_TRANSITIONS = new Set([
  "typed",
  "auto_bookmark",
  "generated",
  "keyword",
  "keyword_generated",
  "reload",
  "form_submit"
]);
// Generic ad / redirect keyword heuristic (no specific advertising domains hardcoded).
// This is only ONE signal; primary detection is interaction + openerTabId + timing based.
const AD_HEURISTIC_RE = /(?:^|[./_?&-])(ads?|adserv(?:er|ice)?|ad-simulation|pop(up|under)?|click(id|track)?|track(er|ing)?|promo|offer|aff(iliate)?|redirect|banner|sponsor)(?:$|[./_?=&-])/i;

let cachedSettings = { ...DEFAULTS };
let storageWriteQueue = Promise.resolve();

const pendingNavigations = new Map();
const expectedNavigations = new Map();
const recentProtectedInteractions = new Map();
const suspectTabs = new Map();
const recentCreatedTabs = new Map();
const navigationTargets = new Map();
const handledBlockedTabs = new Set();
const allowedIntentionalTabs = new Set();
const recentRestores = new Map();
// Active same-tab suspicious redirect chains: tabId -> { originalUrl, expiresAt, recorded:Set }
const redirectChains = new Map();

function clampWindowMs(value) {
  const num = Number(value);
  if (!Number.isFinite(num)) return DEFAULTS.popunderWindowMs;
  return Math.min(3000, Math.max(1000, Math.round(num)));
}

async function getSettings() {
  try {
    const stored = await chrome.storage.local.get(DEFAULTS);
    cachedSettings = {
      ...DEFAULTS,
      ...stored,
      blocklist: Array.isArray(stored.blocklist) ? stored.blocklist : [],
      trustedDomains: Array.isArray(stored.trustedDomains) ? stored.trustedDomains : [],
      popunderWindowMs: clampWindowMs(stored.popunderWindowMs)
    };
  } catch (error) {
    console.warn("[IntentGuard] Failed to read settings:", error);
  }
  return cachedSettings;
}

getSettings().catch(() => {});

function hostname(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function isProtectedBrowserUrl(url) {
  if (!url) return false;
  const normalized = String(url).trim().toLowerCase();
  return (
    normalized.startsWith("chrome://") ||
    normalized.startsWith("chrome-search://") ||
    normalized.startsWith("edge://") ||
    normalized.startsWith("brave://") ||
    normalized.startsWith("devtools://") ||
    normalized.startsWith("view-source:") ||
    normalized === "about:newtab" ||
    normalized === "about:home"
  );
}

// IntentGuard's own extension pages (dashboard.html, popup.html) are always intentional.
const SELF_EXTENSION_ID = chrome.runtime.id;
function isOwnExtensionUrl(url) {
  if (!url) return false;
  try {
    const u = new URL(url);
    return u.protocol === "chrome-extension:" && u.host === SELF_EXTENSION_ID;
  } catch {
    return false;
  }
}

// A chrome-extension:// URL belonging to a DIFFERENT extension (e.g. a third-party
// ad / "site_status_block_page" tab). Only unwanted when correlated with a suspicious
// interaction on the originating tab — never blocked globally.
function isOtherExtensionUrl(url) {
  if (!url) return false;
  try {
    const u = new URL(url);
    return u.protocol === "chrome-extension:" && !!u.host && u.host !== SELF_EXTENSION_ID;
  } catch {
    return false;
  }
}

function isBlankOrPendingUrl(url) {
  if (!url) return true;
  const normalized = String(url).trim().toLowerCase();
  return normalized === "" || normalized === "about:blank" || normalized === "about:blank#blocked";
}

// A navigation whose SOURCE is a new-tab / blank page is always user-initiated
// (typed URL or a link opened in a fresh tab) — never a scripted same-tab redirect.
function isNewTabPage(url) {
  if (!url) return false;
  const n = String(url).trim().toLowerCase();
  return (
    n === "about:blank" ||
    n === "about:newtab" ||
    n === "about:home" ||
    n.startsWith("chrome://newtab") ||
    n.startsWith("chrome://new-tab-page") ||
    n.startsWith("edge://newtab") ||
    n.startsWith("brave://newtab")
  );
}

async function clearTabAlert(tabId) {
  await chrome.storage.session.remove([`alert_${tabId}`]).catch(() => {});
}

// Chrome certificate / privacy warning destinations, only where webNavigation exposes them.
// We never bypass Chrome validation — this is detection/reporting only.
function isSecurityWarningUrl(url) {
  if (!url) return false;
  const n = String(url).trim().toLowerCase();
  return (
    n.startsWith("chrome-error://") ||
    n.startsWith("chrome://certificate") ||
    n.startsWith("edge-error://") ||
    n.startsWith("brave-error://")
  );
}

function matchesDomainList(host, list) {
  return !!host && (list || []).some(rule => {
    const normalized = String(rule).trim().toLowerCase().replace(/^\*\./, "");
    return normalized && (host === normalized || host.endsWith("." + normalized));
  });
}

function isBlockedHost(host, blocklist) {
  return matchesDomainList(host, blocklist);
}

function isTrustedHost(host, trustedDomains) {
  return matchesDomainList(host, trustedDomains);
}

function isStrongAdEvidence(targetUrl, settings) {
  if (!targetUrl) return false;
  const destHost = hostname(targetUrl);
  if (isBlockedHost(destHost, settings.blocklist)) return true;
  if (isTrustedHost(destHost, settings.trustedDomains)) return false;
  return AD_HEURISTIC_RE.test(targetUrl);
}

// Universal "unwanted destination" test — never tied to a single URL/domain.
// A destination is suspicious when it is blocklisted, matches ad/redirect heuristics,
// or is a third-party extension page. Trusted destinations and IntentGuard/browser
// internal pages are never suspicious. A domain change alone is NOT sufficient.
function isSuspiciousDestination(targetUrl, settings) {
  if (!targetUrl) return false;
  if (isProtectedBrowserUrl(targetUrl) || isOwnExtensionUrl(targetUrl)) return false;
  if (isTrustedHost(hostname(targetUrl), settings.trustedDomains)) return false;
  if (isBlockedHost(hostname(targetUrl), settings.blocklist)) return true;
  if (isOtherExtensionUrl(targetUrl)) return true;
  return AD_HEURISTIC_RE.test(targetUrl);
}

function enqueueStorageWrite(task) {
  storageWriteQueue = storageWriteQueue
    .then(task)
    .catch(error => console.warn("[IntentGuard] Storage update failed:", error));
  return storageWriteQueue;
}

function recordSecurityEvent(entry) {
  const now = Date.now();
  const type = entry.type || "popunder_blocked";
  const destUrl = entry.destinationUrl || "";
  const destHost = entry.destinationHost || hostname(destUrl) || (isBlankOrPendingUrl(destUrl) ? "about:blank" : destUrl);

  return enqueueStorageWrite(async () => {
    const stored = await chrome.storage.local.get({
      popunderStats: DEFAULT_STATS,
      recentActivity: []
    });
    const prevStats = { ...DEFAULT_STATS, ...(stored.popunderStats || {}) };
    const nextStats = { ...prevStats };

    if (type === "popunder_blocked") {
      nextStats.blockedCount = (Number(prevStats.blockedCount) || 0) + 1;
      nextStats.popupsBlocked = (Number(prevStats.popupsBlocked ?? prevStats.blockedCount) || 0) + 1;
      nextStats.lastBlockedDestination = destUrl || destHost;
      nextStats.lastBlockedHost = destHost;
      nextStats.lastBlockedAt = now;
    } else if (type === "redirect_detected" || type === "redirect_prevented" || type === "redirect_blocked") {
      nextStats.redirectsPrevented = (Number(prevStats.redirectsPrevented) || 0) + 1;
    } else if (type === "overlay_detected") {
      nextStats.overlaysDetected = (Number(prevStats.overlaysDetected) || 0) + 1;
    } else if (type === "blocklist_blocked" || type === "risky_click_blocked") {
      nextStats.riskyDestinationsBlocked = (Number(prevStats.riskyDestinationsBlocked) || 0) + 1;
      nextStats.lastBlockedDestination = destUrl || destHost;
      nextStats.lastBlockedHost = destHost;
      nextStats.lastBlockedAt = now;
    }
    // Note: intentional_navigation and trusted_navigation NEVER increment blocked/suspicious counts.

    const prevActivity = Array.isArray(stored.recentActivity) ? stored.recentActivity : [];
    const nextActivity = [
      {
        id: `${now}-${Math.random().toString(36).slice(2, 7)}`,
        timestamp: now,
        ...entry,
        destinationHost: destHost
      },
      ...prevActivity
    ].slice(0, MAX_ACTIVITY_ITEMS);

    await chrome.storage.local.set({
      popunderStats: nextStats,
      recentActivity: nextActivity
    });
  });
}

function recordPopunderBlock(destinationUrl, interaction) {
  const destHost = hostname(destinationUrl) || (isBlankOrPendingUrl(destinationUrl) ? "about:blank" : destinationUrl);
  const displayDest = isBlankOrPendingUrl(destinationUrl) ? "about:blank (blank popup)" : destinationUrl;

  return recordSecurityEvent({
    type: "popunder_blocked",
    destinationUrl: displayDest,
    destinationHost: destHost,
    sourceHost: interaction?.pageHost || "",
    triggerLabel: interaction?.details?.label || interaction?.details?.reason || "Video / Dismiss interaction"
  });
}

function clearSuspectTab(tabId) {
  const entry = suspectTabs.get(tabId);
  if (entry?.timerId) clearTimeout(entry.timerId);
  suspectTabs.delete(tabId);
}

function getValidExpectedNavigation(openerTabId) {
  if (openerTabId == null) return null;
  const expected = expectedNavigations.get(openerTabId);
  if (!expected) return null;
  if (expected.expiresAt < Date.now()) {
    expectedNavigations.delete(openerTabId);
    return null;
  }
  return expected;
}

function isExpectedForOpener(openerTabId, targetUrl, interactionReceivedAt = 0) {
  const expected = getValidExpectedNavigation(openerTabId);
  if (!expected) return false;
  if (expected.timestamp < interactionReceivedAt) return false;
  if (!targetUrl || isBlankOrPendingUrl(targetUrl)) return !!expected.opensNewTab;
  return expected.destinationHost === hostname(targetUrl) || expected.url === targetUrl;
}

function isInteractionFeatureEnabled(interaction, settings) {
  if (!interaction) return false;
  if (interaction.kind === "dismiss_button") return Boolean(settings.popunderProtection);
  if (interaction.kind === "website_element") return Boolean(settings.popunderProtection || settings.videoPopupProtection);
  return Boolean(settings.videoPopupProtection);
}

// Classification Engine:
// Returns "INTENTIONAL_NAVIGATION" | "SUSPECTED_POPUP" | "CONFIRMED_UNWANTED_POPUP"
function classifyTabAttempt({ openerTabId, targetUrl, interaction, settings }) {
  // Browser-internal pages and IntentGuard's own pages are always intentional.
  if (isProtectedBrowserUrl(targetUrl)) {
    return "INTENTIONAL_NAVIGATION";
  }
  if (isOwnExtensionUrl(targetUrl)) {
    return "INTENTIONAL_NAVIGATION";
  }

  const destHost = hostname(targetUrl);
  if (isBlockedHost(destHost, settings.blocklist)) {
    return "CONFIRMED_UNWANTED_POPUP";
  }

  if (isTrustedHost(destHost, settings.trustedDomains)) {
    return "INTENTIONAL_NAVIGATION";
  }

  const expected = getValidExpectedNavigation(openerTabId);
  if (expected && expected.userInitiatedNavigation) {
    if (!interaction || expected.timestamp >= interaction.receivedAt) {
      if (!targetUrl || isBlankOrPendingUrl(targetUrl)) {
        if (expected.opensNewTab) return "INTENTIONAL_NAVIGATION";
      } else if (expected.destinationHost === destHost || expected.url === targetUrl) {
        return "INTENTIONAL_NAVIGATION";
      }
    }
  }

  // Universal secondary-tab rule (no domain list): if the opener's click was an intended
  // SAME-TAB navigation (opensNewTab=false) and a CHILD tab opens to a DIFFERENT host, that
  // child is an unwanted secondary tab — the user's action was same-tab, so a cross-host
  // child is unexpected. Blank children fall through to the suspect path and are re-checked
  // when they navigate to their final URL.
  if (
    expected &&
    expected.userInitiatedNavigation &&
    !expected.opensNewTab &&
    expected.destinationHost &&
    !isBlankOrPendingUrl(targetUrl) &&
    expected.destinationHost !== destHost
  ) {
    return "CONFIRMED_UNWANTED_POPUP";
  }

  // Without a recent non-navigation interaction, never close a newly opened tab
  // just because its domain differs or it is not in trustedDomains.
  if (!interaction || !isInteractionFeatureEnabled(interaction, settings)) {
    return "INTENTIONAL_NAVIGATION";
  }

  if (isTrustedHost(interaction.pageHost, settings.trustedDomains)) {
    return "INTENTIONAL_NAVIGATION";
  }

  if (isBlankOrPendingUrl(targetUrl)) {
    return "SUSPECTED_POPUP";
  }

  // A third-party extension page (e.g. an ad / "site_status_block_page" tab) opened as a
  // child tab right after a video-player or dismiss-button interaction on the opener is an
  // unwanted popup. Normal browsing (no such interaction) stays allowed.
  if (isOtherExtensionUrl(targetUrl)) {
    if (interaction.kind === "dismiss_button" || interaction.isVideoPlayer || interaction.kind === "website_element") {
      return "CONFIRMED_UNWANTED_POPUP";
    }
    return "INTENTIONAL_NAVIGATION";
  }

  // Video player / video controls / deceptive close buttons have strong popup correlation
  // when they trigger an unannounced new tab instead of a user-clicked <a> link.
  if (interaction.kind === "dismiss_button" || interaction.isVideoPlayer) {
    return "CONFIRMED_UNWANTED_POPUP";
  }

  // Scenario C / download buttons: block only with real ad/unwanted evidence, or when the
  // control sits over the video player. Legitimate downloads and download-server links
  // (non-suspicious destinations) are always allowed.
  if (interaction.kind === "website_element" || interaction.kind === "download_button") {
    if (interaction.details?.overVideo || isSuspiciousDestination(targetUrl, settings)) {
      return "CONFIRMED_UNWANTED_POPUP";
    }
    return "INTENTIONAL_NAVIGATION";
  }

  // Generic click anywhere on the page: only block when the child tab's destination has
  // real ad/unwanted evidence. Ordinary clicks that open normal sites stay allowed.
  if (interaction.kind === "page_click") {
    return isSuspiciousDestination(targetUrl, settings)
      ? "CONFIRMED_UNWANTED_POPUP"
      : "INTENTIONAL_NAVIGATION";
  }

  return "INTENTIONAL_NAVIGATION";
}

function findMatchingProtectedInteraction(newTab) {
  const now = Date.now();
  const candidateUrl = newTab.pendingUrl || newTab.url || "";
  if (isProtectedBrowserUrl(candidateUrl) || isOwnExtensionUrl(candidateUrl)) return null;

  const navTarget = navigationTargets.get(newTab.id);
  const effectiveOpenerId = newTab.openerTabId ?? navTarget?.sourceTabId ?? null;

  if (effectiveOpenerId != null) {
    const direct = recentProtectedInteractions.get(effectiveOpenerId);
    if (direct && now <= direct.expiresAt) return direct;
    if (direct && now > direct.expiresAt) recentProtectedInteractions.delete(effectiveOpenerId);
    return null;
  }

  // Tight fallback only when Chrome omits openerTabId AND there is no intentional navigation.
  if (newTab.windowId != null) {
    for (const [tabId, interaction] of recentProtectedInteractions.entries()) {
      if (now > interaction.expiresAt) {
        recentProtectedInteractions.delete(tabId);
        continue;
      }
      if (
        interaction.windowId === newTab.windowId &&
        interaction.wasActiveTab &&
        now - interaction.receivedAt <= NOOPENER_FALLBACK_WINDOW_MS
      ) {
        return interaction;
      }
    }
  }
  return null;
}

async function closePopunderTab(blockedTabId, openerTabId, destinationUrl, interaction, settings) {
  if (blockedTabId == null || blockedTabId === openerTabId || blockedTabId === interaction?.tabId) return;
  if (handledBlockedTabs.has(blockedTabId)) return;

  handledBlockedTabs.add(blockedTabId);
  clearSuspectTab(blockedTabId);

  const existingTab = await chrome.tabs.get(blockedTabId).catch(() => null);
  if (!existingTab) {
    handledBlockedTabs.delete(blockedTabId);
    return;
  }

  const resolvedUrl = destinationUrl || existingTab.pendingUrl || existingTab.url || "";
  if (isProtectedBrowserUrl(resolvedUrl) || isOwnExtensionUrl(resolvedUrl)) {
    handledBlockedTabs.delete(blockedTabId);
    return;
  }
  // Never close a tab solely because it is still about:blank — wait for its real destination.
  if (!resolvedUrl || isBlankOrPendingUrl(resolvedUrl)) {
    handledBlockedTabs.delete(blockedTabId);
    return;
  }

  const destHost = hostname(resolvedUrl);
  if (isTrustedHost(destHost, settings.trustedDomains) && !isBlockedHost(destHost, settings.blocklist)) {
    handledBlockedTabs.delete(blockedTabId);
    return;
  }

  setTimeout(() => handledBlockedTabs.delete(blockedTabId), 10000);

  console.debug("[IntentGuard Debug] closePopunderTab removing", { ts: Date.now(), blockedTabId, openerTabId, resolvedUrl });
  try {
    await chrome.tabs.remove(blockedTabId);
    console.debug("[IntentGuard Debug] closePopunderTab removed OK", { ts: Date.now(), blockedTabId });
  } catch (error) {
    console.warn("[IntentGuard Debug] Failed to remove suspicious tab:", error);
    return;
  }

  const safeOpenerId = openerTabId ?? interaction?.tabId;
  if (safeOpenerId != null && safeOpenerId !== blockedTabId) {
    const openerTab = await chrome.tabs.get(safeOpenerId).catch(() => null);
    if (openerTab && !openerTab.active) {
      await chrome.tabs.update(safeOpenerId, { active: true }).catch(() => {});
    }
  }

  await recordPopunderBlock(resolvedUrl, interaction);

  // Notify the originating page that an unwanted tab was blocked and it is safe.
  // Sent regardless of silentMode: this is a post-block safety confirmation.
  if (safeOpenerId != null && safeOpenerId !== blockedTabId) {
    chrome.tabs.sendMessage(
      safeOpenerId,
      {
        type: "POPUNDER_BLOCKED_NOTIFY",
        destination: resolvedUrl,
        host: destHost
      },
      { frameId: 0 }
    ).catch(() => {});
  }
}

async function recordIntentionalTabOnce(tabId, targetUrl, sourceHost, label) {
  if (allowedIntentionalTabs.has(tabId)) return;
  allowedIntentionalTabs.add(tabId);
  setTimeout(() => allowedIntentionalTabs.delete(tabId), 10000);

  await recordSecurityEvent({
    type: "intentional_navigation",
    destinationUrl: targetUrl,
    destinationHost: hostname(targetUrl),
    sourceHost: sourceHost || "",
    triggerLabel: label || "User link click"
  });
}

async function evaluateCreatedTab(newTab, settings) {
  if (!settings.enabled || newTab?.id == null) return;

  let candidateUrl = newTab.pendingUrl || newTab.url || "";
  // If the child was created blank, re-fetch once so we evaluate its CURRENT url/opener.
  if (!candidateUrl || isBlankOrPendingUrl(candidateUrl)) {
    const fresh = await chrome.tabs.get(newTab.id).catch(() => null);
    if (!fresh) return;
    newTab = fresh;
    candidateUrl = fresh.pendingUrl || fresh.url || "";
  }
  if (isProtectedBrowserUrl(candidateUrl) || isOwnExtensionUrl(candidateUrl)) return;

  const navTarget = navigationTargets.get(newTab.id);
  const openerId = newTab.openerTabId ?? navTarget?.sourceTabId ?? null;
  const interaction = findMatchingProtectedInteraction({ ...newTab, openerTabId: openerId });
  const expectedForOpener = getValidExpectedNavigation(openerId);

  const classification = classifyTabAttempt({
    openerTabId: openerId,
    targetUrl: candidateUrl,
    interaction,
    settings
  });

  console.debug("[IntentGuard Debug] evaluateCreatedTab", {
    ts: Date.now(),
    childTabId: newTab.id,
    openerTabId: openerId,
    sourceFrameId: navTarget?.sourceFrameId ?? null,
    candidateUrl,
    interactionKind: interaction?.kind || null,
    interactionTs: interaction?.receivedAt || null,
    interactionAgeMs: interaction ? Date.now() - interaction.receivedAt : null,
    expectedHost: expectedForOpener?.destinationHost || null,
    expectedOpensNewTab: expectedForOpener?.opensNewTab ?? null,
    classification
  });

  if (classification === "INTENTIONAL_NAVIGATION") {
    recentCreatedTabs.delete(newTab.id);
    if (openerId != null && isExpectedForOpener(openerId, candidateUrl, 0) && candidateUrl && !isBlankOrPendingUrl(candidateUrl)) {
      const opener = await chrome.tabs.get(openerId).catch(() => null);
      await recordIntentionalTabOnce(newTab.id, candidateUrl, hostname(opener?.url || ""), "User link click");
    }
    return;
  }

  if (classification === "CONFIRMED_UNWANTED_POPUP") {
    if (interaction && interaction.tabId !== newTab.id) {
      await closePopunderTab(newTab.id, interaction.tabId, candidateUrl, interaction, settings);
    } else if (isBlockedHost(hostname(candidateUrl), settings.blocklist) && settings.protectNewTabs) {
      await closePopunderTab(newTab.id, openerId, candidateUrl, { pageHost: "", details: { label: "Blocked website rule" } }, settings);
    }
    return;
  }

  // SUSPECTED_POPUP (starts as about:blank or empty URL): inspect on tabs.onUpdated and
  // re-check after a grace window. The grace is at least 4s so delayed children are caught.
  if (classification === "SUSPECTED_POPUP" && (interaction || expectedForOpener) && !suspectTabs.has(newTab.id)) {
    const graceMs = Math.max(clampWindowMs(cachedSettings.popunderWindowMs), 4000);
    const timerId = setTimeout(async () => {
      const pending = suspectTabs.get(newTab.id);
      if (!pending) return;
      const current = await chrome.tabs.get(newTab.id).catch(() => null);
      if (!current) {
        clearSuspectTab(newTab.id);
        return;
      }
      const latestUrl = current.pendingUrl || current.url || "";
      const latestSettings = await getSettings();
      if (!latestSettings.enabled) {
        clearSuspectTab(newTab.id);
        return;
      }
      const latestClass = classifyTabAttempt({
        openerTabId: pending.openerTabId,
        targetUrl: latestUrl,
        interaction: pending.interaction,
        settings: latestSettings
      });
      console.debug("[IntentGuard Debug] suspect re-check", {
        ts: Date.now(),
        childTabId: newTab.id,
        openerTabId: pending.openerTabId,
        latestUrl,
        latestClass
      });
      if (latestClass === "INTENTIONAL_NAVIGATION") {
        clearSuspectTab(newTab.id);
        return;
      }
      // Any confirmed unwanted destination (ad / blocklisted / third-party extension)
      // reached after the grace window is closed.
      if (latestClass === "CONFIRMED_UNWANTED_POPUP") {
        await closePopunderTab(newTab.id, pending.openerTabId, latestUrl, pending.interaction, latestSettings);
      } else {
        clearSuspectTab(newTab.id);
      }
    }, graceMs);

    suspectTabs.set(newTab.id, {
      tabId: newTab.id,
      openerTabId: openerId ?? interaction?.tabId ?? null,
      interaction: interaction || null,
      createdAt: Date.now(),
      timerId
    });
  }
}

async function syncDnrRules() {
  const settings = await getSettings();
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = existing.map(rule => rule.id);
  const addRules = (settings.blocklist || [])
    .map(entry => String(entry).trim().toLowerCase().replace(/^\*\./, ""))
    .filter(Boolean)
    .map((host, index) => ({
      id: index + 1,
      priority: 1,
      action: { type: "block" },
      condition: {
        requestDomains: [host],
        resourceTypes: ["main_frame", "sub_frame"]
      }
    }));

  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
}

chrome.runtime.onInstalled.addListener(async () => {
  const current = await chrome.storage.local.get(null);
  await chrome.storage.local.set({
    ...DEFAULTS,
    popunderStats: DEFAULT_STATS,
    recentActivity: [],
    ...current
  });
  await getSettings();
  await syncDnrRules();
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  for (const [key, change] of Object.entries(changes)) {
    if (key in DEFAULTS) {
      cachedSettings[key] = key === "popunderWindowMs" ? clampWindowMs(change.newValue) : change.newValue;
    }
  }
  if (changes.blocklist) syncDnrRules().catch(console.error);
});

function registerProtectedInteraction(tab, kind, details) {
  const tabId = tab?.id;
  const pageHost = hostname(details?.pageUrl || tab?.url || "");
  if (tabId == null || !cachedSettings.enabled) return;
  if (isTrustedHost(pageHost, cachedSettings.trustedDomains)) return;

  const isVideoPlayer = Boolean(details?.isVideoPlayer) || kind.startsWith("video_");
  const record = {
    tabId,
    kind,
    isVideoPlayer,
    windowId: tab?.windowId ?? null,
    wasActiveTab: Boolean(tab?.active),
    pageUrl: details?.pageUrl || tab?.url || "",
    pageHost,
    details: details || {},
    receivedAt: Date.now(),
    expiresAt: Date.now() + clampWindowMs(cachedSettings.popunderWindowMs)
  };
  if (!isInteractionFeatureEnabled(record, cachedSettings)) return;

  recentProtectedInteractions.set(tabId, record);

  // Re-evaluate any recently created child tabs of this opener. This covers delayed
  // interactions (message arrives after the tab was created) and delayed URL updates,
  // using the configurable correlation window instead of a fixed short timer.
  const windowMs = clampWindowMs(cachedSettings.popunderWindowMs);
  for (const [createdId, createdInfo] of recentCreatedTabs.entries()) {
    if (createdInfo.openerTabId === tabId && record.receivedAt - createdInfo.createdAt <= windowMs + 250) {
      recentCreatedTabs.delete(createdId);
      chrome.tabs.get(createdId).then(fresh => {
        if (fresh) evaluateCreatedTab(fresh, cachedSettings).catch(() => {});
      }).catch(() => {});
    }
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "DISMISS_INTERACTION") {
    registerProtectedInteraction(sender.tab, "dismiss_button", message.details);
    sendResponse({ ok: true });
    return false;
  }

  if (message?.type === "VIDEO_INTERACTION") {
    registerProtectedInteraction(sender.tab, message.details?.kind || "video_player", {
      ...message.details,
      isVideoPlayer: true
    });
    sendResponse({ ok: true });
    return false;
  }

  if (message?.type === "INTERACTION_CONTEXT") {
    registerProtectedInteraction(sender.tab, message.details?.kind || "website_element", message.details);
    sendResponse({ ok: true });
    return false;
  }

  if (message?.type === "EXPECTED_NAVIGATION") {
    const tabId = sender.tab?.id;
    if (tabId != null) {
      const now = Date.now();
      expectedNavigations.set(tabId, {
        url: message.url || "",
        destinationHost: hostname(message.url),
        opensNewTab: Boolean(message.opensNewTab),
        userInitiatedNavigation: message.userInitiatedNavigation !== false,
        interaction: message.interaction || null,
        timestamp: now,
        expiresAt: now + 5000
      });
      // Keep the recent interaction record (do NOT delete it): the same click may also
      // have spawned a SECONDARY child tab that must still be correlated and closed.
      // The expected same-tab navigation itself is allowed via expectedNavigations, and the
      // interaction record is already time-bounded by its expiresAt.

      // RACE FIX: the child tab may have been created (and classified INTENTIONAL) BEFORE
      // this EXPECTED_NAVIGATION arrived. Re-evaluate recently created child tabs of this
      // source tab now that expected-navigation info is available, so an unwanted secondary
      // tab is still closed. Uses the configurable correlation window.
      const windowMs = clampWindowMs(cachedSettings.popunderWindowMs);
      for (const [createdId, info] of recentCreatedTabs.entries()) {
        if (info.openerTabId === tabId && now - info.createdAt <= windowMs + 500) {
          recentCreatedTabs.delete(createdId);
          console.debug("[IntentGuard Debug] EXPECTED_NAVIGATION re-evaluating child", {
            ts: now,
            sourceTabId: tabId,
            childTabId: createdId,
            initialUrl: info.initialUrl,
            currentUrl: info.currentUrl,
            expectedOpensNewTab: Boolean(message.opensNewTab)
          });
          chrome.tabs.get(createdId).then(fresh => {
            if (fresh) evaluateCreatedTab(fresh, cachedSettings).catch(() => {});
          }).catch(() => {});
        }
      }
    }
    sendResponse({ ok: true });
    return false;
  }

  if (message?.type === "CLEAR_BADGE") {
    const targetTabId = message.tabId ?? sender.tab?.id;
    if (targetTabId != null) {
      chrome.action.setBadgeText({ tabId: targetTabId, text: "" }).catch(() => {});
    }
    sendResponse({ ok: true });
    return false;
  }

  (async () => {
    if (message?.type === "GET_SETTINGS") {
      sendResponse(await getSettings());
      return;
    }

    if (message?.type === "POPUP_PREVENTED") {
      const details = message.details || {};
      await recordPopunderBlock(details.url || "about:blank", {
        pageHost: hostname(details.pageUrl || sender.tab?.url || ""),
        details: {
          label: details.triggerLabel || "Video player interaction",
          reason: details.reason || "window.open prevented"
        }
      });
      sendResponse({ ok: true });
      return;
    }

    if (message?.type === "SAVE_ORIGINAL") {
      const tabId = sender.tab?.id;
      if (tabId != null) {
        await chrome.storage.session.set({
          [`original_${tabId}`]: {
            url: message.url || sender.tab.url,
            title: message.title || sender.tab.title || "Previous page",
            savedAt: Date.now()
          }
        });
      }
      sendResponse({ ok: true });
      return;
    }

    if (message?.type === "GET_ORIGINAL") {
      const tabId = message.tabId;
      const result = await chrome.storage.session.get(`original_${tabId}`);
      sendResponse(result[`original_${tabId}`] || null);
      return;
    }

    if (message?.type === "OVERLAY_REPORT") {
      const sourceHost = hostname(message.details?.page || sender.tab?.url || "");
      await recordSecurityEvent({
        type: "overlay_detected",
        destinationUrl: message.details?.page || "",
        destinationHost: sourceHost,
        sourceHost,
        triggerLabel: message.details?.coversControls
          ? "Transparent overlay over video controls"
          : "Suspicious clickable video overlay"
      });
      const currentSettings = await getSettings();
      if (!currentSettings.silentMode && sender.tab?.id != null && sender.frameId !== 0) {
        chrome.tabs.sendMessage(
          sender.tab.id,
          { type: "SHOW_OVERLAY_NOTICE" },
          { frameId: 0 }
        ).catch(() => {});
      }
      sendResponse({ ok: true });
      return;
    }

    if (message?.type === "CLICK_WARNING_DECISION") {
      const action = message.action || "prevented";
      if (action === "prevented") {
        await recordSecurityEvent({
          type: message.blocked ? "risky_click_blocked" : "redirect_prevented",
          destinationUrl: message.destinationUrl || "",
          destinationHost: hostname(message.destinationUrl || ""),
          sourceHost: hostname(message.sourceUrl || sender.tab?.url || ""),
          triggerLabel: message.reason || (message.blocked ? "Blocked website link" : "Suspicious external link")
        });
      }
      sendResponse({ ok: true });
      return;
    }

    if (message?.type === "CLEAR_PROTECTION_ACTIVITY") {
      await enqueueStorageWrite(async () => {
        await chrome.storage.local.set({
          popunderStats: DEFAULT_STATS,
          recentActivity: []
        });
      });
      sendResponse({ ok: true });
      return;
    }

    if (message?.type === "RESET_SETTINGS") {
      await enqueueStorageWrite(async () => {
        await chrome.storage.local.set({ ...DEFAULTS });
      });
      await getSettings();
      await syncDnrRules();
      sendResponse({ ok: true, settings: cachedSettings });
      return;
    }

    if (message?.type === "OPEN_DASHBOARD") {
      const dashboardUrl = chrome.runtime.getURL("dashboard.html");
      const existing = await chrome.tabs.query({ url: dashboardUrl }).catch(() => []);
      if (existing.length > 0 && existing[0].id != null) {
        await chrome.tabs.update(existing[0].id, { active: true });
        if (existing[0].windowId != null) {
          await chrome.windows.update(existing[0].windowId, { focused: true }).catch(() => {});
        }
      } else {
        await chrome.tabs.create({ url: dashboardUrl });
      }
      sendResponse({ ok: true });
      return;
    }
  })().catch(error => sendResponse({ ok: false, error: String(error) }));
  return true;
});

// Authoritative opener-to-child correlation via webNavigation.onCreatedNavigationTarget.
if (chrome.webNavigation?.onCreatedNavigationTarget) {
  chrome.webNavigation.onCreatedNavigationTarget.addListener(async details => {
    navigationTargets.set(details.tabId, {
      sourceTabId: details.sourceTabId,
      sourceFrameId: details.sourceFrameId,
      url: details.url,
      timestamp: Date.now()
    });
    setTimeout(() => navigationTargets.delete(details.tabId), 5000);

    // Mirror into recentCreatedTabs so EXPECTED_NAVIGATION race re-evaluation can find it.
    if (!recentCreatedTabs.has(details.tabId)) {
      recentCreatedTabs.set(details.tabId, {
        tabId: details.tabId,
        tab: null,
        openerTabId: details.sourceTabId ?? null,
        initialUrl: details.url || "",
        currentUrl: details.url || "",
        createdAt: Date.now(),
        interactionTs: null
      });
      setTimeout(() => recentCreatedTabs.delete(details.tabId), 3500);
    }

    const settings = await getSettings();
    if (!settings.enabled) return;
    await evaluateCreatedTab({
      id: details.tabId,
      openerTabId: details.sourceTabId,
      pendingUrl: details.url,
      url: details.url
    }, settings);
  });
}

chrome.tabs.onCreated.addListener(async tab => {
  recentCreatedTabs.set(tab.id, {
    tabId: tab.id,
    tab,
    openerTabId: tab.openerTabId ?? null,
    initialUrl: tab.pendingUrl || tab.url || "",
    currentUrl: tab.pendingUrl || tab.url || "",
    createdAt: Date.now(),
    interactionTs: null
  });
  setTimeout(() => recentCreatedTabs.delete(tab.id), 3500);

  const settings = await getSettings();
  await evaluateCreatedTab(tab, settings);
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  const settings = await getSettings();
  if (!settings.enabled) return;

  const nextUrl = changeInfo.url || tab.pendingUrl || tab.url || "";
  // Keep the recent-created record's currentUrl fresh for race re-evaluation.
  const rec = recentCreatedTabs.get(tabId);
  if (rec && nextUrl) rec.currentUrl = nextUrl;
  if (!nextUrl) return;

  const suspect = suspectTabs.get(tabId);
  if (suspect) {
    if (isProtectedBrowserUrl(nextUrl) || isOwnExtensionUrl(nextUrl)) {
      clearSuspectTab(tabId);
      return;
    }
    if (!isBlankOrPendingUrl(nextUrl)) {
      const classification = classifyTabAttempt({
        openerTabId: suspect.openerTabId,
        targetUrl: nextUrl,
        interaction: suspect.interaction,
        settings
      });
      if (classification === "CONFIRMED_UNWANTED_POPUP") {
        await closePopunderTab(tabId, suspect.openerTabId, nextUrl, suspect.interaction, settings);
      } else {
        clearSuspectTab(tabId);
      }
      return;
    }
  }

  const navTarget = navigationTargets.get(tabId);
  const openerId = tab.openerTabId ?? navTarget?.sourceTabId ?? null;
  if (openerId != null && !isBlankOrPendingUrl(nextUrl) && !isProtectedBrowserUrl(nextUrl) && !isOwnExtensionUrl(nextUrl)) {
    const interaction = recentProtectedInteractions.get(openerId);
    const classification = classifyTabAttempt({
      openerTabId: openerId,
      targetUrl: nextUrl,
      interaction: interaction && Date.now() <= interaction.expiresAt ? interaction : null,
      settings
    });
    if (classification === "CONFIRMED_UNWANTED_POPUP") {
      await closePopunderTab(tabId, openerId, nextUrl, interaction || { pageHost: "", details: { label: "Blocked website rule" } }, settings);
      return;
    }
    if (classification === "INTENTIONAL_NAVIGATION" && isExpectedForOpener(openerId, nextUrl, 0)) {
      const opener = await chrome.tabs.get(openerId).catch(() => null);
      await recordIntentionalTabOnce(tabId, nextUrl, hostname(opener?.url || ""), "User link click");
    }
  }
});

// Remember navigation origins and flag ONLY genuine suspicious redirects
// (blocklisted destinations or interaction-triggered ad redirects — NEVER normal browsing).
chrome.webNavigation.onBeforeNavigate.addListener(async details => {
  if (details.frameId !== 0) return;
  const settings = await getSettings();
  if (!settings.enabled || !settings.redirectGuard) return;

  const tab = await chrome.tabs.get(details.tabId).catch(() => null);
  if (!tab?.url || tab.url.startsWith("chrome-extension://")) return;

  // A tab's INITIAL navigation from a browser-created page (new tab / blank / internal)
  // is always user-initiated — never a scripted redirect. Do not start redirect
  // evaluation for it, and clear any stale warning/chain from a previous navigation.
  if (isNewTabPage(tab.url) || isProtectedBrowserUrl(tab.url)) {
    redirectChains.delete(details.tabId);
    await clearTabAlert(details.tabId);
    return;
  }

  pendingNavigations.set(details.tabId, {
    from: tab.url,
    to: details.url,
    startedAt: Date.now()
  });

  // Preserve the TRUE original (first non-suspicious page) for recovery. Never overwrite
  // it with an intermediate hop while a suspicious redirect chain is active for this tab.
  const chain = redirectChains.get(details.tabId);
  const chainActive = chain && chain.expiresAt >= Date.now();
  if (!chainActive && !isSuspiciousDestination(tab.url, settings) && !isStrongAdEvidence(tab.url, settings)) {
    await chrome.storage.session.set({
      [`original_${details.tabId}`]: {
        url: tab.url,
        title: tab.title || "Previous page",
        savedAt: Date.now()
      }
    });
  }
});

chrome.webNavigation.onCommitted.addListener(async details => {
  if (details.frameId !== 0) return;
  const settings = await getSettings();
  if (!settings.enabled || !settings.redirectGuard) return;

  const record = pendingNavigations.get(details.tabId);
  pendingNavigations.delete(details.tabId);
  if (!record) {
    // No origin recorded (browser-created source or skipped navigation) — clear stale warning.
    await clearTabAlert(details.tabId);
    return;
  }

  // Navigations FROM a new-tab/blank page are user-initiated, never redirects.
  if (isNewTabPage(record.from)) {
    redirectChains.delete(details.tabId);
    await clearTabAlert(details.tabId);
    return;
  }

  const fromHost = hostname(record.from);
  const toHost = hostname(details.url);
  if (!fromHost || !toHost || fromHost === toHost) {
    await clearTabAlert(details.tabId);
    return;
  }

  const blocked = isBlockedHost(toHost, settings.blocklist);
  const trusted = isTrustedHost(fromHost, settings.trustedDomains) || isTrustedHost(toHost, settings.trustedDomains);
  if (trusted && !blocked) {
    redirectChains.delete(details.tabId);
    await clearTabAlert(details.tabId);
    await recordSecurityEvent({
      type: "trusted_navigation",
      destinationUrl: details.url,
      destinationHost: toHost,
      sourceHost: fromHost,
      triggerLabel: "Trusted Websites allowlist"
    });
    return;
  }

  // Browser-initiated navigations (address bar, bookmarks, search, form submit) are never flagged unless blocklisted.
  if (!blocked && INTENTIONAL_TRANSITIONS.has(details.transitionType)) {
    redirectChains.delete(details.tabId);
    await clearTabAlert(details.tabId);
    return;
  }

  const expected = expectedNavigations.get(details.tabId);
  expectedNavigations.delete(details.tabId);
  const wasExpected = expected &&
    expected.expiresAt >= Date.now() &&
    expected.userInitiatedNavigation &&
    expected.destinationHost === toHost;

  if (!blocked && wasExpected) {
    // A restore navigation keeps the chain primed; any other expected navigation ends it.
    if (!expected.isRestore) redirectChains.delete(details.tabId);
    await clearTabAlert(details.tabId);
    await recordSecurityEvent({
      type: "intentional_navigation",
      destinationUrl: details.url,
      destinationHost: toHost,
      sourceHost: fromHost,
      triggerLabel: "User link click"
    });
    return;
  }

  // Check if this cross-domain navigation is genuinely suspicious:
  // 1. Known blocklisted domain, OR
  // 2. Already part of an active suspicious redirect chain for this tab, OR
  // 3. Correlated with a recent non-navigation interaction (video/dismiss/button) AND unwanted/ad destination.
  const interaction = recentProtectedInteractions.get(details.tabId);
  const hasActiveSuspiciousInteraction =
    interaction &&
    Date.now() <= interaction.expiresAt &&
    isInteractionFeatureEnabled(interaction, settings);
  const existingChain = redirectChains.get(details.tabId);
  const inActiveChain = existingChain && existingChain.expiresAt >= Date.now();
  const suspiciousDest = isSuspiciousDestination(details.url, settings);
  const isSuspiciousRedirect =
    blocked ||
    inActiveChain ||
    (hasActiveSuspiciousInteraction && (suspiciousDest || interaction.details?.overVideo || interaction.kind === "dismiss_button" || interaction.kind === "download_button" || interaction.isVideoPlayer));

  // Browser security/privacy warning pages (cert errors, "your connection is not private").
  // Only observed where webNavigation exposes the URL; we never bypass Chrome validation.
  const isSecurityWarning = !blocked && isSecurityWarningUrl(details.url);

  if (!isSuspiciousRedirect && !isSecurityWarning) {
    // Insufficient evidence: allow ordinary navigation (e.g. ChatGPT, YouTube, OAuth hops) silently.
    redirectChains.delete(details.tabId);
    await clearTabAlert(details.tabId);
    return;
  }

  // Start/extend the chain so slower subsequent hops (which may exceed the interaction
  // window) are still treated as part of the same unwanted redirect. Remember the true
  // original URL (the pre-chain page) for recovery. Each hop is appended to `hops`.
  const windowMs = clampWindowMs(settings.popunderWindowMs);
  const originalUrl = inActiveChain && existingChain.originalUrl
    ? existingChain.originalUrl
    : record.from;
  const recorded = inActiveChain && existingChain.recorded ? existingChain.recorded : new Set();
  const hops = inActiveChain && Array.isArray(existingChain.hops) ? existingChain.hops.slice() : [];
  hops.push(details.url);
  redirectChains.set(details.tabId, {
    originalUrl,
    expiresAt: Date.now() + Math.max(windowMs * 2, 4000),
    recorded,
    hops
  });

  await chrome.storage.session.set({
    [`alert_${details.tabId}`]: {
      from: record.from,
      to: details.url,
      host: toHost,
      blocked,
      securityWarning: isSecurityWarning,
      detectedAt: Date.now()
    }
  });

  // Record each distinct hop exactly once (avoids duplicate counts from multi-hop chains
  // or repeated onCommitted for the same navigation).
  const hopKey = `${fromHost}->${toHost}`;
  if (!recorded.has(hopKey)) {
    recorded.add(hopKey);
    await recordSecurityEvent({
      type: blocked ? "blocklist_blocked" : isSecurityWarning ? "security_warning" : "redirect_blocked",
      destinationUrl: details.url,
      destinationHost: toHost,
      sourceHost: fromHost,
      chain: hops.length > 1 ? hops : undefined,
      triggerLabel: blocked
        ? "Blocked destination redirect"
        : isSecurityWarning
          ? "Browser security warning"
          : `Redirect after ${interaction?.details?.label || "interaction"}`
    });
  }

  // Scenario D: Restore the TRUE original page safely when technically possible
  // (avoiding redirect loops). Never restore to a suspicious/ad/extension destination,
  // and do not auto-restore from security-warning pages (that could loop).
  const lastRestoreAt = recentRestores.get(details.tabId) || 0;
  const restoreTarget = originalUrl;
  if (
    !isSecurityWarning &&
    Date.now() - lastRestoreAt > 5000 &&
    restoreTarget &&
    /^https?:|^file:/i.test(restoreTarget) &&
    !isSuspiciousDestination(restoreTarget, settings)
  ) {
    recentRestores.set(details.tabId, Date.now());
    // Keep the chain primed (do NOT delete) so any immediate re-redirect from the
    // original is still detected/counted, but the 5s restore guard above prevents
    // restore loops. Mark the restore navigation as expected so it is not re-flagged.
    redirectChains.set(details.tabId, {
      originalUrl: restoreTarget,
      expiresAt: Date.now() + Math.max(windowMs * 2, 4000),
      recorded
    });
    expectedNavigations.set(details.tabId, {
      url: restoreTarget,
      destinationHost: hostname(restoreTarget),
      opensNewTab: false,
      userInitiatedNavigation: true,
      isRestore: true,
      timestamp: Date.now(),
      expiresAt: Date.now() + 4000
    });
    await chrome.tabs.update(details.tabId, { url: restoreTarget }).catch(() => {});
  }
});

chrome.tabs.onRemoved.addListener(async tabId => {
  pendingNavigations.delete(tabId);
  expectedNavigations.delete(tabId);
  recentProtectedInteractions.delete(tabId);
  recentCreatedTabs.delete(tabId);
  navigationTargets.delete(tabId);
  recentRestores.delete(tabId);
  redirectChains.delete(tabId);
  clearSuspectTab(tabId);
  await chrome.storage.session.remove([`original_${tabId}`, `alert_${tabId}`]).catch(() => {});
});

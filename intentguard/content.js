(() => {
  if (window.__intentguardInjected) return;
  window.__intentguardInjected = true;

  const IS_TOP_FRAME = window.top === window;
  const IG_ELEMENT_IDS = new Set([
    "__intentguard_dialog",
    "__intentguard_toast",
    "__intentguard_overlay_notice"
  ]);

  let settings = {
    enabled: true,
    blocklist: [],
    trustedDomains: [],
    warnSuspiciousClicks: true,
    detectVideoOverlays: true,
    popunderProtection: true,
    videoPopupProtection: true,
    interceptWindowOpen: true,
    silentMode: true,
    popunderWindowMs: 2000,
    showPopunderNotifications: false
  };

  let lastInteractionKey = "";
  let lastInteractionTimestamp = 0;
  let toastTimeoutId = null;
  let overlayTimerId = null;
  let lastOverlayCheck = 0;
  let noticeShown = false;
  const reportedOverlayKeys = new Set();

  function safeSendMessage(payload, callback) {
    try {
      if (!chrome?.runtime?.id) return;
      chrome.runtime.sendMessage(payload, response => {
        void chrome.runtime.lastError;
        if (typeof callback === "function") callback(response);
      });
    } catch {
      // Ignore extension context invalidation on page unload/reload.
    }
  }

  function syncPageGuardConfig() {
    try {
      document.dispatchEvent(new CustomEvent("__ig_sync_config", {
        detail: {
          enabled: Boolean(settings.enabled),
          interceptWindowOpen: Boolean(settings.interceptWindowOpen),
          videoPopupProtection: Boolean(settings.videoPopupProtection),
          popunderProtection: Boolean(settings.popunderProtection),
          popunderWindowMs: Number(settings.popunderWindowMs) || 2000,
          blocklist: Array.isArray(settings.blocklist) ? settings.blocklist : [],
          trustedDomains: Array.isArray(settings.trustedDomains) ? settings.trustedDomains : []
        }
      }));
    } catch {
      // Ignore if CustomEvent is unavailable.
    }
  }

  const getHost = value => {
    try {
      return new URL(value, location.href).hostname.toLowerCase();
    } catch {
      return "";
    }
  };

  const matchesList = (url, list) => {
    const host = getHost(url);
    return !!host && (list || []).some(item => {
      const rule = String(item).trim().toLowerCase().replace(/^\*\./, "");
      return rule && (host === rule || host.endsWith("." + rule));
    });
  };

  const isBlocked = url => matchesList(url, settings.blocklist);
  const isTrusted = url => matchesList(url, settings.trustedDomains);

  function isIntentGuardElement(node) {
    let cur = node;
    while (cur && cur.nodeType === Node.ELEMENT_NODE) {
      if (IG_ELEMENT_IDS.has(cur.id)) return true;
      cur = cur.parentElement;
    }
    return false;
  }

  function createSvgIcon(paths, strokeColor = "currentColor", size = 18) {
    if (typeof document.createElementNS !== "function") {
      const fallback = document.createElement("span");
      fallback.textContent = "!";
      return fallback;
    }
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("width", String(size));
    svg.setAttribute("height", String(size));
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", strokeColor);
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.style.display = "block";
    for (const def of paths) {
      const el = document.createElementNS("http://www.w3.org/2000/svg", def.tag);
      for (const [k, v] of Object.entries(def.attrs)) el.setAttribute(k, v);
      svg.appendChild(el);
    }
    return svg;
  }

  // --- Interaction Classification (Video Player, Controls, Close Buttons, Normal Links) ---
  const EXACT_PLAY_RE = /^(play|pause|play\s*\/\s*pause|play\s+video|pause\s+video)$/i;
  const PLAY_CLASS_RE = /(?:^|[-_\s])(vjs-play|ytp-play|plyr__control--play|play-pause|btn-play|play-btn|playBtn|pauseBtn)(?:$|[-_\s0-9])/i;
  const FULLSCREEN_RE = /(?:^|[-_\s])(fullscreen|full[-_\s]?screen|exit[-_\s]?fullscreen|vjs-fullscreen|ytp-fullscreen)(?:$|[-_\s0-9])/i;
  const TIMELINE_RE = /(?:^|[-_\s])(timeline|progress-bar|seek-bar|scrubber|vjs-progress|ytp-progress|plyr__progress)(?:$|[-_\s0-9])/i;

  const CLOSE_SYMBOL_RE = /^[×✕✖✗✘╳⨉x]$/i;
  const CLOSE_TEXT_RE = /^(close(\s+(ad|ads|popup|pop-up|modal|banner|dialog|notice|overlay|window|this))?|dismiss(\s+(ad|ads|popup|modal|banner|notice))?|skip(\s+(ad|ads|intro))?|hide(\s+(ad|ads|popup|banner))?|no\s+thanks|not\s+now|cancel|close\s*[×✕✖✗x])$/i;
  const CLOSE_ATTR_PHRASE_RE = /\b(close(\s*(ad|ads|popup|modal|banner|dialog|window|button|overlay))?|dismiss(\s*(ad|ads|popup|banner|notice))?|skip\s*ads?)\b/i;
  const CLOSE_ATTR_EXCLUDE_RE = /\b(closed\s*caption|close-up|close\s+to|disclosure|enclosure)\b/i;
  const CLOSE_TOKEN_RE = /(?:^|[-_\s])(close|dismiss|skip|popup[-_]?close|modal[-_]?close|ad[-_]?close|btn[-_]?close|close[-_]?btn)(?:$|[-_\s0-9])|(closeBtn|closeButton|closeIcon|dismissBtn|skipAd|skipBtn)/i;

  function normalizeText(value, maxLen = 80) {
    return String(value || "").replace(/\s+/g, " ").trim().slice(0, maxLen);
  }

  const DOWNLOAD_TOKEN_RE = /(?:^|[-_\s])(download|downloads|download[-_]?server|server[-_]?[12]|get[-_]?file|save[-_]?file|installer|setup)(?:$|[-_\s0-9])/i;
  const DOWNLOAD_FILE_RE = /\.(?:exe|msi|zip|rar|7z|tar|gz|dmg|pkg|deb|rpm|apk|iso|bin|mp4|mkv|avi|mov|pdf|docx?|xlsx?|pptx?|csv|txt|jpg|jpeg|png|gif|webp|mp3|wav|flac)(?:$|[?#&])/i;

  // Universal download-button / download-server detection (no site-specific rules).
  // A real download (anchor with `download` attr or a file URL) is treated as intentional;
  // only the element identity is reported so unexpected CHILD TABS can be monitored.
  function isDownloadControl(buttonEl, anchorEl, targetEl) {
    if (anchorEl && (anchorEl.hasAttribute("download") || DOWNLOAD_FILE_RE.test(anchorEl.href || ""))) {
      return "anchor";
    }
    const els = [buttonEl, targetEl].filter(Boolean);
    for (const el of els) {
      if (!(el instanceof Element)) continue;
      if (el.hasAttribute("download")) return "attr";
      const sig = [
        typeof el.className === "string" ? el.className : el.getAttribute?.("class"),
        el.id,
        el.getAttribute?.("data-download"),
        el.getAttribute?.("data-href"),
        el.getAttribute?.("href"),
        el.getAttribute?.("aria-label"),
        el.getAttribute?.("title")
      ].filter(Boolean).join(" ");
      if (DOWNLOAD_TOKEN_RE.test(sig)) return "token";
      const text = normalizeText(el.innerText || el.textContent, 40);
      if (text && DOWNLOAD_TOKEN_RE.test(text)) return "text";
    }
    return null;
  }

  function isPointOverVideo(clientX, clientY) {
    if (!Number.isFinite(clientX) || !Number.isFinite(clientY) || (clientX === 0 && clientY === 0)) {
      return false;
    }
    const videos = document.querySelectorAll("video");
    for (const video of videos) {
      const rect = video.getBoundingClientRect();
      if (rect.width < 120 || rect.height < 70) continue;
      if (
        clientX >= rect.left &&
        clientX <= rect.right &&
        clientY >= rect.top &&
        clientY <= rect.bottom
      ) {
        return true;
      }
    }
    return false;
  }

  function isNearVideoContainer(el) {
    let cur = el;
    for (let i = 0; i < 6 && cur && cur !== document.body; i++) {
      if (typeof cur.querySelector === "function" && cur.querySelector("video")) return true;
      cur = cur.parentElement;
    }
    return false;
  }

  function isTransparentElement(el) {
    try {
      const style = getComputedStyle(el);
      const bg = (style.backgroundColor || "").replace(/\s+/g, "").toLowerCase();
      const transparentBg =
        !bg || bg === "transparent" || bg === "rgba(0,0,0,0)" || /^rgba\([^)]+,0(?:\.0+)?\)$/.test(bg);
      return Number(style.opacity) < 0.15 || (transparentBg && style.backgroundImage === "none" && !normalizeText(el.innerText, 12));
    } catch {
      return false;
    }
  }

  function classifyDismissElement(el) {
    if (!(el instanceof Element) || isIntentGuardElement(el)) return null;

    const text = normalizeText(el.innerText || el.textContent, 60);
    const ariaLabel = normalizeText(el.getAttribute("aria-label"), 80);
    const title = normalizeText(el.getAttribute("title"), 80);
    const alt = normalizeText(el.getAttribute("alt"), 80);
    const className = normalizeText(
      typeof el.className === "string" ? el.className : el.getAttribute("class"),
      140
    );
    const id = normalizeText(el.id, 80);
    const dataSignals = [
      el.getAttribute("data-dismiss"),
      el.getAttribute("data-close"),
      el.getAttribute("data-action"),
      el.getAttribute("data-testid"),
      el.getAttribute("name")
    ].filter(Boolean).join(" ");

    let reason = "";
    if (text && text.length <= 3 && CLOSE_SYMBOL_RE.test(text)) {
      reason = "symbol";
    } else if (text && text.length <= 40 && CLOSE_TEXT_RE.test(text) && !CLOSE_ATTR_EXCLUDE_RE.test(text)) {
      reason = "text";
    } else if (ariaLabel && CLOSE_ATTR_PHRASE_RE.test(ariaLabel) && !CLOSE_ATTR_EXCLUDE_RE.test(ariaLabel)) {
      reason = "aria-label";
    } else if (title && CLOSE_ATTR_PHRASE_RE.test(title) && !CLOSE_ATTR_EXCLUDE_RE.test(title)) {
      reason = "title";
    } else if (alt && CLOSE_ATTR_PHRASE_RE.test(alt) && !CLOSE_ATTR_EXCLUDE_RE.test(alt)) {
      reason = "alt";
    } else if (
      (el.hasAttribute("data-dismiss") || el.hasAttribute("data-close")) &&
      text.length <= 45
    ) {
      reason = "data-attribute";
    } else if (
      (CLOSE_TOKEN_RE.test(className) || CLOSE_TOKEN_RE.test(id) || CLOSE_TOKEN_RE.test(dataSignals)) &&
      !CLOSE_ATTR_EXCLUDE_RE.test(`${className} ${id} ${dataSignals}`) &&
      text.length <= 45
    ) {
      reason = "attribute-token";
    }

    if (!reason) return null;

    const label = text || ariaLabel || title || alt || id || className.split(/\s+/)[0] || el.tagName;
    return {
      element: el,
      kind: "dismiss_button",
      reason,
      label: normalizeText(label, 50),
      tag: el.tagName,
      text,
      ariaLabel,
      title,
      className,
      id
    };
  }

  function classifyVideoControlElement(el, overVideo) {
    if (!(el instanceof Element) || isIntentGuardElement(el)) return null;
    if (el.tagName === "VIDEO") {
      return {
        element: el,
        kind: "video_player",
        reason: "video-element",
        label: "Video player click",
        tag: el.tagName,
        text: "",
        ariaLabel: normalizeText(el.getAttribute("aria-label"), 80),
        title: normalizeText(el.getAttribute("title"), 80)
      };
    }

    const text = normalizeText(el.innerText || el.textContent, 50);
    const ariaLabel = normalizeText(el.getAttribute("aria-label"), 80);
    const title = normalizeText(el.getAttribute("title"), 80);
    const className = normalizeText(
      typeof el.className === "string" ? el.className : el.getAttribute("class"),
      140
    );
    const id = normalizeText(el.id, 80);
    const sig = `${ariaLabel} ${title} ${className} ${id}`;
    const hasPlayerContext = overVideo || isNearVideoContainer(el) || /vjs-|ytp-|plyr|jw-|shaka-|art-|dplayer-/i.test(sig);

    if (!hasPlayerContext) return null;

    if (FULLSCREEN_RE.test(`${text} ${sig}`) && text.length <= 40) {
      return {
        element: el,
        kind: "video_control_fullscreen",
        reason: "fullscreen-control",
        label: "Fullscreen control",
        tag: el.tagName,
        text,
        ariaLabel,
        title
      };
    }

    if ((EXACT_PLAY_RE.test(text) || EXACT_PLAY_RE.test(ariaLabel) || PLAY_CLASS_RE.test(sig)) && text.length <= 40) {
      return {
        element: el,
        kind: "video_control_play",
        reason: "play-control",
        label: "Play/Pause control",
        tag: el.tagName,
        text,
        ariaLabel,
        title
      };
    }

    if (
      (el.tagName === "INPUT" && el.getAttribute("type") === "range") ||
      el.getAttribute("role") === "slider" ||
      el.getAttribute("role") === "progressbar" ||
      TIMELINE_RE.test(sig)
    ) {
      return {
        element: el,
        kind: "video_timeline",
        reason: "timeline-control",
        label: "Video timeline",
        tag: el.tagName,
        text,
        ariaLabel,
        title
      };
    }

    return null;
  }

  function findInteractionContext(event) {
    const path = typeof event.composedPath === "function" ? event.composedPath() : [];
    const candidates = path.length ? path : [];
    if (!candidates.length && event.target instanceof Element) {
      let cur = event.target;
      while (cur && candidates.length < 7) {
        candidates.push(cur);
        cur = cur.parentElement;
      }
    }

    const overVideo = isPointOverVideo(event.clientX, event.clientY);
    const limit = Math.min(candidates.length, 6);
    let anchorNode = null;
    let buttonNode = null;

    for (let i = 0; i < limit; i++) {
      const node = candidates[i];
      if (!(node instanceof Element)) continue;
      if (node === document.body || node === document.documentElement) break;

      if (node.tagName === "A" && !anchorNode) anchorNode = node;
      if ((node.tagName === "BUTTON" || node.getAttribute("role") === "button") && !buttonNode) {
        buttonNode = node;
      }

      if (settings.popunderProtection) {
        const dismissMatch = classifyDismissElement(node);
        if (dismissMatch) {
          return {
            ...dismissMatch,
            isVideoPlayer: false,
            isCloseOverlay: true,
            isNormalAnchor: false,
            anchorHref: anchorNode?.href || "",
            userInitiatedNavigation: false
          };
        }
      }

      if (settings.videoPopupProtection && !anchorNode) {
        const videoMatch = classifyVideoControlElement(node, overVideo);
        if (videoMatch) {
          return {
            ...videoMatch,
            isVideoPlayer: true,
            isCloseOverlay: false,
            isNormalAnchor: false,
            anchorHref: "",
            userInitiatedNavigation: false
          };
        }
      }
    }

    // Normal visible anchor link (left click, Ctrl+Click, middle click, context menu).
    if (anchorNode && /^https?:/i.test(anchorNode.href || "")) {
      const transparent = isTransparentElement(anchorNode);
      if (!transparent) {
        return {
          element: anchorNode,
          kind: "intentional_anchor",
          reason: "normal-link",
          label: normalizeText(anchorNode.innerText || anchorNode.getAttribute("aria-label") || anchorNode.title || getHost(anchorNode.href), 50),
          tag: "A",
          text: normalizeText(anchorNode.innerText, 60),
          ariaLabel: normalizeText(anchorNode.getAttribute("aria-label"), 80),
          title: normalizeText(anchorNode.getAttribute("title"), 80),
          isVideoPlayer: false,
          isCloseOverlay: false,
          isNormalAnchor: true,
          anchorHref: anchorNode.href,
          userInitiatedNavigation: event.isTrusted !== false
        };
      }
    }

    // Download button / download-server link (universal). Checked before the generic
    // button and video catch-alls so download-triggered child tabs are monitored, while
    // the download itself is never blocked (only unexpected popup navigation is).
    const downloadSignal = isDownloadControl(buttonNode, anchorNode, event.target);
    if (downloadSignal && !anchorNode) {
      const el = buttonNode || (event.target instanceof Element ? event.target : null);
      const text = normalizeText(el?.innerText || el?.textContent, 60);
      const ariaLabel = normalizeText(el?.getAttribute?.("aria-label"), 80);
      const title = normalizeText(el?.getAttribute?.("title"), 80);
      return {
        element: el,
        kind: "download_button",
        reason: "download-interaction",
        label: text || ariaLabel || title || "Download button",
        tag: el?.tagName || "BUTTON",
        text,
        ariaLabel,
        title,
        isVideoPlayer: false,
        isCloseOverlay: false,
        isNormalAnchor: false,
        anchorHref: anchorNode?.href || "",
        userInitiatedNavigation: false
      };
    }

    // Generic website button click (Scenario C: monitored conservatively).
    // Checked BEFORE the video-region catch-all so a legitimate button over a video
    // is treated as website_element (needs real ad evidence) rather than video_player.
    if (buttonNode && !anchorNode) {
      const text = normalizeText(buttonNode.innerText || buttonNode.textContent, 60);
      const ariaLabel = normalizeText(buttonNode.getAttribute("aria-label"), 80);
      const title = normalizeText(buttonNode.getAttribute("title"), 80);
      return {
        element: buttonNode,
        kind: "website_element",
        reason: "button-interaction",
        label: text || ariaLabel || title || "Website button",
        tag: buttonNode.tagName,
        text,
        ariaLabel,
        title,
        isVideoPlayer: false,
        isCloseOverlay: false,
        isNormalAnchor: false,
        anchorHref: "",
        userInitiatedNavigation: false
      };
    }

    // Transparent or non-anchor click inside a <video> region (no interactive element).
    if (settings.videoPopupProtection && overVideo) {
      const targetEl = event.target instanceof Element ? event.target : null;
      return {
        element: targetEl,
        kind: "video_player",
        reason: "video-region-click",
        label: "Video player click",
        tag: targetEl?.tagName || "DIV",
        text: "",
        ariaLabel: "",
        title: "",
        isVideoPlayer: true,
        isCloseOverlay: false,
        isNormalAnchor: false,
        anchorHref: anchorNode?.href || "",
        userInitiatedNavigation: false
      };
    }

    // Universal fallback: any other click anywhere on the page (non-interactive area,
    // image, file/folder link, embedded content, etc.). Recorded as a generic page click
    // so a child tab opened right after it can be correlated. It is only ever blocked when
    // the destination has real ad/unwanted evidence, so ordinary browsing is unaffected.
    if (settings.popunderProtection || settings.videoPopupProtection) {
      const targetEl = event.target instanceof Element ? event.target : null;
      const tag = targetEl?.tagName || "DIV";
      const text = normalizeText(targetEl?.innerText || targetEl?.textContent, 40);
      return {
        element: targetEl,
        kind: "page_click",
        reason: "page-click",
        label: text || `${tag} click`,
        tag,
        text,
        ariaLabel: "",
        title: "",
        isVideoPlayer: false,
        isCloseOverlay: false,
        isNormalAnchor: false,
        anchorHref: anchorNode?.href || "",
        userInitiatedNavigation: false
      };
    }

    return null;
  }

  function sendInteractionContext(ctx, event) {
    const now = Date.now();
    const key = `${ctx.kind}:${ctx.label}:${ctx.anchorHref || ""}:${event?.button ?? 0}`;
    if (lastInteractionKey === key && now - lastInteractionTimestamp < 250) {
      return;
    }
    lastInteractionKey = key;
    lastInteractionTimestamp = now;

    if (ctx.isNormalAnchor && ctx.userInitiatedNavigation) {
      const opensNewTab =
        ctx.element?.target === "_blank" ||
        event.button === 1 ||
        event.button === 2 ||
        Boolean(event.ctrlKey || event.metaKey);

      safeSendMessage({
        type: "EXPECTED_NAVIGATION",
        url: ctx.anchorHref,
        opensNewTab,
        userInitiatedNavigation: true,
        interaction: {
          timestamp: now,
          elementTag: ctx.tag,
          text: ctx.text,
          ariaLabel: ctx.ariaLabel,
          title: ctx.title,
          isVideoPlayer: false,
          isNormalAnchor: true,
          anchorHref: ctx.anchorHref,
          userInitiatedNavigation: true
        }
      });
      return;
    }

    const messageType =
      ctx.kind === "dismiss_button"
        ? "DISMISS_INTERACTION"
        : ctx.isVideoPlayer
          ? "VIDEO_INTERACTION"
          : "INTERACTION_CONTEXT";

    safeSendMessage({
      type: messageType,
      details: {
        kind: ctx.kind,
        tag: ctx.tag || "",
        text: ctx.text || "",
        ariaLabel: ctx.ariaLabel || "",
        title: ctx.title || "",
        className: ctx.className || "",
        id: ctx.id || "",
        reason: ctx.reason || "",
        label: ctx.label || "",
        isVideoPlayer: Boolean(ctx.isVideoPlayer),
        isCloseOverlay: Boolean(ctx.isCloseOverlay),
        isNormalAnchor: Boolean(ctx.isNormalAnchor),
        overVideo: isPointOverVideo(event?.clientX, event?.clientY),
        anchorHref: ctx.anchorHref || "",
        userInitiatedNavigation: false,
        pageUrl: location.href,
        timestamp: now
      }
    });
  }

  // Listen for pre-emptive popup blocks reported by page_guard.js (MAIN world).
  document.addEventListener("__ig_popup_prevented", event => {
    const detail = event?.detail;
    if (!detail || !settings.enabled) return;
    safeSendMessage({
      type: "POPUP_PREVENTED",
      details: {
        url: String(detail.url || "about:blank"),
        reason: String(detail.reason || "window.open"),
        triggerLabel: String(detail.triggerLabel || "Video player interaction"),
        pageUrl: location.href,
        timestamp: Number(detail.timestamp) || Date.now()
      }
    });
  });

  // Capture pointerdown early (left, middle, and right mouse buttons) so background
  // receives interaction context before page listeners or browser navigation fire.
  window.addEventListener("pointerdown", event => {
    if (!settings.enabled || isTrusted(location.href)) return;
    if (isIntentGuardElement(event.target)) return;
    if (event.button !== 0 && event.button !== 1 && event.button !== 2) return;
    const ctx = findInteractionContext(event);
    if (ctx) sendInteractionContext(ctx, event);
  }, true);

  // Also cover middle-click (auxclick) and context-menu "Open link in new tab".
  window.addEventListener("auxclick", event => {
    if (!settings.enabled || event.button !== 1 || isIntentGuardElement(event.target)) return;
    const ctx = findInteractionContext(event);
    if (ctx && ctx.isNormalAnchor) sendInteractionContext(ctx, event);
  }, true);

  window.addEventListener("contextmenu", event => {
    if (!settings.enabled || isIntentGuardElement(event.target)) return;
    const ctx = findInteractionContext(event);
    if (ctx && ctx.isNormalAnchor) sendInteractionContext(ctx, event);
  }, true);

  // --- On-page UI notifications (only rendered when silentMode is explicitly OFF) ---
  function showPopunderBlockedToast() {
    if (!IS_TOP_FRAME || !document.documentElement) return;
    const existing = document.getElementById("__intentguard_toast");
    if (existing) existing.remove();
    if (toastTimeoutId) {
      clearTimeout(toastTimeoutId);
      toastTimeoutId = null;
    }

    const toast = document.createElement("div");
    toast.id = "__intentguard_toast";
    toast.setAttribute("role", "status");
    toast.style.cssText = `
      position:fixed; right:18px; bottom:18px; z-index:2147483647; max-width:375px;
      display:flex; align-items:flex-start; gap:11px; padding:13px 15px;
      border-radius:14px; background:#FFFFFF; color:#25213A;
      border:1px solid #F2D28B; box-shadow:0 12px 32px rgba(37,33,58,0.14);
      font:13px/1.45 "Inter",-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
    `;
    toast.textContent = "IntentGuard blocked an unwanted tab. Your original page is safe.";
    document.documentElement.append(toast);
    toastTimeoutId = setTimeout(() => toast.remove(), 4000);
  }

  function showSuspiciousNavigationModal({
    isBlockedDomain,
    originalSite,
    destinationSite,
    destinationUrl,
    reason,
    onStay,
    onContinue
  }) {
    if (!IS_TOP_FRAME || !document.documentElement) return;
    const old = document.getElementById("__intentguard_dialog");
    if (old) old.remove();

    const accentColor = isBlockedDomain ? "#D94343" : "#E69A24";
    const accentBg = isBlockedDomain ? "#FDECEC" : "#FEF5E6";
    const accentBorder = isBlockedDomain ? "#F5C2C2" : "#F6D9A6";

    const overlay = document.createElement("div");
    overlay.id = "__intentguard_dialog";
    overlay.setAttribute("role", "dialog");
    overlay.setAttribute("aria-modal", "true");
    overlay.style.cssText = `
      position:fixed; inset:0; z-index:2147483647;
      background:rgba(37, 33, 58, 0.56); backdrop-filter:blur(4px);
      display:flex; align-items:center; justify-content:center; padding:18px;
      font-family:"Inter",-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
    `;

    const card = document.createElement("div");
    card.style.cssText = `
      width:min(460px, 100%); background:#FFF9F0; color:#25213A;
      border:1px solid #EEE4D5; border-radius:20px; padding:24px;
      box-shadow:0 22px 60px rgba(37, 33, 58, 0.24);
    `;

    const heading = document.createElement("h2");
    heading.textContent = "Suspicious Navigation Detected";
    heading.style.cssText = "margin:0 0 12px; font-size:18px; font-weight:700;";

    const details = document.createElement("p");
    details.textContent = `${originalSite} -> ${destinationSite}: ${reason}`;
    details.style.cssText = `margin:0 0 18px; padding:12px; border-radius:12px; background:${accentBg}; border:1px solid ${accentBorder}; color:#25213A;`;

    const actions = document.createElement("div");
    actions.style.cssText = "display:flex; justify-content:flex-end; gap:10px;";

    const openBtn = document.createElement("button");
    openBtn.type = "button";
    openBtn.textContent = "Open Anyway";
    openBtn.style.cssText = `border:1px solid ${accentBorder}; background:#FFFFFF; color:${accentColor}; border-radius:10px; padding:10px 15px; font-weight:600; cursor:pointer;`;

    const stayBtn = document.createElement("button");
    stayBtn.type = "button";
    stayBtn.textContent = "Stay on This Page";
    stayBtn.style.cssText = "border:0; background:#7650B5; color:#FFFFFF; border-radius:10px; padding:10px 18px; font-weight:700; cursor:pointer;";

    stayBtn.addEventListener("click", () => {
      overlay.remove();
      onStay?.();
    });
    openBtn.addEventListener("click", () => {
      overlay.remove();
      onContinue?.();
    });

    actions.append(openBtn, stayBtn);
    card.append(heading, details, actions);
    overlay.append(card);
    document.documentElement.append(overlay);
  }

  function evaluateSuspiciousAnchor(anchor, event) {
    const destination = anchor.href;
    if (!destination || !/^https?:/i.test(destination)) return null;

    if (isBlocked(destination)) {
      return {
        isBlockedDomain: true,
        silentBlock: true,
        reason: `Destination (${getHost(destination)}) matches your Blocked Websites list.`
      };
    }

    if (isTrusted(location.href) || isTrusted(destination)) return null;

    if (
      settings.videoPopupProtection &&
      isPointOverVideo(event.clientX, event.clientY) &&
      isTransparentElement(anchor)
    ) {
      return {
        isBlockedDomain: false,
        silentBlock: true,
        reason: "Transparent link overlay intercepting video player click."
      };
    }

    const label = [
      anchor.innerText,
      anchor.getAttribute("aria-label"),
      anchor.title,
      anchor.getAttribute("download")
    ].filter(Boolean).join(" ").toLowerCase();

    const baitMatch = label.match(/\b(play|watch|download|continue|close|update|start|stream)\b/i);
    const baitWords = Boolean(baitMatch) && !CLOSE_ATTR_EXCLUDE_RE.test(label);
    const opensNewTab = anchor.target === "_blank";
    const crossDomain = getHost(destination) !== location.hostname.toLowerCase();

    if (!settings.silentMode && settings.warnSuspiciousClicks && crossDomain && opensNewTab && baitWords) {
      return {
        isBlockedDomain: false,
        silentBlock: false,
        reason: `External new-tab link uses deceptive action text ("${baitMatch[1]}") pointing to ${getHost(destination)}.`
      };
    }
    return null;
  }

  // Click handler in capture phase: distinguishes intentional navigation from deceptive/video clicks.
  window.addEventListener("click", event => {
    if (!settings.enabled || event.button !== 0 || isIntentGuardElement(event.target)) return;

    const currentSiteTrusted = isTrusted(location.href);
    const ctx = !currentSiteTrusted ? findInteractionContext(event) : null;
    if (ctx && !ctx.isNormalAnchor) {
      sendInteractionContext(ctx, event);
    }

    if (event.defaultPrevented) return;
    const path = typeof event.composedPath === "function" ? event.composedPath() : [];
    const anchor = path.find(node => node instanceof HTMLAnchorElement);
    if (!anchor) return;

    const blocked = isBlocked(anchor.href);

    if (ctx && !ctx.isNormalAnchor && !blocked) {
      if (settings.silentMode && isTransparentElement(anchor)) {
        event.preventDefault();
        event.stopImmediatePropagation();
        safeSendMessage({
          type: "POPUP_PREVENTED",
          details: {
            url: anchor.href,
            reason: "transparent_video_overlay_link",
            triggerLabel: ctx.label,
            pageUrl: location.href
          }
        });
      }
      return;
    }

    const suspiciousInfo = evaluateSuspiciousAnchor(anchor, event);

    // Genuine user-trusted click on a normal link (left click or Ctrl/Cmd+Click).
    if (!suspiciousInfo) {
      if (event.isTrusted !== false) {
        const opensNewTab = anchor.target === "_blank" || Boolean(event.ctrlKey || event.metaKey);
        safeSendMessage({
          type: "EXPECTED_NAVIGATION",
          url: anchor.href,
          opensNewTab,
          userInitiatedNavigation: true,
          interaction: {
            timestamp: Date.now(),
            elementTag: "A",
            text: normalizeText(anchor.innerText, 60),
            ariaLabel: normalizeText(anchor.getAttribute("aria-label"), 80),
            title: normalizeText(anchor.getAttribute("title"), 80),
            isVideoPlayer: false,
            isNormalAnchor: true,
            anchorHref: anchor.href,
            userInitiatedNavigation: true
          }
        });
        safeSendMessage({ type: "SAVE_ORIGINAL", url: location.href, title: document.title });
      }
      return;
    }

    event.preventDefault();
    event.stopImmediatePropagation();

    if (settings.silentMode && suspiciousInfo.silentBlock) {
      safeSendMessage({
        type: "CLICK_WARNING_DECISION",
        action: "prevented",
        blocked: suspiciousInfo.isBlockedDomain,
        sourceUrl: location.href,
        destinationUrl: anchor.href,
        reason: suspiciousInfo.reason
      });
      return;
    }

    if (!IS_TOP_FRAME || settings.silentMode) return;

    safeSendMessage({
      type: "SAVE_ORIGINAL",
      url: location.href,
      title: document.title
    });

    showSuspiciousNavigationModal({
      isBlockedDomain: suspiciousInfo.isBlockedDomain,
      originalSite: location.hostname || location.href,
      destinationSite: getHost(anchor.href) || anchor.href,
      destinationUrl: anchor.href,
      reason: suspiciousInfo.reason,
      onStay: () => {
        safeSendMessage({
          type: "CLICK_WARNING_DECISION",
          action: "prevented",
          blocked: suspiciousInfo.isBlockedDomain,
          sourceUrl: location.href,
          destinationUrl: anchor.href,
          reason: suspiciousInfo.reason
        });
      },
      onContinue: () => {
        safeSendMessage({
          type: "EXPECTED_NAVIGATION",
          url: anchor.href,
          opensNewTab: anchor.target === "_blank",
          userInitiatedNavigation: true
        });
        if (anchor.target === "_blank") window.open(anchor.href, "_blank", "noopener");
        else location.href = anchor.href;
      }
    });
  }, true);

  // --- Improved Video Overlay Detection ---
  const PLAYER_CONTROL_RE = /\b(vjs-|plyr|ytp-|jw-|shaka-|art-|dplayer-|play|pause|mute|volume|seek|progress|timeline|scrub|caption|subtitle|fullscreen|pip|quality|speed|settings|control-bar|controls)\b/i;

  function isTransparentBackground(style) {
    const bg = (style.backgroundColor || "").replace(/\s+/g, "").toLowerCase();
    return (
      !bg ||
      bg === "transparent" ||
      bg === "rgba(0,0,0,0)" ||
      /^rgba\([^)]+,0(?:\.0+)?\)$/.test(bg)
    );
  }

  function isLegitimatePlayerControl(el, elRect, videoRect, style) {
    const attrs = [
      el.className,
      el.id,
      el.getAttribute("aria-label"),
      el.getAttribute("title"),
      el.getAttribute("role")
    ].filter(Boolean).join(" ");

    const hasInteractiveChild = Boolean(
      el.querySelector("button, input[type='range'], [role='slider'], [role='progressbar'], [role='button']")
    );
    const isInteractiveControlTag =
      el.tagName === "BUTTON" ||
      el.tagName === "INPUT" ||
      el.getAttribute("role") === "slider" ||
      el.getAttribute("role") === "progressbar";

    const coversMostOfVideo =
      elRect.width >= videoRect.width * 0.75 && elRect.height >= videoRect.height * 0.65;
    const isInvisibleBlanket =
      (Number(style.opacity) < 0.15 || (isTransparentBackground(style) && style.backgroundImage === "none")) &&
      !normalizeText(el.innerText, 20) &&
      !hasInteractiveChild;

    if (coversMostOfVideo && isInvisibleBlanket) return false;
    if (el.tagName === "A" && el.target === "_blank") return false;

    const nearBottomBar =
      elRect.top >= videoRect.top + videoRect.height * 0.62 &&
      elRect.height <= Math.max(100, videoRect.height * 0.32);

    if (isInteractiveControlTag) return true;
    if (PLAYER_CONTROL_RE.test(attrs) && (nearBottomBar || hasInteractiveChild || Number(style.opacity) >= 0.15)) {
      return true;
    }
    if (nearBottomBar && hasInteractiveChild) return true;
    return false;
  }

  function inspectVideoOverlays() {
    if (!settings.enabled || !settings.detectVideoOverlays || isTrusted(location.href)) return;
    const videos = [...document.querySelectorAll("video")];
    for (const video of videos) {
      const rect = video.getBoundingClientRect();
      if (rect.width < 160 || rect.height < 90) continue;
      if (rect.bottom < 0 || rect.top > window.innerHeight || rect.right < 0 || rect.left > window.innerWidth) {
        continue;
      }

      const samplePoints = [
        { x: rect.left + rect.width * 0.5, y: rect.top + rect.height * 0.5, inControls: false },
        { x: rect.left + rect.width * 0.5, y: rect.top + rect.height * 0.25, inControls: false },
        { x: rect.left + rect.width * 0.2, y: rect.top + rect.height * 0.9, inControls: true },
        { x: rect.left + rect.width * 0.5, y: rect.top + rect.height * 0.9, inControls: true },
        { x: rect.left + rect.width * 0.85, y: rect.top + rect.height * 0.9, inControls: true }
      ];

      for (const point of samplePoints) {
        const px = Math.round(Math.min(window.innerWidth - 1, Math.max(0, point.x)));
        const py = Math.round(Math.min(window.innerHeight - 1, Math.max(0, point.y)));
        const stacked = document.elementsFromPoint(px, py);

        for (const el of stacked) {
          if (el === video) break;
          if (video.contains(el) || el.contains(video) || isIntentGuardElement(el)) continue;

          const style = getComputedStyle(el);
          if (style.pointerEvents === "none" || style.display === "none" || style.visibility === "hidden") {
            continue;
          }

          const elRect = el.getBoundingClientRect();
          const coversVideo = elRect.width >= rect.width * 0.55 && elRect.height >= rect.height * 0.35;
          const coversControls =
            point.inControls && elRect.width >= rect.width * 0.25 && elRect.height >= 24;
          if (!coversVideo && !coversControls) continue;

          if (isLegitimatePlayerControl(el, elRect, rect, style)) continue;

          const positionedAbove =
            style.position === "absolute" ||
            style.position === "fixed" ||
            style.position === "sticky" ||
            (Number(style.zIndex) || 0) > 0;
          const transparent =
            Number(style.opacity) < 0.15 ||
            (isTransparentBackground(style) &&
              style.backgroundImage === "none" &&
              !normalizeText(el.innerText, 12));
          const clickableLayer =
            el.tagName === "A" ||
            style.cursor === "pointer" ||
            el.hasAttribute("onclick") ||
            el.getAttribute("role") === "button";

          if (positionedAbove && (transparent || clickableLayer)) {
            const overlayClass = normalizeText(
              typeof el.className === "string" ? el.className : el.getAttribute("class"),
              120
            );
            const sig = `${el.tagName}|${el.id || ""}|${overlayClass}|${coversControls}`;
            if (!reportedOverlayKeys.has(sig)) {
              reportedOverlayKeys.add(sig);
              safeSendMessage({
                type: "OVERLAY_REPORT",
                details: {
                  page: location.href,
                  videoArea: { width: Math.round(rect.width), height: Math.round(rect.height) },
                  overlayTag: el.tagName,
                  overlayId: el.id || "",
                  overlayClass,
                  coversControls,
                  transparent,
                  clickableLayer
                }
              });
            }
            if (IS_TOP_FRAME && !settings.silentMode) addOverlayNotice();
            return;
          }
        }
      }
    }
  }

  function scheduleOverlayCheck() {
    if (!settings.enabled || !settings.detectVideoOverlays || isTrusted(location.href)) return;
    const now = Date.now();
    if (now - lastOverlayCheck >= 450) {
      lastOverlayCheck = now;
      inspectVideoOverlays();
      return;
    }
    if (overlayTimerId) return;
    overlayTimerId = setTimeout(() => {
      overlayTimerId = null;
      lastOverlayCheck = Date.now();
      inspectVideoOverlays();
    }, 450);
  }

  function addOverlayNotice() {
    if (settings.silentMode || !IS_TOP_FRAME || !document.documentElement) return;
    if (noticeShown || document.getElementById("__intentguard_overlay_notice")) return;
    noticeShown = true;

    const notice = document.createElement("div");
    notice.id = "__intentguard_overlay_notice";
    notice.style.cssText = `
      position:fixed; z-index:2147483646; bottom:18px; left:18px; max-width:375px;
      display:flex; align-items:flex-start; gap:10px; padding:12px 14px;
      border-radius:14px; background:#FFF9F0; color:#25213A;
      border:1px solid #F6D9A6; box-shadow:0 12px 30px rgba(37,33,58,0.14);
      font:13px/1.45 "Inter",-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
    `;
    notice.textContent = "IntentGuard: A possible click-intercepting overlay was detected over this video player.";
    document.documentElement.append(notice);
  }

  chrome.runtime.onMessage.addListener(message => {
    if (message?.type === "POPUNDER_BLOCKED_NOTIFY" && IS_TOP_FRAME) {
      showPopunderBlockedToast();
    } else if (message?.type === "SHOW_OVERLAY_NOTICE" && IS_TOP_FRAME && !settings.silentMode) {
      addOverlayNotice();
    }
  });

  if (chrome?.storage?.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== "local") return;
      for (const [key, change] of Object.entries(changes)) {
        if (key in settings) settings[key] = change.newValue;
      }
      syncPageGuardConfig();
      if (settings.enabled && settings.detectVideoOverlays) scheduleOverlayCheck();
    });
  }

  safeSendMessage({ type: "GET_SETTINGS" }, response => {
    if (response) settings = { ...settings, ...response };
    syncPageGuardConfig();
    if (document.documentElement) scheduleOverlayCheck();
  });

  function initObservers() {
    if (!document.documentElement) return;
    const observer = new MutationObserver(() => {
      if (settings.enabled && settings.detectVideoOverlays) scheduleOverlayCheck();
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });
    scheduleOverlayCheck();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initObservers, { once: true });
  } else {
    initObservers();
  }
  window.addEventListener("load", scheduleOverlayCheck, { once: true });
})();

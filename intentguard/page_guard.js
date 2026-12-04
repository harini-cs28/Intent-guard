// IntentGuard MAIN-world guard: interaction-aware pre-emptive blocking for
// confirmed unwanted window.open() and programmatic anchor popups.
(() => {
  if (window.__intentguardPageGuardInstalled) return;
  window.__intentguardPageGuardInstalled = true;

  const nativeOpen = window.open;
  const nativeAnchorClick = HTMLAnchorElement.prototype.click;

  let config = {
    enabled: true,
    interceptWindowOpen: true,
    videoPopupProtection: true,
    popunderProtection: true,
    popunderWindowMs: 2000,
    blocklist: [],
    trustedDomains: []
  };

  let lastProtectedInteraction = null;
  let lastTrustedLinkAt = 0;

  const EXACT_PLAY_RE = /^(play|pause|play\s*\/\s*pause|play\s+video|pause\s+video)$/i;
  const PLAY_CLASS_RE = /(?:^|[-_\s])(vjs-play|ytp-play|plyr__control--play|play-pause|btn-play|play-btn|playBtn|pauseBtn)(?:$|[-_\s0-9])/i;
  const FULLSCREEN_RE = /(?:^|[-_\s])(fullscreen|full[-_\s]?screen|exit[-_\s]?fullscreen|vjs-fullscreen|ytp-fullscreen)(?:$|[-_\s0-9])/i;
  const TIMELINE_RE = /(?:^|[-_\s])(timeline|progress-bar|seek-bar|scrubber|vjs-progress|ytp-progress|plyr__progress)(?:$|[-_\s0-9])/i;
  const CLOSE_SYMBOL_RE = /^[×✕✖✗✘╳⨉x]$/i;
  const CLOSE_TEXT_RE = /^(close(\s+(ad|ads|popup|pop-up|modal|banner|dialog|notice|overlay|window|this))?|dismiss(\s+(ad|ads|popup|modal|banner|notice))?|skip(\s+(ad|ads|intro))?|hide(\s+(ad|ads|popup|banner))?|no\s+thanks|not\s+now|cancel)$/i;
  const CLOSE_TOKEN_RE = /(?:^|[-_\s])(close|dismiss|skip|popup[-_]?close|modal[-_]?close|ad[-_]?close|btn[-_]?close|close[-_]?btn)(?:$|[-_\s0-9])|(closeBtn|closeButton|closeIcon|dismissBtn|skipAd|skipBtn)/i;
  const EXCLUDE_RE = /\b(closed\s*caption|close-up|close\s+to|disclosure|enclosure)\b/i;
  // Generic ad / redirect keyword heuristic (no specific advertising domains hardcoded).
  const AD_HEURISTIC_RE = /(?:^|[./_?&-])(ads?|adserv(?:er|ice)?|ad-simulation|pop(up|under)?|click(id|track)?|track(er|ing)?|promo|offer|aff(iliate)?|redirect|banner|sponsor)(?:$|[./_?=&-])/i;

  function getHost(url) {
    try {
      return new URL(url, location.href).hostname.toLowerCase();
    } catch {
      return "";
    }
  }

  function matchesDomain(host, list) {
    return !!host && Array.isArray(list) && list.some(rule => {
      const norm = String(rule).trim().toLowerCase().replace(/^\*\./, "");
      return norm && (host === norm || host.endsWith("." + norm));
    });
  }

  function isTrustedSite(url) {
    return matchesDomain(getHost(url || location.href), config.trustedDomains);
  }

  function isBlocklisted(url) {
    return matchesDomain(getHost(url), config.blocklist);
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

  function isTransparentOverlayElement(el) {
    if (!(el instanceof Element)) return false;
    try {
      const style = getComputedStyle(el);
      const bg = (style.backgroundColor || "").replace(/\s+/g, "").toLowerCase();
      const transparentBg =
        !bg || bg === "transparent" || bg === "rgba(0,0,0,0)" || /^rgba\([^)]+,0(?:\.0+)?\)$/.test(bg);
      return Number(style.opacity) < 0.15 || (transparentBg && style.backgroundImage === "none" && !(el.innerText || "").trim());
    } catch {
      return false;
    }
  }

  function isNearVideoContainer(el) {
    let cur = el;
    for (let i = 0; i < 6 && cur && cur !== document.body; i++) {
      if (cur.querySelector && cur.querySelector("video")) return true;
      cur = cur.parentElement;
    }
    return false;
  }

  function isNormalVisibleAnchor(anchor) {
    if (!(anchor instanceof HTMLAnchorElement)) return false;
    const href = anchor.getAttribute("href") || anchor.href || "";
    if (!/^https?:/i.test(href)) return false;
    if (isBlocklisted(href)) return false;
    if (isTransparentOverlayElement(anchor)) return false;
    const text = String(anchor.innerText || anchor.getAttribute("aria-label") || anchor.title || "").trim();
    if (!text) return false;
    if (CLOSE_SYMBOL_RE.test(text) || CLOSE_TEXT_RE.test(text)) return false;
    return true;
  }

  function classifyInteraction(event) {
    const path = typeof event.composedPath === "function" ? event.composedPath() : [];
    const nodes = path.length ? path : (event.target instanceof Element ? [event.target] : []);
    const overVideo = isPointOverVideo(event.clientX, event.clientY);

    let anchorNode = null;
    let interactiveButton = null;

    for (let i = 0; i < Math.min(nodes.length, 6); i++) {
      const el = nodes[i];
      if (!(el instanceof Element)) continue;
      if (el.id && el.id.startsWith("__intentguard_")) return null;
      if (el === document.body || el === document.documentElement) break;

      if (el.tagName === "A" && !anchorNode) anchorNode = el;
      if ((el.tagName === "BUTTON" || el.getAttribute("role") === "button") && !interactiveButton) {
        interactiveButton = el;
      }

      if (el.tagName === "VIDEO") {
        return { kind: "video_player", label: "Video player click" };
      }

      const text = String(el.innerText || el.textContent || "").replace(/\s+/g, " ").trim().slice(0, 60);
      const aria = String(el.getAttribute("aria-label") || "");
      const title = String(el.getAttribute("title") || "");
      const cls = typeof el.className === "string" ? el.className : String(el.getAttribute("class") || "");
      const id = String(el.id || "");
      const sig = `${aria} ${title} ${cls} ${id}`;

      if (config.popunderProtection && !EXCLUDE_RE.test(`${text} ${sig}`)) {
        if (
          (text && text.length <= 3 && CLOSE_SYMBOL_RE.test(text)) ||
          (text && text.length <= 40 && CLOSE_TEXT_RE.test(text)) ||
          CLOSE_TOKEN_RE.test(`${cls} ${id}`) ||
          el.hasAttribute("data-dismiss") ||
          el.hasAttribute("data-close")
        ) {
          return { kind: "dismiss_button", label: text || aria || "Close button" };
        }
      }

      if (config.videoPopupProtection && !anchorNode) {
        if (FULLSCREEN_RE.test(`${text} ${sig}`) && (overVideo || isNearVideoContainer(el) || /vjs-|ytp-|plyr/i.test(sig))) {
          return { kind: "video_control_fullscreen", label: "Fullscreen control" };
        }
        if (
          (EXACT_PLAY_RE.test(text) || EXACT_PLAY_RE.test(aria) || PLAY_CLASS_RE.test(sig)) &&
          (overVideo || isNearVideoContainer(el) || /vjs-|ytp-|plyr/i.test(sig))
        ) {
          return { kind: "video_control_play", label: "Play/Pause control" };
        }
        if (
          ((el.tagName === "INPUT" && el.getAttribute("type") === "range") ||
            el.getAttribute("role") === "slider" ||
            el.getAttribute("role") === "progressbar" ||
            TIMELINE_RE.test(sig)) &&
          (overVideo || isNearVideoContainer(el) || /vjs-|ytp-|plyr/i.test(sig))
        ) {
          return { kind: "video_timeline", label: "Video timeline" };
        }
      }
    }

    // Genuine user-initiated normal link: immediately mark as intentional and clear locks.
    if (anchorNode && event.isTrusted && isNormalVisibleAnchor(anchorNode)) {
      lastTrustedLinkAt = Date.now();
      lastProtectedInteraction = null;
      return null;
    }

    if (overVideo && config.videoPopupProtection && !anchorNode) {
      return { kind: "video_player", label: "Video player click" };
    }

    // Generic website button/element click: tracked conservatively (Scenario C).
    if (interactiveButton && !anchorNode) {
      const btnText = String(interactiveButton.innerText || interactiveButton.getAttribute("aria-label") || "").trim().slice(0, 40);
      return { kind: "website_element", label: btnText || "Website button", overVideo };
    }

    return null;
  }

  function onUserPointerOrClick(event) {
    if (!config.enabled) return;
    if (isTrustedSite(location.href)) return;

    // Middle click or Ctrl/Meta click on an anchor is intentional navigation.
    if (event.button === 1 || event.button === 2 || event.ctrlKey || event.metaKey) {
      const path = typeof event.composedPath === "function" ? event.composedPath() : [];
      const anchor = path.find(n => n instanceof HTMLAnchorElement);
      if (anchor && isNormalVisibleAnchor(anchor)) {
        lastTrustedLinkAt = Date.now();
        lastProtectedInteraction = null;
      }
      return;
    }

    if (event.button !== 0) return;
    const match = classifyInteraction(event);
    if (!match) return;

    const now = Date.now();
    const windowMs = Math.min(3000, Math.max(1000, Number(config.popunderWindowMs) || 2000));
    lastProtectedInteraction = {
      kind: match.kind,
      label: match.label,
      overVideo: Boolean(match.overVideo),
      timestamp: now,
      expiresAt: now + windowMs
    };
  }

  window.addEventListener("pointerdown", onUserPointerOrClick, true);
  window.addEventListener("mousedown", onUserPointerOrClick, true);
  window.addEventListener("click", onUserPointerOrClick, true);
  window.addEventListener("auxclick", onUserPointerOrClick, true);
  window.addEventListener("contextmenu", onUserPointerOrClick, true);

  function shouldBlockPopupAttempt(url) {
    if (!config.enabled || !config.interceptWindowOpen) return { block: false };

    const targetUrl = String(url || "");
    if (/^(chrome|chrome-extension|edge|brave|devtools|about:newtab)/i.test(targetUrl)) {
      return { block: false };
    }

    if (targetUrl && isBlocklisted(targetUrl)) {
      return { block: true, reason: "Blocked website rule", label: "Blocked domain" };
    }

    if (isTrustedSite(location.href)) return { block: false };
    if (targetUrl && isTrustedSite(targetUrl)) return { block: false };

    const now = Date.now();
    if (
      lastProtectedInteraction &&
      now <= lastProtectedInteraction.expiresAt &&
      lastTrustedLinkAt <= lastProtectedInteraction.timestamp
    ) {
      // Video player / control / dismiss interactions: block unannounced popup attempts.
      if (lastProtectedInteraction.kind !== "website_element") {
        return {
          block: true,
          reason: lastProtectedInteraction.kind,
          label: lastProtectedInteraction.label
        };
      }
      // Generic website button interaction: block with strong ad/unwanted evidence, or when
      // the button sits over the video player (a confirmed video-popup trigger).
      if (!targetUrl || /^about:blank/i.test(targetUrl) || AD_HEURISTIC_RE.test(targetUrl) || lastProtectedInteraction.overVideo) {
        return {
          block: true,
          reason: "website_element",
          label: lastProtectedInteraction.label
        };
      }
    }

    return { block: false };
  }

  function notifyPrevented(url, info) {
    try {
      document.dispatchEvent(new CustomEvent("__ig_popup_prevented", {
        detail: {
          url: String(url || "about:blank"),
          reason: info.reason,
          triggerLabel: info.label,
          pageUrl: location.href,
          timestamp: Date.now()
        }
      }));
    } catch {
      // Ignore dispatch failures.
    }
  }

  window.open = function patchedWindowOpen(url, target, features) {
    const decision = shouldBlockPopupAttempt(url);
    if (decision.block) {
      notifyPrevented(url, decision);
      return null;
    }
    return nativeOpen.apply(this, arguments);
  };

  HTMLAnchorElement.prototype.click = function patchedAnchorClick() {
    const href = this.getAttribute("href") || this.href || "";
    const isDownload = this.hasAttribute("download");
    const isNewTab = this.target === "_blank";
    if (!isDownload && isNewTab && /^https?:/i.test(href)) {
      const decision = shouldBlockPopupAttempt(href);
      if (decision.block) {
        notifyPrevented(href, decision);
        return;
      }
    }
    return nativeAnchorClick.apply(this, arguments);
  };

  document.addEventListener("__ig_sync_config", event => {
    if (event?.detail && typeof event.detail === "object") {
      config = { ...config, ...event.detail };
    }
  });
})();

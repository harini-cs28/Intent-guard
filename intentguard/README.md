# IntentGuard — Chrome Extension

IntentGuard is a Manifest V3 Chrome extension for:
- **Pop-under Trap Protection**: detecting Close/Dismiss/Skip button clicks and blocking unwanted pop-up/pop-under tabs opened immediately afterward while keeping the original page safe
- detecting unwanted new tabs that navigate to user-blocklisted domains
- warning before suspicious external links when they can be intercepted
- recording the previous page for recovery
- detecting suspicious transparent or clickable overlays over video players and controls (without removing legitimate player controls)

## Important limitations
- Chrome navigation and tab APIs (`chrome.tabs.onCreated`, `chrome.tabs.onUpdated`, `chrome.webNavigation`) observe tab creation and navigation events rather than providing a universal synchronous pre-creation veto for `window.open()` triggered by page scripts. As a result, an unwanted tab may briefly appear for a fraction of a second before IntentGuard closes it and restores focus to your original tab.
- Tabs opened with `rel="noopener"` or cross-process redirects may occasionally omit `openerTabId` depending on Chrome's internal process model; IntentGuard falls back conservatively within a tight 600ms same-window window to avoid false positives on Ctrl+T (`chrome://newtab/`) or external app opens.
- When a newly created tab initially opens as `about:blank`, IntentGuard waits briefly for `tabs.onUpdated` to capture the real destination URL (or closes it after a short grace timeout if it stays blank).
- Video overlay detection is heuristic. It reports suspicious layers and warns the user without automatically removing legitimate player controls.
- This prototype is not a malware scanner and does not guarantee that a site is safe.

## Setup
1. Open `chrome://extensions` in Google Chrome or Chromium.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select the `intentguard` folder.
4. Pin **IntentGuard** from the Extensions menu.

## Local Testing
Serve the `test-page` folder over HTTP (recommended, e.g. `python -m http.server 8080` from the repository root) and open `http://localhost:8080/test-page/popunder-test.html` (or enable **Allow access to file URLs** on the extension details page to open `test-page/popunder-test.html` directly).

Test scenarios included:
- `test-page/silent-video-test.html`: Silent video player pop-up blocking suite (clicking video, Play/Pause, Full Screen, timeline, programmatic `a.click()`, legitimate external links, and clean video player with no popups).
- `test-page/popunder-test.html`: Ad popup Close/Dismiss traps, delayed `about:blank` redirects, rapid multi-popups, and video overlay detection.

## Project files
- `manifest.json`: Manifest V3 configuration, permissions, and `all_frames` content script setup
- `background.js`: Pop-under correlation (`tabs.onCreated` / `tabs.onUpdated`), tab closing, activity logging, DNR blocklist, and navigation recovery
- `content.js`: Close/Dismiss/Skip interaction detection, on-page blocked-tab toast notification, link interception, and multi-point video overlay heuristics
- `popup.html`, `popup.css`, `popup.js`: Extension dashboard with Pop-under protection toggle, notification & detection-window settings, blocked count, last blocked destination, recent activity log, and domain blocklist

# IntentGuard test checklist

## A. Blocklist matching
- Exact host: `ads.example.test`
- Subdomain: `player.ads.example.test`
- Unrelated host: `example.test`
- Invalid URL input

Expected: exact host and its subdomains match; unrelated host does not.

## B. Suspicious click warning
Create a local test page with:
- an anchor to another hostname
- `target="_blank"`
- visible text "Play video"

Expected: IntentGuard intercepts the click and asks before opening.

## C. Known blocked destination
Add the test hostname to the blocklist.

Expected: clicking the link shows a warning. The extension's DNR rule also blocks direct network navigation to the listed host.

## D. New tab
From a test page, open a new tab to a blocklisted hostname.

Expected: background logic checks the new tab and closes it if the blocked URL is observed.

## E. Video overlay
Create a local test page with a video element and a transparent positioned element covering the middle of the player.

Expected: IntentGuard may report a possible overlay. False positives are possible; this is a heuristic, not proof of malicious behaviour.

## F. Recovery
Navigate away from a page and open the extension popup.

Expected: if a cross-domain navigation alert was recorded, the recovery button attempts to return to the saved previous URL.

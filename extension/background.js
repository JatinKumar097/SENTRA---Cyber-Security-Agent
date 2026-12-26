const API = "http://127.0.0.1:8765";

// Rule ID base for dynamic DNR rules (one per blocked domain).
let BLOCK_RULE_ID_BASE = 1000;
let blockedDomains = new Set();

// Track ruleId -> domain so we can remove rules when needed.
let ruleIdToDomain = new Map();

async function postEvent(source, kind, payload) {
  try {
    await fetch(`${API}/events/ingest`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source, kind, payload }),
    });
  } catch (e) {
    // agent may be offline; ignore
  }
}

async function fetchBlockedDomains() {
  try {
    const res = await fetch(`${API}/actions/blocked`);
    if (!res.ok) return;
    const rows = await res.json();
    const domains = new Set();
    for (const row of rows) {
      const target = row.target;
      if (target) domains.add(target.toLowerCase());
    }
    return domains;
  } catch (e) {
    // agent offline; keep existing set
    return null;
  }
}

function ruleForDomain(domain, ruleId) {
  return {
    id: ruleId,
    priority: 1,
    action: { type: "redirect", redirect: { url: chrome.runtime.getURL("blocked.html") } },
    condition: {
      urlFilter: domain,
      resourceTypes: ["main_frame", "sub_frame"],
    },
  };
}

async function applyBlockedRules() {
  if (!chrome.declarativeNetRequest) return;
  // Remove existing dynamic rules we added.
  const existingIds = Array.from(ruleIdToDomain.keys());
  if (existingIds.length) {
    try {
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: existingIds,
      });
    } catch (e) {
      // ignore; we'll re-add below
    }
    ruleIdToDomain.clear();
  }

  const addRules = [];
  let nextId = BLOCK_RULE_ID_BASE;
  for (const domain of blockedDomains) {
    addRules.push(ruleForDomain(domain, nextId));
    ruleIdToDomain.set(nextId, domain);
    nextId += 1;
  }

  if (addRules.length) {
    try {
      await chrome.declarativeNetRequest.updateDynamicRules({ addRules });
    } catch (e) {
      console.error("SENTRA: failed to add DNR rules", e);
    }
  }
}

async function refreshBlockList() {
  const domains = await fetchBlockedDomains();
  if (domains !== null) {
    blockedDomains = domains;
    await applyBlockedRules();
  }
}

// Refresh the block list periodically (in case the agent blocked while the
// extension was offline or a rule was reverted).
setInterval(refreshBlockList, 15000);

chrome.runtime.onInstalled.addListener(refreshBlockList);

// Report navigations and check blocking.
chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const url = details.url;
  postEvent("browser", "url_visit", { url: details.url, tabId: details.tabId });

  // If the destination is blocked, redirect the tab to the blocked page.
  try {
    const u = new URL(url);
    if (blockedDomains.has(u.hostname.toLowerCase())) {
      chrome.tabs.update(details.tabId, { url: chrome.runtime.getURL("blocked.html") });
    }
  } catch (e) {
    // ignore unparseable URLs
  }
});

chrome.downloads.onCreated.addListener((item) => {
  postEvent("browser", "download_start", {
    url: item.url,
    filename: item.filename,
    mime: item.mime,
    totalBytes: item.totalBytes,
  });
});

chrome.downloads.onChanged.addListener((delta) => {
  if (delta.state && delta.state.current === "complete") {
    postEvent("browser", "download_complete", { id: delta.id });
  }
});

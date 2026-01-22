// ZekiRecon: VirusTotal Link Sandbox (MV3)
// Service worker for context menu + VirusTotal fetch

const MENU_ID = "zekirecon-scan-link";
// Use packaged icon for notifications (more reliable than data URLs)
const ICON_URL = chrome.runtime.getURL("ZekiReconIcon.png");

function ensureContextMenu() {
  try {
    chrome.contextMenus.removeAll(() => {
      if (chrome.runtime.lastError) {
        console.error("ZekiRecon: removeAll error:", chrome.runtime.lastError.message);
        return;
      }
      chrome.contextMenus.create(
        {
          id: MENU_ID,
          title: "Scan Link with ZekiRecon",
          contexts: ["link"],
        },
        () => {
          if (chrome.runtime.lastError) {
            console.error("ZekiRecon: context menu error:", chrome.runtime.lastError.message);
          } else {
            console.debug("ZekiRecon: context menu ready.");
          }
        }
      );
    });
  } catch (e) {
    console.error("ZekiRecon: ensureContextMenu failed", e);
  }
}

function encodeUrlToVTId(url) {
  // VirusTotal expects standard base64 of the URL, without padding
  const bytes = new TextEncoder().encode(url);
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  const base64 = btoa(binary).replace(/=+$/, "");
  return base64;
}

function getVTReportUrl(url) {
  const id = encodeUrlToVTId(url);
  return `https://www.virustotal.com/gui/url/${id}`;
}

function showNotification(title, message) {
  return new Promise((resolve) => {
    const options = {
      type: "basic",
      iconUrl: ICON_URL,
      title,
      message,
      priority: 2,
      requireInteraction: true,
    };
    chrome.notifications.create(options, (id) => {
      if (chrome.runtime.lastError) {
        console.error("ZekiRecon: notification error:", chrome.runtime.lastError.message);
      } else {
        console.debug("ZekiRecon: notification shown", id);
      }
      resolve(id);
    });
  });
}

// Create menu on install
chrome.runtime.onInstalled.addListener(() => {
  ensureContextMenu();
});

// Create menu on startup
chrome.runtime.onStartup?.addListener(() => {
  ensureContextMenu();
});

// Also create menu when service worker starts (with delay to ensure context is ready)
setTimeout(() => {
  ensureContextMenu();
}, 100);

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  console.log("ZekiRecon: Context menu clicked", info);
  try {
    if (info.menuItemId !== MENU_ID || !info.linkUrl) {
      console.log("ZekiRecon: Not our menu or no link");
      return;
    }

    const url = info.linkUrl;
    console.log("ZekiRecon: Scanning URL:", url);
    const { vtApiKey } = await chrome.storage.local.get("vtApiKey");
    console.log("ZekiRecon: API key present:", !!vtApiKey);

    if (!vtApiKey) {
      // Redirect to setup page
      await chrome.tabs.create({
        url: chrome.runtime.getURL("setup.html")
      });
      return;
    }

    const id = encodeUrlToVTId(url);
    // Important: path-encode the Base64 so '/' and '+' don't break the route
    const endpoint = `https://www.virustotal.com/api/v3/urls/${encodeURIComponent(id)}`;
    console.log("ZekiRecon: Fetching from:", endpoint);

    const resp = await fetch(endpoint, {
      method: "GET",
      headers: {
        "x-apikey": vtApiKey,
      },
    });
    console.log("ZekiRecon: Response status:", resp.status);

    if (resp.status === 401) {
      await showNotification(
        "Unauthorized (401)",
        "Invalid or missing VirusTotal API key."
      );
      return;
    }

    if (resp.status === 404) {
      console.log("ZekiRecon: No existing report, submitting URL for scan...");
      await showNotification(
        "ZekiRecon: Scanning...",
        "URL submitted for analysis. Please wait..."
      );
      
      // Submit URL for scanning
      const scanResult = await submitUrlForScan(url, vtApiKey);
      if (!scanResult.success) {
        await showNotification(
          "Scan Submission Failed",
          scanResult.error || "Could not submit URL to VirusTotal."
        );
        await openResultsTab(url, null, null, scanResult.error || "Scan submission failed");
        return;
      }
      
      // Show waiting status
      await openResultsTab(url, null, null, null, "waiting", scanResult.analysisId);
      
      // Poll for results
      const pollResult = await pollForResults(url, vtApiKey);
      
      if (pollResult.success) {
        // Extract stats from completed scan
        const attrs = pollResult.data.attributes;
        const stats = attrs.last_analysis_stats || {};
        const categories = attrs.categories || {};
        const reputation = attrs.reputation || 0;
        const totalVotes = attrs.total_votes || {};
        const vtReportUrl = getVTReportUrl(url);
        
        await showNotification(
          "Scan Complete!",
          `Analysis finished. Results are ready.`,
          true
        );
        
        await openResultsTab(
          url,
          stats,
          { categories, reputation, totalVotes, vtUrl: vtReportUrl },
          null
        );
      } else {
        await openResultsTab(url, null, null, pollResult.error || "Scan timeout");
      }
      return;
    }

    if (!resp.ok) {
      const text = await resp.text().catch(() => "");
      await showNotification(
        `Error ${resp.status}`,
        (text || "Request failed.").slice(0, 200)
      );
      return;
    }

    const data = await resp.json();
    console.log("ZekiRecon: API response:", data);
    
    const attributes = data?.data?.attributes;
    const stats = attributes?.last_analysis_stats;
    const categories = attributes?.categories || {};
    const reputation = attributes?.reputation;
    const totalVotes = attributes?.total_votes;

    if (!stats) {
      console.warn("ZekiRecon: No stats in response");
      await showNotification(
        "ZekiRecon",
        "No analysis stats available in VirusTotal response."
      );
      await openResultsTab(url, null, null, "No analysis stats available");
      return;
    }

    const malicious = Number(stats.malicious || 0);
    const suspicious = Number(stats.suspicious || 0);
    const harmless = Number(stats.harmless || 0);
    const undetected = Number(stats.undetected || 0);
    const timeout = Number(stats.timeout || 0);

    // Get category info
    const categoryList = Object.entries(categories)
      .map(([vendor, cat]) => cat)
      .filter((cat) => cat && cat !== "unassigned")
      .slice(0, 3);

    const msg = `Malicious: ${malicious} | Suspicious: ${suspicious} | Harmless: ${harmless}`;
    console.log("ZekiRecon: Stats -", msg);

    await showNotification("ZekiRecon • VirusTotal", msg);
    await openResultsTab(
      url,
      { malicious, suspicious, harmless, undetected, timeout },
      { categories: categoryList, reputation, totalVotes },
      null,
      null,
      null
    );
  } catch (err) {
    console.error("ZekiRecon: Error during scan:", err);
    await showNotification("Network/Error", String(err?.message || err));
    await openResultsTab(info.linkUrl || "unknown", null, null, String(err?.message || err), null, null);
  }
});

async function submitUrlForScan(url, apiKey) {
  try {
    const formData = new URLSearchParams();
    formData.append("url", url);

    const resp = await fetch("https://www.virustotal.com/api/v3/urls", {
      method: "POST",
      headers: {
        "x-apikey": apiKey,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: formData.toString(),
    });

    if (!resp.ok) {
      const text = await resp.text().catch(() => "");
      console.error("ZekiRecon: Scan submission failed:", resp.status, text);
      return { success: false, error: `Submission failed (${resp.status})` };
    }

    const data = await resp.json();
    const analysisId = data?.data?.id;
    console.log("ZekiRecon: URL submitted for analysis:", analysisId);
    return { success: true, analysisId };
  } catch (err) {
    console.error("ZekiRecon: Submit error:", err);
    return { success: false, error: String(err?.message || err) };
  }
}

// Poll for scan results
async function pollForResults(url, vtApiKey, maxAttempts = 20) {
  const urlId = encodeUrlToVTId(url);
  
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    // Wait 3 seconds between checks
    await new Promise(resolve => setTimeout(resolve, 3000));
    
    console.log(`ZekiRecon: Polling attempt ${attempt + 1}/${maxAttempts}`);
    
    try {
      const resp = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
        headers: { "x-apikey": vtApiKey }
      });
      
      if (resp.ok) {
        const data = await resp.json();
        const attrs = data.data?.attributes;
        const stats = attrs?.last_analysis_stats;
        
        // Check if analysis is complete - must have actual results, not all zeros
        if (stats && (stats.malicious > 0 || stats.suspicious > 0 || stats.harmless > 0 || stats.undetected > 0)) {
          console.log("ZekiRecon: Scan complete with results!");
          return { success: true, data: data.data };
        } else {
          console.log("ZekiRecon: Scan still in progress (no results yet)...");
        }
      }
    } catch (err) {
      console.error("ZekiRecon: Polling error:", err);
    }
  }
  
  return { success: false, error: "Scan timeout - taking longer than expected" };
}

function openResultsTab(url, stats, context, error, status, analysisId) {
  const params = new URLSearchParams({
    url: url,
    malicious: stats?.malicious ?? "",
    suspicious: stats?.suspicious ?? "",
    harmless: stats?.harmless ?? "",
    undetected: stats?.undetected ?? "",
    timeout: stats?.timeout ?? "",
    categories: context?.categories ? JSON.stringify(context.categories) : "",
    reputation: context?.reputation ?? "",
    totalVotes: context?.totalVotes ? JSON.stringify(context.totalVotes) : "",
    vtUrl: getVTReportUrl(url),
    error: error || "",
    status: status || "",
    analysisId: analysisId || "",
  });
  chrome.tabs.create({
    url: `results.html?${params.toString()}`,
  });
}

// ZekiRecon Results Page Script

const params = new URLSearchParams(window.location.search);
const url = params.get("url") || "Unknown";
const malicious = params.get("malicious");
const suspicious = params.get("suspicious");
const harmless = params.get("harmless");
const undetected = params.get("undetected");
const timeout = params.get("timeout");
const categoriesStr = params.get("categories");
const reputation = params.get("reputation");
const totalVotesStr = params.get("totalVotes");
const vtUrl = params.get("vtUrl");
const error = params.get("error");
const status = params.get("status");
const analysisId = params.get("analysisId");

// Always show URL immediately
document.getElementById("url").textContent = decodeURIComponent(url);

// Show scanning status if URL was just submitted
if (status === "waiting" || status === "scanning") {
  const scanDiv = document.createElement("div");
  scanDiv.className = "scanning-card";
  scanDiv.innerHTML = `
    <h2>⏳ Analysis in Progress</h2>
    <p>Waiting for VirusTotal to complete the analysis...</p>
    <p style="margin-top: 1rem; font-size: 0.85rem; color: #9999aa;">This usually takes 30-60 seconds. The page will automatically update when results are ready.</p>
  `;
  document.getElementById("scanning-container").appendChild(scanDiv);
  
  // Hide stats section while scanning
  document.getElementById("stats-container").style.display = "none";
  
  // Stop processing - don't show error in console
  // The page will update automatically when results are ready
}

if (error) {
  const errorDiv = document.createElement("div");
  errorDiv.className = "error-card";
  errorDiv.innerHTML = `<strong>Error:</strong> ${error}`;
  document.getElementById("error-container").appendChild(errorDiv);
}

// Display categories and reputation
if (categoriesStr || reputation || totalVotesStr) {
  const infoContainer = document.getElementById("info-container");
  
  if (categoriesStr) {
    try {
      const categories = JSON.parse(categoriesStr);
      if (categories.length > 0) {
        const catDiv = document.createElement("div");
        catDiv.className = "info-card";
        catDiv.innerHTML = `<strong>Categories:</strong>`;
        const catBadges = document.createElement("div");
        catBadges.className = "categories";
        categories.forEach(cat => {
          const badge = document.createElement("span");
          badge.className = "category-badge";
          badge.textContent = cat;
          catBadges.appendChild(badge);
        });
        catDiv.appendChild(catBadges);
        infoContainer.appendChild(catDiv);
      }
    } catch (e) {
      console.error("Failed to parse categories:", e);
    }
  }

  if (reputation) {
    const repDiv = document.createElement("div");
    repDiv.className = "info-card";
    const repValue = Number(reputation);
    const repColor = repValue < 0 ? "#ef4444" : repValue > 0 ? "#10b981" : "#6b7280";
    repDiv.innerHTML = `<strong>Reputation Score:</strong> <span style="color: ${repColor}; font-weight: 600;">${reputation}</span>`;
    infoContainer.appendChild(repDiv);
  }

  if (totalVotesStr) {
    try {
      const votes = JSON.parse(totalVotesStr);
      if (votes.harmless || votes.malicious) {
        const voteDiv = document.createElement("div");
        voteDiv.className = "info-card";
        voteDiv.innerHTML = `<strong>Community Votes:</strong> <span style="color: #10b981;">${votes.harmless || 0}</span> harmless | <span style="color: #ef4444;">${votes.malicious || 0}</span> malicious`;
        infoContainer.appendChild(voteDiv);
      }
    } catch (e) {
      console.error("Failed to parse votes:", e);
    }
  }
}

// Display stats if available
if (malicious !== null && malicious !== "" && malicious !== undefined) {
  document.getElementById("malicious").textContent = malicious;
  document.getElementById("suspicious").textContent = suspicious || "0";
  document.getElementById("harmless").textContent = harmless || "0";
  document.getElementById("undetected").textContent = undetected || "0";
  
  // Calculate threat level
  const mal = Number(malicious);
  const sus = Number(suspicious);
  const harm = Number(harmless);
  const undet = Number(undetected);
  const total = mal + sus + harm + undet;
  
  // Show threat indicator
  const threatIndicator = document.getElementById("threat-indicator");
  threatIndicator.style.display = "block";
  
  // Determine threat level
  let threatIcon, threatStatus, threatDesc, threatClass;
  if (mal > 0 || sus > 2) {
    threatIcon = "■";
    threatStatus = "THREAT DETECTED";
    threatDesc = "This URL has been flagged by security vendors";
    threatClass = "threat";
  } else if (sus > 0) {
    threatIcon = "▲";
    threatStatus = "SUSPICIOUS";
    threatDesc = "Some vendors have flagged suspicious behavior";
    threatClass = "suspicious";
  } else if (harm > 0) {
    threatIcon = "●";
    threatStatus = "SAFE";
    threatDesc = "No threats detected by security vendors";
    threatClass = "safe";
  } else {
    threatIcon = "◆";
    threatStatus = "UNKNOWN";
    threatDesc = "Limited scan data available";
    threatClass = "unknown";
  }
  
  const threatIconEl = document.getElementById("threat-icon");
  const threatStatusEl = document.getElementById("threat-status");
  
  threatIconEl.textContent = threatIcon;
  threatStatusEl.textContent = threatStatus;
  threatStatusEl.className = `threat-status ${threatClass}`;
  document.getElementById("threat-desc").textContent = threatDesc;
  
  // Update quick stats
  document.getElementById("total-scans").textContent = total;
  const detectionRate = total > 0 ? Math.round(((mal + sus) / total) * 100) + "%" : "0%";
  document.getElementById("detection-rate").textContent = detectionRate;
  
  if (timeout && timeout !== "0") {
    const timeoutCard = document.createElement("div");
    timeoutCard.className = "stat-card";
    timeoutCard.innerHTML = `
      <div class="stat-value timeout">${timeout}</div>
      <div class="stat-label">Timeout</div>
    `;
    document.getElementById("stats-container").appendChild(timeoutCard);
  }
} else if (!error && status !== "scanning" && status !== "waiting") {
  // No stats and no error - show message
  document.getElementById("stats-container").innerHTML =
    '<div class="info-card">No analysis stats available from VirusTotal yet.</div>';
}

// Add link to full VirusTotal report
if (vtUrl && status !== "scanning" && status !== "waiting") {
  const linkContainer = document.getElementById("vt-link-container");
  const link = document.createElement("a");
  link.href = vtUrl;
  link.target = "_blank";
  link.className = "btn-vt";
  link.textContent = "🔍 View Full Report on VirusTotal";
  linkContainer.appendChild(link);
}

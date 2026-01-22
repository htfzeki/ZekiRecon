// ZekiRecon Options Page: save VirusTotal API key

const apiKeyInput = document.getElementById("apiKey");
const saveBtn = document.getElementById("save");
const clearBtn = document.getElementById("clear");
const statusEl = document.getElementById("status");

function setStatus(msg, timeout = 2000) {
  statusEl.textContent = msg;
  if (timeout) setTimeout(() => (statusEl.textContent = ""), timeout);
}

async function loadKey() {
  try {
    const { vtApiKey } = await chrome.storage.local.get("vtApiKey");
    apiKeyInput.value = vtApiKey || "";
  } catch (err) {
    setStatus("Failed to load key: " + String(err?.message || err), 4000);
  }
}

async function saveKey() {
  const vtApiKey = apiKeyInput.value.trim();
  try {
    await chrome.storage.local.set({ vtApiKey });
    setStatus("Saved.");
  } catch (err) {
    setStatus("Failed to save: " + String(err?.message || err), 4000);
  }
}

async function clearKey() {
  try {
    await chrome.storage.local.remove("vtApiKey");
    apiKeyInput.value = "";
    setStatus("Cleared.");
  } catch (err) {
    setStatus("Failed to clear: " + String(err?.message || err), 4000);
  }
}

saveBtn.addEventListener("click", () => {
  saveKey();
});

clearBtn.addEventListener("click", () => {
  clearKey();
});

// Initialize
loadKey();

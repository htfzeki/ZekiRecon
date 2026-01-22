// Setup Page Script

const apiKeyInput = document.getElementById("api-key");
const saveBtn = document.getElementById("save-btn");
const statusMessage = document.getElementById("status-message");

// Load existing API key if available
chrome.storage.local.get(["vtApiKey"], (result) => {
  if (result.vtApiKey) {
    apiKeyInput.value = result.vtApiKey;
  }
});

function showStatus(message, isSuccess = true) {
  statusMessage.textContent = message;
  statusMessage.className = `status-message ${isSuccess ? "success" : "error"}`;
  setTimeout(() => {
    statusMessage.className = "status-message";
  }, 3000);
}

saveBtn.addEventListener("click", () => {
  const apiKey = apiKeyInput.value.trim();
  
  if (!apiKey) {
    showStatus("Please enter your API key", false);
    return;
  }

  if (apiKey.length < 10) {
    showStatus("API key seems too short. Please check and try again.", false);
    return;
  }

  // Save to storage
  chrome.storage.local.set({ vtApiKey: apiKey }, () => {
    showStatus("API key saved successfully", true);
    setTimeout(() => {
      // Simply close this tab
      window.close();
    }, 1000);
  });
});

// Allow Enter key to save
apiKeyInput.addEventListener("keypress", (e) => {
  if (e.key === "Enter") {
    saveBtn.click();
  }
});

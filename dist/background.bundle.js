(() => {
  // src/background.js
  var creating;
  async function setupOffscreenDocument(path) {
    const offscreenUrl = chrome.runtime.getURL(path);
    const existingContexts = await chrome.runtime.getContexts({
      contextTypes: ["OFFSCREEN_DOCUMENT"],
      documentUrls: [offscreenUrl]
    });
    if (existingContexts.length > 0) {
      return;
    }
    if (creating) {
      await creating;
    } else {
      creating = chrome.offscreen.createDocument({
        url: path,
        reasons: ["WORKERS"],
        // Valid reason for running heavy background scripts
        justification: "Run WebGPU LLM model for privacy detection"
      });
      await creating;
      creating = null;
    }
  }
  setupOffscreenDocument("src/offscreen.html").catch(console.error);
  chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.type === "LLM_PROGRESS") {
      chrome.tabs.query({}, (tabs) => {
        for (const tab of tabs) {
          chrome.tabs.sendMessage(tab.id, request).catch(() => {
          });
        }
      });
      return;
    }
    if (request.type === "ANALYZE_TEXT") {
      setupOffscreenDocument("src/offscreen.html").then(() => {
        chrome.runtime.sendMessage({
          type: "ANALYZE_TEXT_LLM",
          text: request.text
        }, (response) => {
          if (chrome.runtime.lastError) {
            sendResponse({ alerts: [], error: chrome.runtime.lastError.message });
          } else {
            sendResponse(response);
          }
        });
      }).catch((err) => {
        console.error("Failed to setup offscreen document:", err);
        sendResponse({ alerts: [], error: err.toString() });
      });
      return true;
    }
  });
})();

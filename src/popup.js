document.addEventListener('DOMContentLoaded', () => {
  const elements = {
    keys: document.getElementById('rule-keys'),
    pii: document.getElementById('rule-pii'),
    emails: document.getElementById('rule-emails'),
    financial: document.getElementById('rule-financial'),
    ips: document.getElementById('rule-ips'),
    health: document.getElementById('rule-health')
  };

  const DEFAULT_RULES = {
    keys: true,
    pii: true,
    emails: true,
    financial: true,
    ips: true,
    health: true
  };

  // Load saved settings
  chrome.storage.local.get(['privoxRules'], (result) => {
    const rules = { ...DEFAULT_RULES, ...(result.privoxRules || {}) };

    if (elements.keys) elements.keys.checked = rules.keys !== false;
    if (elements.pii) elements.pii.checked = rules.pii !== false;
    if (elements.emails) elements.emails.checked = rules.emails !== false;
    if (elements.financial) elements.financial.checked = rules.financial !== false;
    if (elements.ips) elements.ips.checked = rules.ips !== false;
    if (elements.health) elements.health.checked = rules.health !== false;
  });

  // Save settings on change
  const saveSettings = () => {
    const rules = {
      keys: elements.keys ? elements.keys.checked : true,
      pii: elements.pii ? elements.pii.checked : true,
      emails: elements.emails ? elements.emails.checked : true,
      financial: elements.financial ? elements.financial.checked : true,
      ips: elements.ips ? elements.ips.checked : true,
      health: elements.health ? elements.health.checked : true
    };
    chrome.storage.local.set({ privoxRules: rules });
  };

  for (const el of Object.values(elements)) {
    if (el) {
      el.addEventListener('change', saveSettings);
    }
  }
});

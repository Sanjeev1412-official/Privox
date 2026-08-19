import { getEncoding } from "js-tiktoken";

// --- Configuration & Initialization ---
const MAX_CONTEXT_TOKENS = 128000;

const CATEGORY_CONFIG = {
  CREDENTIALS: {
    label: "CREDENTIAL",
    icon: "🔑",
    code: "CRIT",
    color: "#ef4444"
  },
  PII: {
    label: "PII DATA",
    icon: "👤",
    code: "PRIV",
    color: "#c084fc"
  },
  FINANCIAL: {
    label: "FINANCIAL",
    icon: "💳",
    code: "WARN",
    color: "#fbbf24"
  },
  INFRASTRUCTURE: {
    label: "NETWORK",
    icon: "🌐",
    code: "NODE",
    color: "#38bdf8"
  },
  HEALTH: {
    label: "HEALTH ID",
    icon: "🏥",
    code: "MED",
    color: "#34d399"
  },
  CONFIDENTIAL: {
    label: "RESTRICTED",
    icon: "🔒",
    code: "CONF",
    color: "#fb923c"
  }
};

const PRIVACY_PATTERNS = {
  // === CREDENTIALS & SECRETS ===
  openaiKey: {
    category: 'CREDENTIALS',
    label: 'OpenAI Key',
    rule: 'keys',
    tag: 'OPENAI_KEY',
    regex: /\b(?:sk-[a-zA-Z0-9]{48}|sk-proj-[a-zA-Z0-9_-]{40,}|sk-admin-[a-zA-Z0-9_-]{40,})\b/g
  },
  anthropicKey: {
    category: 'CREDENTIALS',
    label: 'Anthropic Key',
    rule: 'keys',
    tag: 'ANTHROPIC_KEY',
    regex: /\bsk-ant-[a-zA-Z0-9_-]{30,}\b/g
  },
  googleApiKey: {
    category: 'CREDENTIALS',
    label: 'Google/Gemini Key',
    rule: 'keys',
    tag: 'GOOGLE_KEY',
    regex: /\bAIza[0-9A-Za-z-_]{35}\b/g
  },
  awsAccessKey: {
    category: 'CREDENTIALS',
    label: 'AWS Access Key',
    rule: 'keys',
    tag: 'AWS_KEY',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g
  },
  awsSecretKey: {
    category: 'CREDENTIALS',
    label: 'AWS Secret Key',
    rule: 'keys',
    tag: 'AWS_SECRET',
    regex: /(?:aws_secret_access_key|aws_secret_key|secret_access_key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/gi,
    extractGroup: 1
  },
  githubToken: {
    category: 'CREDENTIALS',
    label: 'GitHub Token',
    rule: 'keys',
    tag: 'GITHUB_TOKEN',
    regex: /\b(?:ghp_[a-zA-Z0-9]{36}|gho_[a-zA-Z0-9]{36}|ghu_[a-zA-Z0-9]{36}|ghs_[a-zA-Z0-9]{36}|ghr_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{82})\b/g
  },
  slackToken: {
    category: 'CREDENTIALS',
    label: 'Slack Token',
    rule: 'keys',
    tag: 'SLACK_TOKEN',
    regex: /\bxox[baprs]-[a-zA-Z0-9-]{10,}\b/g
  },
  stripeKey: {
    category: 'CREDENTIALS',
    label: 'Stripe Key',
    rule: 'keys',
    tag: 'STRIPE_KEY',
    regex: /\b(?:sk|pk|rk)_(?:live|test)_[a-zA-Z0-9]{24,}\b/g
  },
  huggingFaceToken: {
    category: 'CREDENTIALS',
    label: 'HuggingFace Token',
    rule: 'keys',
    tag: 'HUGGINGFACE_TOKEN',
    regex: /\bhf_[a-zA-Z0-9]{34,}\b/g
  },
  openrouterKey: {
    category: 'CREDENTIALS',
    label: 'OpenRouter Key',
    rule: 'keys',
    tag: 'OPENROUTER_KEY',
    regex: /\bgsk_[a-zA-Z0-9]{36,}\b/g
  },
  jwt: {
    category: 'CREDENTIALS',
    label: 'JWT Token',
    rule: 'keys',
    tag: 'JWT',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g
  },
  hexKey: {
    category: 'CREDENTIALS',
    label: 'API/Secret Key',
    rule: 'keys',
    tag: 'HEX_KEY',
    regex: /\b[a-f0-9]{32}\b/gi
  },
  bearerToken: {
    category: 'CREDENTIALS',
    label: 'Bearer Token',
    rule: 'keys',
    tag: 'BEARER_TOKEN',
    regex: /Bearer\s+([A-Za-z0-9\-._~+/]+=*)/gi,
    extractGroup: 1
  },
  privateKeyBlock: {
    category: 'CREDENTIALS',
    label: 'Private Key',
    rule: 'keys',
    tag: 'PRIVATE_KEY',
    regex: /-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|PGP|ENCRYPTED|PRIVATE)\s+KEY(?: BLOCK)?-----[\s\S]+?-----END\s+(?:RSA|DSA|EC|OPENSSH|PGP|ENCRYPTED|PRIVATE)\s+KEY(?: BLOCK)?-----/g
  },
  dbCredentials: {
    category: 'CREDENTIALS',
    label: 'DB Credentials',
    rule: 'keys',
    tag: 'DB_CREDENTIALS',
    regex: /[a-zA-Z0-9+.-]+:\/\/[a-zA-Z0-9_.-]+:[^@\s]+@[a-zA-Z0-9_.-]+(?::\d+)?(?:\/[^\s]*)?/g
  },
  passwordInText: {
    category: 'CREDENTIALS',
    label: 'Password',
    rule: 'keys',
    tag: 'PASSWORD',
    regex: /\b(?:password|passwd|pwd|passphrase|secret_key|master_key|db_password|api_secret)\s*[:=]\s*["']?([^\s"';]{4,})["']?/gi,
    extractGroup: 1
  },
  pinCode: {
    category: 'CREDENTIALS',
    label: 'PIN Code',
    rule: 'keys',
    tag: 'PIN',
    regex: /\b(?:pin|pin_code|atm_pin|security_pin)\s*[:=]\s*["']?(\d{4,8})["']?/gi,
    extractGroup: 1
  },

  // === PERSONAL IDENTIFIABLE INFORMATION (PII) ===
  email: {
    category: 'PII',
    label: 'Email Address',
    rule: 'emails',
    tag: 'EMAIL',
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g
  },
  phoneNumber: {
    category: 'PII',
    label: 'Phone Number',
    rule: 'pii',
    tag: 'PHONE_NUMBER',
    regex: /(?:(?:\+?\d{1,3}[\s-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s.-]?)?\b\d{3,5}[\s.-]?\d{3,5}\b/g,
    validate: (val) => {
      const digits = val.replace(/\D/g, '');
      if (digits.length < 7 || digits.length > 15) return false;
      if (/^(\d)\1+$/.test(digits)) return false;
      if (!/[()\-+.\s]/.test(val) && digits.length < 10) return false;
      return true;
    }
  },
  ssn: {
    category: 'PII',
    label: 'US SSN',
    rule: 'pii',
    tag: 'SSN',
    regex: /\b(?!000|666|9\d{2})\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}\b/g
  },
  aadhaar: {
    category: 'PII',
    label: 'Aadhaar ID',
    rule: 'pii',
    tag: 'AADHAAR',
    regex: /\b[2-9]\d{3}\s\d{4}\s\d{4}(?!\s*\d)\b/g
  },
  ukNino: {
    category: 'PII',
    label: 'UK NIN',
    rule: 'pii',
    tag: 'UK_NINO',
    regex: /\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\s*\d{2}\s*\d{2}\s*\d{2}\s*[A-D]\b/gi
  },
  passportNumber: {
    category: 'PII',
    label: 'Passport Number',
    rule: 'pii',
    tag: 'PASSPORT',
    regex: /\b(?:passport|pass#|passport_no|passport\s+number)\s*[:=]?\s*["']?([A-Z0-9]{6,12})["']?/gi,
    extractGroup: 1
  },
  driverLicense: {
    category: 'PII',
    label: "Driver's License",
    rule: 'pii',
    tag: 'DRIVERS_LICENSE',
    regex: /\b(?:dl|drivers_license|driver_license|license_no|licence_number)\s*[:=]?\s*["']?([A-Z0-9-]{6,15})["']?/gi,
    extractGroup: 1
  },
  dateOfBirth: {
    category: 'PII',
    label: 'Date of Birth',
    rule: 'pii',
    tag: 'DOB',
    regex: /\b(?:DOB|Date of Birth|born on|birthdate|birth_date)(?:\s+is|\s*[:=])?\s*["']?((?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}[/-]\d{1,2}[/-]\d{1,2}|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2},?\s+\d{4}))\b/gi,
    extractGroup: 1
  },
  physicalAddress: {
    category: 'PII',
    label: 'Physical Address',
    rule: 'pii',
    tag: 'ADDRESS',
    regex: /\b\d{1,5}\s+(?:[A-Z][a-zA-Z0-9.\s]+)?\b(?:Street|St\.|St|Avenue|Ave\.|Ave|Road|Rd\.|Rd|Boulevard|Blvd\.|Blvd|Drive|Dr\.|Dr|Lane|Ln\.|Ln|Way|Court|Ct\.|Ct|Terrace|Ter\.|Ter|Place|Pl\.|Pl|Parkway|Pkwy\.|Pkwy|Circle|Cir\.|Cir|Apartment|Apt\.|Apt|Suite|Ste\.|Ste|Building|Bldg|Floor|Fl)\b(?:[A-Za-z0-9\s,.-]{0,60}?\b\d{5}(?:-\d{4})?\b)?/g,
    validate: (val) => {
      return val.trim().length >= 8 && /[A-Z]/.test(val) && !val.includes('\n');
    }
  },

  // === FINANCIAL INFORMATION ===
  creditCard: {
    category: 'FINANCIAL',
    label: 'Credit Card',
    rule: 'financial',
    tag: 'CREDIT_CARD',
    regex: /\b(?:\d{4}[ -]?){3}\d{4}\b|\b(?:\d{4}[ -]?\d{6}[ -]?\d{5})\b/g,
    validate: (val) => {
      const cleaned = val.replace(/[\s-]/g, '');
      if (cleaned.length < 13 || cleaned.length > 19) return false;
      let sum = 0;
      let shouldDouble = false;
      for (let i = cleaned.length - 1; i >= 0; i--) {
        let digit = parseInt(cleaned.charAt(i), 10);
        if (isNaN(digit)) return false;
        if (shouldDouble) {
          digit *= 2;
          if (digit > 9) digit -= 9;
        }
        sum += digit;
        shouldDouble = !shouldDouble;
      }
      return sum % 10 === 0;
    }
  },
  cvv: {
    category: 'FINANCIAL',
    label: 'Card CVV',
    rule: 'financial',
    tag: 'CVV',
    regex: /\b(?:cvv|cvc|cid|security_code|card_verification)\s*[:=]\s*["']?(\d{3,4})["']?\b/gi,
    extractGroup: 1
  },
  iban: {
    category: 'FINANCIAL',
    label: 'Bank IBAN',
    rule: 'financial',
    tag: 'IBAN',
    regex: /\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}([A-Z0-9]?){0,16}\b/g
  },
  bankRouting: {
    category: 'FINANCIAL',
    label: 'Routing Number',
    rule: 'financial',
    tag: 'ROUTING_NUMBER',
    regex: /\b(?:routing|aba|routing_number|transit_number)\s*[:=]\s*["']?(\d{9})["']?\b/gi,
    extractGroup: 1
  },
  upiId: {
    category: 'FINANCIAL',
    label: 'UPI ID',
    rule: 'financial',
    tag: 'UPI_ID',
    regex: /\b[a-zA-Z0-9.\-_]{2,64}@(okhdfcbank|oksbi|okicici|okaxis|paytm|upi|ybl|ibl|axl|apl|sbi|hdfcbank|icici|barodampay|waaxis|idfcbank|federal|kotak)\b/gi
  },
  cryptoBtc: {
    category: 'FINANCIAL',
    label: 'Bitcoin Address',
    rule: 'financial',
    tag: 'BTC_ADDRESS',
    regex: /\b(?:1[a-km-zA-HJ-NP-Z1-9]{25,34}|3[a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-zA-HJ-NP-Z0-9]{25,62})\b/g
  },
  cryptoEth: {
    category: 'FINANCIAL',
    label: 'Ethereum Address',
    rule: 'financial',
    tag: 'ETH_ADDRESS',
    regex: /\b0x[a-fA-F0-9]{40}\b/g
  },

  // === INFRASTRUCTURE & NETWORK ===
  ipv4: {
    category: 'INFRASTRUCTURE',
    label: 'IP Address (IPv4)',
    rule: 'ips',
    tag: 'IPV4',
    regex: /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g,
    validate: (val) => {
      if (val === '0.0.0.0' || val.startsWith('0.')) return false;
      return true;
    }
  },
  macAddress: {
    category: 'INFRASTRUCTURE',
    label: 'MAC Address',
    rule: 'ips',
    tag: 'MAC_ADDRESS',
    regex: /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g
  },
  internalUrl: {
    category: 'INFRASTRUCTURE',
    label: 'Internal URL',
    rule: 'ips',
    tag: 'INTERNAL_URL',
    regex: /\b(?:https?:\/\/)?(?:localhost|127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d{1,5})?(?:\/[^\s"']*)?\b/g
  },

  // === HEALTH & MEDICAL INFORMATION ===
  medicalRecordNumber: {
    category: 'HEALTH',
    label: 'Medical Record (MRN)',
    rule: 'health',
    tag: 'MRN',
    regex: /\b(?:mrn|medical_record|patient_id|patient_no|chart_number)\s*[:#=]\s*["']?([A-Za-z0-9-]{5,15})["']?\b/gi,
    extractGroup: 1
  },
  healthInsuranceId: {
    category: 'HEALTH',
    label: 'Health Insurance ID',
    rule: 'health',
    tag: 'INSURANCE_ID',
    regex: /\b(?:insurance_id|policy_number|member_id|health_plan_id|medicaid_id|medicare_id)\s*[:#=]\s*["']?([A-Za-z0-9-]{6,16})["']?\b/gi,
    extractGroup: 1
  }
};

let activeRules = {
  keys: true,
  pii: true,
  emails: true,
  financial: true,
  ips: true,
  health: true
};

function isExtensionValid() {
  try {
    return typeof chrome !== 'undefined' && !!chrome.runtime && !!chrome.runtime.id;
  } catch (e) {
    return false;
  }
}

if (isExtensionValid()) {
  try {
    chrome.storage.local.get(['privoxRules'], (result) => {
      if (result && result.privoxRules) {
        activeRules = { ...activeRules, ...result.privoxRules };
      }
    });

    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === 'local' && changes && changes.privoxRules) {
        activeRules = { ...activeRules, ...changes.privoxRules.newValue };
      }
    });
  } catch (e) {
    console.warn("Privox: Storage listener init skipped:", e);
  }
}

let enc;
try {
  enc = getEncoding("cl100k_base");
} catch (e) {
  console.error("Privox: Failed to initialize tokenizer", e);
}

let activeInput = null;
let lastActiveInput = null;
let hudElement = null;

// --- Draggable Hardware Console Helper ---
function makeHUDDraggable(hud, handle) {
  let isDragging = false;
  let startX = 0;
  let startY = 0;
  let startLeft = 0;
  let startTop = 0;

  const startDrag = (clientX, clientY) => {
    isDragging = true;
    hud.classList.add("is-dragging");
    hud.dataset.userDragged = "true";

    const rect = hud.getBoundingClientRect();
    startX = clientX;
    startY = clientY;
    startLeft = rect.left;
    startTop = rect.top;
  };

  const onMove = (clientX, clientY) => {
    if (!isDragging) return;

    const deltaX = clientX - startX;
    const deltaY = clientY - startY;

    let newLeft = startLeft + deltaX;
    let newTop = startTop + deltaY;

    const maxLeft = Math.max(0, window.innerWidth - hud.offsetWidth - 8);
    const maxTop = Math.max(0, window.innerHeight - hud.offsetHeight - 8);

    newLeft = Math.max(8, Math.min(maxLeft, newLeft));
    newTop = Math.max(8, Math.min(maxTop, newTop));

    hud.style.left = `${newLeft}px`;
    hud.style.top = `${newTop}px`;
    hud.style.right = "auto";
    hud.style.bottom = "auto";
  };

  const stopDrag = () => {
    if (isDragging) {
      isDragging = false;
      hud.classList.remove("is-dragging");
    }
  };

  handle.addEventListener("mousedown", (e) => {
    if (e.target.closest("button") || e.target.closest("a") || e.target.closest("input")) return;
    e.preventDefault();
    startDrag(e.clientX, e.clientY);

    const mouseMoveHandler = (ev) => {
      ev.preventDefault();
      onMove(ev.clientX, ev.clientY);
    };

    const mouseUpHandler = () => {
      stopDrag();
      document.removeEventListener("mousemove", mouseMoveHandler);
      document.removeEventListener("mouseup", mouseUpHandler);
    };

    document.addEventListener("mousemove", mouseMoveHandler);
    document.addEventListener("mouseup", mouseUpHandler);
  });

  handle.addEventListener("touchstart", (e) => {
    if (e.target.closest("button") || e.target.closest("a") || e.target.closest("input")) return;
    const touch = e.touches[0];
    if (touch) {
      startDrag(touch.clientX, touch.clientY);

      const touchMoveHandler = (ev) => {
        const t = ev.touches[0];
        if (t) onMove(t.clientX, t.clientY);
      };

      const touchEndHandler = () => {
        stopDrag();
        document.removeEventListener("touchmove", touchMoveHandler);
        document.removeEventListener("touchend", touchEndHandler);
      };

      document.addEventListener("touchmove", touchMoveHandler, { passive: true });
      document.addEventListener("touchend", touchEndHandler);
    }
  }, { passive: true });
}

// --- Toggle Expand / Collapse HUD Function ---
function toggleHUDCollapse(forceState) {
  if (!hudElement) return;

  const isCurrentlyCollapsed = hudElement.classList.contains("privox-collapsed");
  const shouldCollapse = forceState !== undefined ? forceState : !isCurrentlyCollapsed;

  const toggleBtn = hudElement.querySelector("#privox-toggle-collapse-btn");

  if (shouldCollapse) {
    hudElement.classList.add("privox-collapsed");
    if (toggleBtn) {
      toggleBtn.textContent = "▸";
      toggleBtn.title = "Expand Console";
    }
  } else {
    hudElement.classList.remove("privox-collapsed");
    if (toggleBtn) {
      toggleBtn.textContent = "▾";
      toggleBtn.title = "Contract Console";
    }
  }
}

// --- HUD UI Creation ---
function createHUD() {
  if (hudElement) return hudElement;

  const existing = document.getElementById("privox-hud");
  if (existing) existing.remove();

  hudElement = document.createElement("div");
  hudElement.id = "privox-hud";
  hudElement.className = "privox-hud-container";
  hudElement.innerHTML = `
    <!-- Chassis Corner Rivets -->
    <div class="privox-rivet privox-rivet-tl"></div>
    <div class="privox-rivet privox-rivet-tr"></div>
    <div class="privox-rivet privox-rivet-bl"></div>
    <div class="privox-rivet privox-rivet-br"></div>

    <!-- Machined Top Header -->
    <div class="privox-header" id="privox-header" title="Drag to reposition | Double-click to collapse">
      <div class="privox-header-left">
        <div class="privox-knurl-handle">
          <div class="privox-knurl-bar"></div>
          <div class="privox-knurl-bar"></div>
          <div class="privox-knurl-bar"></div>
        </div>
        <div class="privox-chassis-label">
          <span class="privox-led"></span>
          PRIVOX // <span>SEC-OS</span>
        </div>
        <div id="privox-header-badge" class="privox-header-badge">READY</div>
      </div>
      <div class="privox-header-actions">
        <button id="privox-toggle-collapse-btn" class="privox-header-btn" title="Contract Console">▾</button>
        <button id="privox-close-btn" class="privox-header-btn btn-close" title="Close Console">&times;</button>
      </div>
    </div>

    <!-- Console Body -->
    <div class="privox-body" id="privox-body">
      <button id="privox-analyze-btn" class="privox-tactical-btn privox-btn-actuator">
        <span>⚡</span> SCAN PRIVACY THREATS
      </button>

      <div id="privox-results-container" style="display: none;">
        <!-- Recessed Telemetry Screen -->
        <div class="privox-telemetry-screen">
          <div class="privox-screen-row">
            <span class="privox-screen-label">TOKENS:</span>
            <span class="privox-screen-val" id="privox-token-count">0</span>
          </div>
          <div class="privox-screen-row">
            <span class="privox-screen-label">PAYLOAD:</span>
            <span class="privox-screen-val" id="privox-context-pct">0%</span>
          </div>
          <div class="privox-screen-row" id="privox-ai-status-row" style="display: none;">
            <span class="privox-screen-label">NEURAL RADAR:</span>
            <span class="privox-screen-val" id="privox-ai-status" style="color: #38bdf8;">SCANNING...</span>
          </div>
          <div class="privox-buffer-track">
            <div class="privox-buffer-bar" id="privox-buffer-bar" style="width: 0%;"></div>
          </div>
        </div>

        <!-- Hazard Alert Feed -->
        <div class="privox-alerts" id="privox-alerts"></div>
      </div>

      <div id="privox-progress" style="display: none; font-family: 'JetBrains Mono', monospace; font-size: 10px; color: #fbbf24; line-height: 1.3;"></div>

      <button id="privox-redact-btn" class="privox-tactical-btn privox-btn-hazard" style="display: none;">
        ⚠️ PURGE ALL PRIVATE DATA
      </button>
    </div>
  `;

  document.body.appendChild(hudElement);

  // Bind Draggable
  const header = hudElement.querySelector("#privox-header");
  if (header) {
    makeHUDDraggable(hudElement, header);
    // Double click on header to expand/collapse
    header.addEventListener("dblclick", (e) => {
      if (e.target.closest("button")) return;
      toggleHUDCollapse();
    });
  }

  // Bind Expand / Collapse Toggle Button
  const toggleBtn = hudElement.querySelector("#privox-toggle-collapse-btn");
  if (toggleBtn) {
    toggleBtn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      toggleHUDCollapse();
    });
  }

  // Bind Analyze Button
  const analyzeBtn = hudElement.querySelector("#privox-analyze-btn");
  analyzeBtn.addEventListener("click", handleAnalyzeClick);

  // Bind Redact Button
  const redactBtn = hudElement.querySelector("#privox-redact-btn");
  redactBtn.addEventListener("click", handleRedact);

  // Bind Close Button
  const closeBtn = hudElement.querySelector("#privox-close-btn");
  closeBtn.addEventListener("click", (e) => {
    e.preventDefault();
    e.stopPropagation();
    hudElement.style.display = "none";
  });

  return hudElement;
}

// --- Text Processing ---
function getInputValue(element) {
  if (!element) return "";
  let val = "";
  if (element.tagName === "TEXTAREA" || element.tagName === "INPUT") {
    val = element.value;
  } else if (element.isContentEditable) {
    val = typeof element.innerText === 'string' ? element.innerText : (element.textContent || "");
  }
  val = val.replace(/[\u200B-\u200D\uFEFF\u00A0]/g, "").trim();
  return val;
}

function findPromptElement() {
  if (activeInput && document.contains(activeInput)) return activeInput;
  if (lastActiveInput && document.contains(lastActiveInput)) return lastActiveInput;
  if (document.activeElement && (document.activeElement.tagName === "TEXTAREA" || document.activeElement.tagName === "INPUT" || document.activeElement.isContentEditable)) {
    return document.activeElement;
  }
  const commonSelectors = [
    '#prompt-textarea',
    'textarea[data-id]',
    'div[contenteditable="true"][data-placeholder]',
    'div[contenteditable="true"]',
    'div.ProseMirror',
    'textarea',
    'input[type="text"]'
  ];
  for (const sel of commonSelectors) {
    const el = document.querySelector(sel);
    if (el) {
      const val = getInputValue(el);
      if (val && val.trim()) return el;
    }
  }
  for (const sel of commonSelectors) {
    const el = document.querySelector(sel);
    if (el) return el;
  }
  return null;
}

function truncateSecret(val) {
  if (!val) return "";
  const s = String(val).trim();
  if (s.length <= 6) return "••••";
  if (s.length <= 12) return s.substring(0, 2) + "••••" + s.substring(s.length - 2);
  return s.substring(0, 3) + "••••••••" + s.substring(s.length - 3);
}

let currentAlertsData = [];

function analyzeText(text) {
  if (!text) {
    return { tokens: 0, alerts: [] };
  }

  let tokens = 0;
  if (enc) {
    try {
      tokens = enc.encode(text).length;
    } catch (e) {
      tokens = 0;
    }
  }

  let alerts = [];
  let alertIdCounter = 0;

  for (const [key, def] of Object.entries(PRIVACY_PATTERNS)) {
    const ruleKey = def.rule;
    if (activeRules[ruleKey] === false) continue;

    const gRegex = new RegExp(def.regex.source, def.regex.flags.includes('g') ? def.regex.flags : def.regex.flags + 'g');
    const matches = [...text.matchAll(gRegex)];

    for (const match of matches) {
      let value = def.extractGroup ? match[def.extractGroup] : match[0];
      if (value) {
        value = value.trim();
        if (!def.validate || def.validate(value)) {
          alerts.push({
            id: `alert-reg-${alertIdCounter++}`,
            type: key,
            category: def.category,
            label: def.label,
            tag: def.tag,
            value: value,
            maskedValue: truncateSecret(value)
          });
        }
      }
    }
  }

  // Deduplication
  const filteredAlerts = [];
  for (const a of alerts) {
    const isRedundantSubset = alerts.some(other =>
      other !== a &&
      other.value.includes(a.value) &&
      (other.value.length > a.value.length || other.category === 'CREDENTIALS' || other.tag === 'AADHAAR' || other.tag === 'CREDIT_CARD')
    );

    if (!isRedundantSubset && !filteredAlerts.some(existing => existing.value === a.value && existing.tag === a.tag)) {
      filteredAlerts.push(a);
    }
  }

  return { tokens, alerts: filteredAlerts, rawText: text };
}

let currentAiScanId = 0;
let aiDebounceTimer = null;

function analyzeTextWithAI(text) {
  if (aiDebounceTimer) clearTimeout(aiDebounceTimer);

  const scanId = ++currentAiScanId;

  const statusRow = document.getElementById("privox-ai-status-row");
  const statusText = document.getElementById("privox-ai-status");
  if (statusRow) {
    statusRow.style.display = "flex";
    statusText.textContent = "RADAR SCANNING...";
    statusText.style.color = "#38bdf8";
  }

  aiDebounceTimer = setTimeout(() => {
    if (!isExtensionValid()) {
      if (statusRow) statusRow.style.display = "none";
      return;
    }

    try {
      chrome.runtime.sendMessage({ type: 'ANALYZE_TEXT', text }, (response) => {
        if (!isExtensionValid()) {
          if (statusRow) statusRow.style.display = "none";
          return;
        }

        if (chrome.runtime.lastError) {
          console.warn("Privox: Background AI not ready or error:", chrome.runtime.lastError.message);
          if (statusRow) statusRow.style.display = "none";
          return;
        }

        if (response && response.error) {
          console.error("Privox AI Error:", response.error);
          if (statusRow) statusRow.style.display = "none";
          return;
        }

        if (response && response.alerts) {
          let newAlerts = response.alerts.map(a => {
            const cat = a.category ? a.category.toUpperCase() : 'CONFIDENTIAL';
            return {
              id: `alert-ai-${Math.random().toString(36).substr(2, 9)}`,
              type: 'ai-detected',
              category: CATEGORY_CONFIG[cat] ? cat : 'CONFIDENTIAL',
              label: a.label || a.type || 'SENSITIVE DATA',
              tag: (a.type || 'PRIVATE_DATA').toUpperCase().replace(/[^A-Z0-9_]/g, '_'),
              value: a.value,
              maskedValue: truncateSecret(a.value)
            };
          });

          for (const aiAlert of newAlerts) {
            if (text.includes(aiAlert.value)) {
              const alreadyCovered = currentAlertsData.some(existing => existing.value.includes(aiAlert.value) || aiAlert.value.includes(existing.value));
              if (!alreadyCovered) {
                currentAlertsData.push(aiAlert);
              }
            }
          }

          const tokens = enc ? enc.encode(text).length : 0;
          updateHUD({ tokens, alerts: currentAlertsData });

          if (statusRow) {
            if (currentAlertsData.length === 0) {
              statusText.textContent = "RADAR: CLEAR ✅";
              statusText.style.color = "#4ade80";
            } else {
              statusText.textContent = "RADAR: THREATS FOUND ⚠️";
              statusText.style.color = "#f87171";
            }
            setTimeout(() => {
              if (scanId === currentAiScanId && statusRow) {
                statusRow.style.display = "none";
              }
            }, 3500);
          }
        }
      });
    } catch (err) {
      console.warn("Privox: Extension context invalidated:", err);
      if (statusRow) statusRow.style.display = "none";
    }
  }, 50);
}

function updateHUD(analysisResult) {
  if (!hudElement) return;

  const { tokens, alerts } = analysisResult;

  const tokenEl = hudElement.querySelector("#privox-token-count");
  const pctEl = hudElement.querySelector("#privox-context-pct");
  const barEl = hudElement.querySelector("#privox-buffer-bar");
  const headerBadge = hudElement.querySelector("#privox-header-badge");

  if (tokens === 0) {
    if (tokenEl) tokenEl.textContent = "CSP LOCKED";
    if (pctEl) pctEl.textContent = "N/A";
    if (barEl) barEl.style.width = "0%";
  } else {
    if (tokenEl) tokenEl.textContent = tokens.toLocaleString();
    const pct = Math.min(((tokens / MAX_CONTEXT_TOKENS) * 100).toFixed(1), 100);
    if (pctEl) pctEl.textContent = `${pct}%`;
    if (barEl) barEl.style.width = `${pct}%`;
  }

  const resultsContainer = hudElement.querySelector("#privox-results-container");
  const alertsContainer = hudElement.querySelector("#privox-alerts");
  const redactBtn = hudElement.querySelector("#privox-redact-btn");

  if (resultsContainer) {
    resultsContainer.style.display = "block";
  }

  if (alerts.length > 0) {
    const categoryCounts = {};
    for (const a of alerts) {
      categoryCounts[a.category] = (categoryCounts[a.category] || 0) + 1;
    }
    const categorySummary = Object.keys(categoryCounts)
      .map(cat => `${CATEGORY_CONFIG[cat]?.code || cat}:${categoryCounts[cat]}`)
      .join(" | ");

    if (headerBadge) {
      headerBadge.className = "privox-header-badge badge-threat";
      headerBadge.textContent = `⚠️ ${alerts.length} THREATS`;
    }

    alertsContainer.innerHTML = `
      <div class="privox-alerts-header">
        <span class="privox-alerts-count">⚠️ ${alerts.length} ${alerts.length === 1 ? 'THREAT' : 'THREATS'} DETECTED</span>
        <span class="privox-alerts-summary">[ ${categorySummary} ]</span>
      </div>
      <div class="privox-alerts-list">
        ${alerts.map(a => {
          const cfg = CATEGORY_CONFIG[a.category] || CATEGORY_CONFIG.CONFIDENTIAL;
          return `
            <div class="privox-alert-item-container" data-category="${a.category}" data-alert-id="${a.id}">
              <div class="privox-alert-item-info">
                <div class="privox-alert-badge">
                  <span>${cfg.icon}</span> ${a.label || cfg.label}
                </div>
                <div class="privox-alert-value">${a.maskedValue}</div>
              </div>
              <div class="privox-alert-item-actions">
                <button class="privox-micro-btn btn-view" title="Locate in text">VIEW</button>
                <button class="privox-micro-btn btn-purge" title="Purge this item">PURGE</button>
              </div>
            </div>
          `;
        }).join("")}
      </div>
    `;
    alertsContainer.style.display = "block";
    redactBtn.style.display = "flex";
    redactBtn.innerHTML = `<span>⚠️</span> PURGE ALL PRIVATE DATA (${alerts.length})`;
    hudElement.classList.add("privox-warning");

    // Bind individual buttons
    const itemContainers = alertsContainer.querySelectorAll(".privox-alert-item-container");
    itemContainers.forEach(container => {
      const id = container.getAttribute("data-alert-id");
      const alert = alerts.find(a => a.id === id);
      if (alert) {
        const viewBtn = container.querySelector(".btn-view");
        const redactSingleBtn = container.querySelector(".btn-purge");

        viewBtn.addEventListener("click", () => handleViewSingle(alert.value));
        redactSingleBtn.addEventListener("click", () => handleRedactSingle(alert));
      }
    });

  } else {
    if (headerBadge) {
      headerBadge.className = "privox-header-badge badge-clear";
      headerBadge.textContent = "✅ CLEAR";
    }

    alertsContainer.innerHTML = `
      <div class="privox-secure-banner">
        <span>🛡️</span> SYSTEM CLEAR // ZERO LEAKS FOUND
      </div>
    `;
    alertsContainer.style.display = "block";
    redactBtn.style.display = "none";
    hudElement.classList.remove("privox-warning");
  }
}

function setInputValue(element, text) {
  if (!element) return;
  if (element.tagName === "TEXTAREA" || element.tagName === "INPUT") {
    element.value = text;
    element.dispatchEvent(new Event("input", { bubbles: true }));
  } else if (element.isContentEditable) {
    element.innerText = text;
    element.dispatchEvent(new Event("input", { bubbles: true }));
  }
}

function getReplacementTag(alert) {
  const tag = alert.tag || (alert.type ? alert.type.toUpperCase() : 'PRIVATE_DATA');
  return `[REDACTED_${tag}]`;
}

function handleRedactSingle(alert) {
  const target = findPromptElement();
  if (!target) return;

  let text = getInputValue(target);
  const tag = getReplacementTag(alert);

  if (text.includes(alert.value)) {
    text = text.replaceAll(alert.value, tag);
    setInputValue(target, text);
  }

  virtualContext = virtualContext.map(vc => vc.replaceAll(alert.value, tag));
  showToast(`🛡️ Purged: ${alert.label || 'Private item'}`);

  handleAnalyzeClick();
}

function showToast(message) {
  let toast = document.getElementById("privox-toast");
  if (!toast) {
    toast = document.createElement("div");
    toast.id = "privox-toast";
    toast.style.cssText = "position: fixed; bottom: 20px; right: 20px; background: #14161d; border: 1px solid #2d3342; color: #f1f5f9; padding: 10px 16px; border-radius: 6px; z-index: 2147483647; font-family: 'JetBrains Mono', monospace; font-size: 11px; font-weight: 700; pointer-events: none; transition: all 0.25s cubic-bezier(0.16, 1, 0.3, 1); opacity: 0; transform: translateY(8px); box-shadow: 0 10px 25px rgba(0, 0, 0, 0.7); border-left: 3px solid #38bdf8;";
    document.body.appendChild(toast);
  }
  toast.textContent = message;
  toast.style.opacity = "1";
  toast.style.transform = "translateY(0)";

  if (toast.timeoutId) clearTimeout(toast.timeoutId);
  toast.timeoutId = setTimeout(() => {
    toast.style.opacity = "0";
    toast.style.transform = "translateY(8px)";
  }, 3000);
}

function handleViewSingle(value) {
  try {
    window.getSelection().removeAllRanges();
    const found = window.find(value, false, false, true, false, false, false);

    if (!found) {
      showToast("⚠️ Text may be inside a formatted block or file pill.");
    }
  } catch (err) {
    console.error("Privox: Error during native find:", err);
    showToast("⚠️ Could not highlight text due to browser restrictions.");
  }
}

function handleRedact(e) {
  if (e && e.preventDefault) e.preventDefault();
  const target = findPromptElement();
  if (!target) return;

  let text = getInputValue(target);
  let redactCount = 0;

  for (const alert of currentAlertsData) {
    const tag = getReplacementTag(alert);
    if (text.includes(alert.value)) {
      text = text.replaceAll(alert.value, tag);
      redactCount++;
    }
    virtualContext = virtualContext.map(vc => vc.replaceAll(alert.value, tag));
  }

  setInputValue(target, text);
  showToast(`🛡️ Purged ${redactCount} private items!`);

  handleAnalyzeClick();
}

// --- DOM Observers & Event Listeners ---
function positionHUD(targetElement) {
  if (!hudElement) return;

  if (hudElement.dataset.userDragged === "true") {
    hudElement.style.display = "block";
    return;
  }

  const rect = targetElement.getBoundingClientRect();
  let top = Math.max(10, rect.top);
  let left = rect.right + 14;

  const hudWidth = 320;
  if (left + hudWidth > window.innerWidth) {
    left = Math.max(10, rect.left - hudWidth - 14);
    if (left < 10) {
      left = Math.max(10, window.innerWidth - hudWidth - 14);
    }
  }

  if (top + 280 > window.innerHeight) {
    top = Math.max(10, window.innerHeight - 300);
  }

  hudElement.style.top = `${top}px`;
  hudElement.style.left = `${left}px`;
  hudElement.style.right = "auto";
  hudElement.style.bottom = "auto";
  hudElement.style.display = "block";
}

let inputObserver = null;

function handlePasteEvent(e) {
  setTimeout(() => {
    const target = findPromptElement();
    if (target) handleInputEvent({ target });
  }, 10);
}

function handleAnalyzeClick(e) {
  if (e && e.preventDefault) e.preventDefault();

  const target = findPromptElement();
  if (!target) {
    showToast("⚠️ Select prompt area first.");
    return;
  }
  activeInput = target;
  lastActiveInput = target;

  let text = getInputValue(target);

  for (let vc of virtualContext) {
    if (vc && !text.includes(vc.substring(0, 100))) {
      text += "\n\n" + vc;
    }
  }

  if (!text.trim()) {
    showToast("⚠️ Message buffer is empty.");
    return;
  }

  // Ensure HUD is expanded when analyzing
  toggleHUDCollapse(false);

  const resultsContainer = hudElement.querySelector("#privox-results-container");
  const analyzeBtn = hudElement.querySelector("#privox-analyze-btn");
  if (resultsContainer) resultsContainer.style.display = "block";
  if (analyzeBtn) {
    analyzeBtn.innerHTML = `<span>⚡</span> ANALYZING BUFFER...`;
    analyzeBtn.disabled = true;
  }

  try {
    const result = analyzeText(text);
    currentAlertsData = [...result.alerts];

    updateHUD({ tokens: result.tokens, alerts: currentAlertsData });

    let aiText = text;
    if (aiText.length > 750) {
      aiText = aiText.substring(aiText.length - 750);
    }

    analyzeTextWithAI(aiText);
  } catch (err) {
    console.error("Privox: Crash in handleAnalyzeClick", err);
    updateHUD({ tokens: 0, alerts: [{ id: "crash", category: "CONFIDENTIAL", label: "Scanner Error", tag: "ERROR", value: err.toString(), maskedValue: err.toString() }] });
  } finally {
    if (analyzeBtn) {
      setTimeout(() => {
        analyzeBtn.innerHTML = `<span>⚡</span> RE-SCAN PRIVACY`;
        analyzeBtn.disabled = false;
      }, 400);
    }
  }
}

function handleInputEvent(e) {
  const target = (e && e.target) || findPromptElement();
  if (!target) return;

  activeInput = target;
  lastActiveInput = target;

  try {
    let text = getInputValue(target);

    if (!text.trim()) {
      currentAlertsData = [];
      updateHUD({ tokens: 0, alerts: [] });
      if (hudElement) hudElement.style.display = "none";
      const statusRow = document.getElementById("privox-ai-status-row");
      if (statusRow) statusRow.style.display = "none";
      const resultsContainer = document.getElementById("privox-results-container");
      if (resultsContainer) resultsContainer.style.display = "none";
      return;
    }

    if (hudElement) hudElement.style.display = "block";

    // Perform real-time regex scanning if HUD is active
    const result = analyzeText(text);
    if (result.alerts.length > 0) {
      currentAlertsData = [...result.alerts];
      updateHUD({ tokens: result.tokens, alerts: currentAlertsData });
    }

  } catch (err) {
    console.error("Privox: Crash in handleInputEvent", err);
  }
}

function attachToTarget(target) {
  if (!target) return;

  if (hudElement && hudElement.contains(target)) return;

  let inputTarget = target;
  while (inputTarget && inputTarget.parentElement && !inputTarget.isContentEditable && inputTarget.tagName !== "TEXTAREA") {
    if (inputTarget.parentElement.isContentEditable) {
      inputTarget = inputTarget.parentElement;
    } else {
      break;
    }
  }

  const isInput = inputTarget.tagName === "TEXTAREA" || (inputTarget.tagName === "INPUT" && inputTarget.type === "text");
  const isContentEditable = inputTarget.isContentEditable;

  if (isInput || isContentEditable) {
    while (inputTarget.parentElement && inputTarget.parentElement.isContentEditable) {
      inputTarget = inputTarget.parentElement;
    }

    activeInput = inputTarget;
    lastActiveInput = inputTarget;
    createHUD();
    positionHUD(activeInput);

    handleInputEvent({ target: activeInput });

    if (inputObserver) {
      inputObserver.disconnect();
      inputObserver = null;
    }

    activeInput.addEventListener("input", handleInputEvent);
    activeInput.addEventListener("keyup", handleInputEvent);
    activeInput.addEventListener("paste", handlePasteEvent);

    if (isContentEditable) {
      inputObserver = new MutationObserver(() => {
        handleInputEvent({ target: activeInput });
      });
      inputObserver.observe(activeInput, {
        childList: true,
        characterData: true,
        subtree: true
      });
    }
  }
}

if (document.activeElement) {
  attachToTarget(document.activeElement);
}

document.addEventListener("focusin", (e) => attachToTarget(e.target));
document.addEventListener("click", (e) => attachToTarget(e.target));
document.addEventListener("input", (e) => attachToTarget(e.target), { capture: true });

document.addEventListener("focusout", (e) => {
  const target = e.target;
  if (e.relatedTarget && hudElement && hudElement.contains(e.relatedTarget)) {
    return;
  }
  if (target === activeInput) {
    lastActiveInput = activeInput;
  }
});

// --- Virtual Context Tracking for Files / Large Pastes ---
let virtualContext = [];

document.addEventListener("paste", (e) => {
  if (!activeInput && e.target) {
    attachToTarget(e.target);
  }

  const text = e.clipboardData ? e.clipboardData.getData("text/plain") : "";
  if (text && text.length > 500) {
    virtualContext.push(text);
    setTimeout(() => {
      const target = findPromptElement();
      if (target) handleInputEvent({ target });
    }, 150);
  }
}, { capture: true });

document.addEventListener("change", (e) => {
  if (e.target && e.target.type === "file") {
    for (let file of e.target.files) {
      if (file.type.startsWith("text/") || file.name.match(/\.(js|py|txt|md|csv|json|html|css|ts|jsx|tsx)$/i)) {
        const reader = new FileReader();
        reader.onload = (evt) => {
          virtualContext.push(evt.target.result);
          const target = findPromptElement();
          if (target) handleInputEvent({ target });
        };
        reader.readAsText(file);
      }
    }
  }
}, { capture: true });

document.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) {
    setTimeout(() => {
      virtualContext = [];
      const target = findPromptElement();
      if (target) handleInputEvent({ target });
    }, 200);
  }
});

document.addEventListener("click", (e) => {
  const btn = e.target.closest('button');
  if (btn && !hudElement?.contains(btn) && (
      btn.getAttribute('aria-label')?.toLowerCase().includes('send') ||
      btn.querySelector('[data-testid="send-button"]') ||
      btn.querySelector('svg')
  )) {
    setTimeout(() => {
      virtualContext = [];
      const target = findPromptElement();
      if (target) handleInputEvent({ target });
    }, 200);
  }
});

console.log("Privox: Tactical Hardware Console with Expand/Contract support loaded.");

if (isExtensionValid()) {
  try {
    chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
      if (!isExtensionValid()) return;
      if (request.type === 'LLM_PROGRESS') {
        console.log("Privox LLM Status:", request.text);
        const progressEl = document.getElementById("privox-progress");
        if (progressEl) {
          progressEl.style.display = "block";
          progressEl.textContent = "AI RADAR: " + request.text;
          if (request.text.includes("Finish") || request.text.includes("Ready")) {
            setTimeout(() => {
              progressEl.style.display = "none";
              const target = findPromptElement();
              if (target) {
                handleInputEvent({ target });
              }
            }, 3000);
          }
        }
      }
    });
  } catch (e) {
    console.warn("Privox: onMessage setup skipped:", e);
  }
}

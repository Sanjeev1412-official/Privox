<div align="center">

# 🛡️ PRIVOX

### **Privacy-First Real-Time Prompt Sanitizer & Local Token Counter**
*Zero-telemetry, 100% on-device browser defense console that detects & redacts sensitive data before sending prompts to AI chatbots.*

<p align="center">
  <img src="https://img.shields.io/badge/Manifest-V3-38bdf8?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Manifest V3" />
  <img src="https://img.shields.io/badge/Telemetry-0%25%20Local-10b981?style=for-the-badge&logo=shield&logoColor=white" alt="Zero Telemetry" />
  <img src="https://img.shields.io/badge/Engine-WebLLM%20%2B%20Regex-818cf8?style=for-the-badge&logo=webassembly&logoColor=white" alt="Engine" />
  <img src="https://img.shields.io/badge/License-MIT-f59e0b?style=for-the-badge" alt="License" />
</p>

[**Key Features**](#-key-features) • [**Supported Platforms**](#-supported-platforms) • [**Installation**](#-installation--setup) • [**Architecture**](#-architecture) • [**Build & Package**](#-build--package)

---

</div>

## 📌 Overview

Every day, developers, researchers, and teams accidentally paste **API keys, database credentials, credit cards, personal phone numbers, or confidential customer records** into AI chatbots like **ChatGPT, Claude, Gemini, and DeepSeek**.

**Privox** is a physical cyber-hardware security console right inside your browser prompt box. It intercepts privacy leaks in real time, visualizes threats with tactical telemetry, and provides **1-click automated redaction** before your message ever leaves your machine.

> 🔒 **Zero-Telemetry Guarantee**: Privox processes 100% of your data locally inside your browser sandbox. Your prompts and private keys are **never transmitted to external servers, cloud analytics, or third-party APIs**.

---

## 🚀 Key Features

### 1. 🛡️ Multi-Domain Threat Detection
Privox features an extensive, hardened detection engine covering 6 critical privacy domains:

| Category | Sensor Badge | Detected Sensitive Patterns |
| :--- | :---: | :--- |
| **Credentials & Keys** | `[CRIT] 🔑` | OpenAI (`sk-`), Anthropic (`sk-ant-`), Google Gemini (`AIza`), AWS (Access `AKIA`/Secret), GitHub PATs, Stripe, Slack, HuggingFace, JWTs, Bearer Tokens, Private RSA/SSH Key Blocks, Database Connection URIs, Plaintext Passwords, and PINs. |
| **Personal Info (PII)** | `[PRIV] 👤` | Phone numbers (International & local formats), US SSNs, Indian Aadhaar IDs, UK National Insurance Numbers (NIN), Passports, Driver's Licenses, Physical Street Addresses, Dates of Birth, and Email Addresses. |
| **Financial & Crypto** | `[WARN] 💳` | Credit & Debit Cards (with real-time Luhn algorithm checksum validation), Card CVV/CVC codes, Bank IBANs, US Routing/ABA numbers, UPI IDs (`user@okhdfcbank`), Bitcoin (BTC) & Ethereum (ETH) wallet addresses. |
| **Network & Infrastructure** | `[NODE] 🌐` | IPv4 addresses, MAC addresses, Internal hostnames, and Localhost server URLs (`http://localhost:8080`, `192.168.x.x`, `10.x.x.x`). |
| **Health & Medical** | `[MED] 🏥` | Medical Record Numbers (MRN) and Health Insurance Policy/Member IDs. |
| **Neural Radar AI** | `[CONF] 🔒` | Unstructured confidential disclosures, proprietary business agreements, and sensitive context via on-device WebLLM inference. |

---

### 2. 🎛️ Cyber-Hardware Tactical HUD
- 🕹️ **Draggable Console**: Drag the machined obsidian header (`⋮⋮`) to reposition the HUD anywhere on your display.
- 📐 **Expand & Contract**: Toggle between a minimal status pill (`⚠️ 1 THREAT` / `✅ CLEAR`) and full telemetry mode (`▾` / `▸` or double-click header).
- 📟 **Recessed Telemetry LCD**: Real-time token counter, context window payload gauge, and neural radar status.
- 👁️ **`[VIEW]` Optical Locator**: Instantly highlights the exact location of sensitive data in your prompt box.
- 🛡️ **`[PURGE]` Smart Redactor**: Replaces threats with standardized tokens (e.g. `[REDACTED_PHONE_NUMBER]`, `[REDACTED_API_KEY]`, `[REDACTED_CREDIT_CARD]`).
- ⚠️ **`[PURGE ALL]` Emergency Button**: Sanitizes all detected items in a single click.

---

## 🌐 Supported Platforms

Privox seamlessly attaches to the prompt boxes of top AI web interfaces:

- [x] **OpenAI ChatGPT** (`chatgpt.com`)
- [x] **Anthropic Claude** (`claude.ai`)
- [x] **Google Gemini** (`gemini.google.com`)
- [x] **DeepSeek** (`deepseek.com`)

---

## 🧠 Architecture

Privox uses a hybrid, two-tier processing architecture for speed and intelligence:

```
                  ┌──────────────────────────────┐
                  │   User Types / Pastes Text   │
                  └──────────────┬───────────────┘
                                 │
                 ┌───────────────┴───────────────┐
                 ▼                               ▼
       [Tier 1: Instant Regex]        [Tier 2: On-Device WebLLM]
       • Sub-5ms keystroke scan       • Local Llama-3.2-1B model
       • PII, Cards, Keys, IPs        • Semantic / Context radar
                 │                               │
                 └───────────────┬───────────────┘
                                 │
                                 ▼
                  ┌──────────────────────────────┐
                  │    Tactical Hardware HUD     │
                  │   (Threat Classification)    │
                  └──────────────┬───────────────┘
                                 │
                   [ 🛡️ User Clicks PURGE ]
                                 │
                                 ▼
                  ┌──────────────────────────────┐
                  │   100% Sanitized Prompt      │
                  │     Dispatched to AI         │
                  └──────────────────────────────┘
```

---

## 📦 Installation & Setup

### Option 1: Load as Unpacked Extension (Development)

1. Clone this repository:
   ```bash
   git clone https://github.com/Sanjeev1412-official/privox.git
   cd privox
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Build the bundles:
   ```bash
   npm run build
   ```
4. Open Google Chrome and navigate to `chrome://extensions`.
5. Enable **Developer mode** (toggle in the top-right corner).
6. Click **Load unpacked** and select the `privox` root directory.

---

## 🛠️ Development & Build Commands

```bash
# Build all bundles (Content, Background, Offscreen WebLLM)
npm run build

# Start live watch mode during development
npm run watch

# Run the automated privacy detector test suite
node test_privacy_detectors.js

# Package production zip for Chrome Web Store distribution
npm run package
```

---

## 📂 Project Structure

```
Privox/
├── manifest.json            # Manifest V3 configuration & permission declarations
├── package.json             # NPM dependencies, scripts, and packaging
├── package_extension.js     # Chrome Web Store ZIP generator script
├── test_privacy_detectors.js# Unit tests for all privacy regexes & validators
├── icons/                   # Extension icons (16x16, 48x48, 128x128)
├── dist/                    # Compiled production bundles (esbuild)
│   ├── background.bundle.js
│   ├── content.bundle.js
│   └── offscreen.bundle.js
└── src/
    ├── background.js        # Background service worker & offscreen manager
    ├── content.js           # Core DOM injector, regex engine & HUD controller
    ├── offscreen.html       # WebGPU/WASM container for local WebLLM
    ├── offscreen.js         # On-device neural model inference worker
    ├── popup.html           # Settings popup with tactical rocker switches
    ├── popup.js             # Local storage preference manager
    └── styles.css           # Tactile cyber-hardware skeuomorphic HUD styling
```

---

## 🔒 Privacy & Permissions

Privox strictly adheres to least-privilege principles:

| Permission | Purpose |
| :--- | :--- |
| `storage` | Saves user sensor preferences locally on the device. |
| `activeTab` | Attaches the HUD and applies text redactions inside the prompt box. |
| `offscreen` | Executes on-device WebLLM inference in a sandboxed worker. |
| `https://*.huggingface.co/*` | Downloads open-source model weights for on-device execution. |

---

## 📄 License

Distributed under the **MIT License**. See `LICENSE` for more information.

<div align="center">
  <sub>Engineered with precision for zero-compromise AI privacy.</sub>
</div>

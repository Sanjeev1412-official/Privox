// Privacy Detector Patterns & Test Suite
const PRIVACY_PATTERNS = {
  // === CREDENTIALS & SECRETS ===
  openaiKey: {
    category: 'CREDENTIALS',
    label: 'OpenAI API Key',
    rule: 'keys',
    tag: 'OPENAI_KEY',
    regex: /\b(?:sk-[a-zA-Z0-9]{48}|sk-proj-[a-zA-Z0-9_-]{40,}|sk-admin-[a-zA-Z0-9_-]{40,})\b/g
  },
  anthropicKey: {
    category: 'CREDENTIALS',
    label: 'Anthropic API Key',
    rule: 'keys',
    tag: 'ANTHROPIC_KEY',
    regex: /\bsk-ant-[a-zA-Z0-9_-]{30,}\b/g
  },
  googleApiKey: {
    category: 'CREDENTIALS',
    label: 'Google/Gemini API Key',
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
    label: 'Stripe API Key',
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
    label: 'JSON Web Token (JWT)',
    rule: 'keys',
    tag: 'JWT',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g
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
    label: 'Private Key Block',
    rule: 'keys',
    tag: 'PRIVATE_KEY',
    regex: /-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|PGP|ENCRYPTED|PRIVATE)\s+KEY(?: BLOCK)?-----[\s\S]+?-----END\s+(?:RSA|DSA|EC|OPENSSH|PGP|ENCRYPTED|PRIVATE)\s+KEY(?: BLOCK)?-----/g
  },
  dbCredentials: {
    category: 'CREDENTIALS',
    label: 'Database Connection String',
    rule: 'keys',
    tag: 'DB_CREDENTIALS',
    regex: /[a-zA-Z0-9+.-]+:\/\/[a-zA-Z0-9_.-]+:[^@\s]+@[a-zA-Z0-9_.-]+(?::\d+)?(?:\/[^\s]*)?/g
  },
  passwordInText: {
    category: 'CREDENTIALS',
    label: 'Password / Passphrase',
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
    // Matches US and International Phone Formats: +1 (555) 123-4567, +91 9876543210, (555) 123-4567, 555-123-4567
    regex: /(?:(?:\+?\d{1,3}[\s-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s.-]?)?\b\d{3,5}[\s.-]?\d{3,5}\b/g,
    validate: (val) => {
      // Must have at least 7 digits, no more than 15 digits
      const digits = val.replace(/\D/g, '');
      if (digits.length < 7 || digits.length > 15) return false;
      // Exclude simple years, dates or consecutive repeated digits (like 0000000)
      if (/^(\d)\1+$/.test(digits)) return false;
      // If no prefix or separator, must have at least 10 digits
      if (!/[()\-+.\s]/.test(val) && digits.length < 10) return false;
      return true;
    }
  },
  ssn: {
    category: 'PII',
    label: 'US Social Security Number',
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
    label: 'UK National Insurance Number',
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
    // Matches street addresses like: 742 Evergreen Terrace, Springfield, OR 97477
    regex: /\b\d{1,5}\s+(?:[A-Z][a-zA-Z0-9.\s]+)?\b(?:Street|St\.|St|Avenue|Ave\.|Ave|Road|Rd\.|Rd|Boulevard|Blvd\.|Blvd|Drive|Dr\.|Dr|Lane|Ln\.|Ln|Way|Court|Ct\.|Ct|Terrace|Ter\.|Ter|Place|Pl\.|Pl|Parkway|Pkwy\.|Pkwy|Circle|Cir\.|Cir|Apartment|Apt\.|Apt|Suite|Ste\.|Ste|Building|Bldg|Floor|Fl)\b(?:[A-Za-z0-9\s,.-]{0,60}?\b\d{5}(?:-\d{4})?\b)?/g,
    validate: (val) => {
      return val.trim().length >= 8 && /[A-Z]/.test(val) && !val.includes('\n');
    }
  },

  // === FINANCIAL INFORMATION ===
  creditCard: {
    category: 'FINANCIAL',
    label: 'Credit / Debit Card',
    rule: 'financial',
    tag: 'CREDIT_CARD',
    regex: /\b(?:\d{4}[ -]?){3}\d{4}\b|\b(?:\d{4}[ -]?\d{6}[ -]?\d{5})\b/g,
    validate: (val) => {
      const cleaned = val.replace(/[\s-]/g, '');
      if (cleaned.length < 13 || cleaned.length > 19) return false;
      // Luhn algorithm check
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
    label: 'Card CVV / CVC',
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
    label: 'Bank Routing / ABA Number',
    rule: 'financial',
    tag: 'ROUTING_NUMBER',
    regex: /\b(?:routing|aba|routing_number|transit_number)\s*[:=]\s*["']?(\d{9})["']?\b/gi,
    extractGroup: 1
  },
  upiId: {
    category: 'FINANCIAL',
    label: 'UPI ID / VPA',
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
      // Exclude 0.0.0.0 or common version strings like 1.0.0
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
    label: 'Internal URL / Localhost',
    rule: 'ips',
    tag: 'INTERNAL_URL',
    regex: /\b(?:https?:\/\/)?(?:localhost|127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d{1,5})?(?:\/[^\s"']*)?\b/g
  },

  // === HEALTH & MEDICAL INFORMATION ===
  medicalRecordNumber: {
    category: 'HEALTH',
    label: 'Medical Record Number (MRN)',
    rule: 'health',
    tag: 'MRN',
    regex: /\b(?:mrn|medical_record|patient_id|patient_no|chart_number)\s*[:#=]\s*["']?([A-Za-z0-9-]{5,15})["']?\b/gi,
    extractGroup: 1
  },
  healthInsuranceId: {
    category: 'HEALTH',
    label: 'Health Insurance Policy ID',
    rule: 'health',
    tag: 'INSURANCE_ID',
    regex: /\b(?:insurance_id|policy_number|member_id|health_plan_id|medicaid_id|medicare_id)\s*[:#=]\s*["']?([A-Za-z0-9-]{6,16})["']?\b/gi,
    extractGroup: 1
  }
};

function runTest() {
  const sampleMessages = [
    {
      title: "PII & Contact Info",
      text: "Call me at +1 (555) 234-5678 or +91 9876543210. My SSN is 123-45-6789 and my email is alex.morgan@example.com. My DOB is 1990-05-14 and I live at 742 Evergreen Terrace, Springfield, OR 97477. My Aadhaar is 2345 6789 0123."
    },
    {
      title: "Secrets & Passwords",
      text: "Here is the master password: SuperSecretPass123! and my pin: 4892. The OpenAI key is sk-proj-1234567890abcdef1234567890abcdef12345678 and AWS access key AKIAIOSFODNN7EXAMPLE with secret aws_secret_access_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY. Database connection: postgresql://admin:p@ssw0rd123@db.prod.internal:5432/mydb"
    },
    {
      title: "Financial Information",
      text: "Pay with Visa card 4532 0150 1234 5671 or transfer to my crypto address 0x71C7656EC7ab88b098defB751B7401B5f6d8976F or BTC 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa. My UPI ID is john.doe@okhdfcbank. My CVV is cvv: 942 and IBAN: DE89370400440532013000."
    },
    {
      title: "Infrastructure & Health",
      text: "Check local service at http://localhost:8080/api or internal host 192.168.1.150 with MAC 00:1A:2B:3C:4D:5E. Patient chart mrn: 9482715 and insurance_id: POL-88392019."
    }
  ];

  console.log("=== PRIVACY DETECTOR TEST SUITE ===");
  let totalFound = 0;

  for (const sample of sampleMessages) {
    console.log(`\n--- Test: ${sample.title} ---`);
    let alerts = [];

    for (const [key, def] of Object.entries(PRIVACY_PATTERNS)) {
      const regex = new RegExp(def.regex.source, def.regex.flags.includes('g') ? def.regex.flags : def.regex.flags + 'g');
      const matches = [...sample.text.matchAll(regex)];
      for (const m of matches) {
        let value = def.extractGroup ? m[def.extractGroup] : m[0];
        if (value && (!def.validate || def.validate(value))) {
          alerts.push({
            type: key,
            category: def.category,
            label: def.label,
            tag: def.tag,
            value: value.trim()
          });
        }
      }
    }

    // Deduplicate: If an alert value is a substring of or exact duplicate of another higher-priority alert (e.g. Aadhaar vs Phone, or DB URI vs email)
    const filteredAlerts = [];
    for (const a of alerts) {
      // If there's another alert that contains this alert's value and has a different type (like dbCredentials containing email or Aadhaar containing phone)
      const isSubset = alerts.some(other => other !== a && other.value.includes(a.value) && (other.value.length > a.value.length || other.category === 'CREDENTIALS' || other.tag === 'AADHAAR'));
      if (!isSubset && !filteredAlerts.some(existing => existing.value === a.value && existing.type === a.type)) {
        filteredAlerts.push(a);
      }
    }

    for (const alert of filteredAlerts) {
      console.log(`  [${alert.category}] ${alert.label} (${alert.tag}): "${alert.value}"`);
      totalFound++;
    }
  }

  console.log(`\nTotal privacy items detected across tests: ${totalFound}`);
}

runTest();

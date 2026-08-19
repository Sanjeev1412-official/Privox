import { CreateMLCEngine } from "@mlc-ai/web-llm";

let engine;
let isLoaded = false;

const SYSTEM_PROMPT = `You are a privacy protection analyzer. Extract ANY private, sensitive, confidential, or personal information from the user message.
Categories to detect:
1. PII (full names, phone numbers, personal addresses, national IDs, SSN, passport, birth dates)
2. FINANCIAL (credit/debit cards, bank account numbers, crypto addresses, UPI IDs, payment info)
3. CREDENTIALS (passwords, PINs, secret keys, API tokens, private SSH keys, database credentials)
4. HEALTH (medical record numbers, diagnoses, prescriptions, insurance IDs)
5. CONFIDENTIAL (proprietary secrets, confidential business data, private agreements)

Output ONLY valid JSON in this exact structure:
{"findings":[{"category":"PII|FINANCIAL|CREDENTIALS|HEALTH|CONFIDENTIAL","type":"Phone Number|Password|Credit Card|Medical ID|Private Info","value":"exact matched string from text"}]}
If no private data is found, output {"findings":[]}.
Do NOT output markdown blocks or explanations.`;

async function initEngine() {
  if (engine) return engine;
  
  const selectedModel = "Llama-3.2-1B-Instruct-q4f16_1-MLC";
  
  engine = await CreateMLCEngine(selectedModel, {
    initProgressCallback: (info) => {
      console.log("Privox LLM Init:", info.text);
      chrome.runtime.sendMessage({ type: 'LLM_PROGRESS', text: info.text }).catch(() => {});
    }
  }, {
    context_window_size: 4096
  });
  
  isLoaded = true;
  console.log("Privox LLM Engine Ready!");
  chrome.runtime.sendMessage({ type: 'LLM_PROGRESS', text: "Ready!" }).catch(() => {});
  return engine;
}

initEngine().catch(console.error);

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.type === 'ANALYZE_TEXT_LLM') {
    if (!isLoaded) {
      sendResponse({ alerts: [], error: "LLM is still loading or compiling shaders. Please wait a moment." });
      return true;
    }

    const { text } = request;
    
    if (!text || typeof text !== 'string' || text.trim() === '') {
      sendResponse({ alerts: [] });
      return true;
    }

    const safeText = String(text);

    (async () => {
      try {
        const reply = await engine.chat.completions.create({
          messages: [
            { role: "system", content: SYSTEM_PROMPT },
            { role: "user", content: safeText }
          ],
          temperature: 0.1,
          max_tokens: 160
        });
        
        let responseText = reply.choices[0].message.content.trim();
        let rawFindings = [];
        
        // Clean markdown block if present
        if (responseText.startsWith("```json")) {
           responseText = responseText.replace(/^```json/,"").replace(/```$/,"").trim();
        } else if (responseText.startsWith("```")) {
           responseText = responseText.replace(/^```/,"").replace(/```$/,"").trim();
        }

        try {
          const parsed = JSON.parse(responseText);
          if (parsed.findings && Array.isArray(parsed.findings)) {
            rawFindings = parsed.findings;
          } else if (parsed.secrets && Array.isArray(parsed.secrets)) {
            rawFindings = parsed.secrets;
          }
        } catch (e) {
          console.warn("Privox LLM Failed to parse JSON, falling back to regex extraction:", responseText);
          const regex = /"value":\s*"([^"]+)"/g;
          let m;
          while ((m = regex.exec(responseText)) !== null) {
            rawFindings.push({ category: 'CONFIDENTIAL', type: 'Private Info', value: m[1] });
          }
        }
        
        // Normalize findings
        let alerts = [];
        if (Array.isArray(rawFindings)) {
          alerts = rawFindings.map(a => ({
            category: a.category ? a.category.toUpperCase() : 'CONFIDENTIAL',
            type: a.type || 'Sensitive Info',
            label: a.type || 'Sensitive Info',
            value: a.value
          })).filter(a => a.value && safeText.includes(a.value));
        }

        sendResponse({ alerts, debugRaw: responseText });
      } catch (err) {
        console.error("Privox LLM Error:", err);
        sendResponse({ alerts: [], error: err.toString() });
      }
    })();
    
    return true;
  }
});

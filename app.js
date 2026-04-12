const $ = (id) => document.getElementById(id);

const ARCHITECTURE_PRESETS = {
  fintech: {
    name: 'Payments Gateway & Settlement',
    desc: 'Multi-tenant payments service handling card transactions and merchant settlement via external banking APIs.',
    constraints: 'PCI-DSS Level 1 scope, mutual TLS between internal services, KMS encryption at rest.',
    components: ['frontend', 'api', 'microservice', 'database', 'storage', 'auth']
  },
  genai: {
    name: 'Autonomous AI Agent & RAG Stack',
    desc: 'Multi-agent orchestration platform executing code synthesis, vector retrieval, and external tool calls.',
    constraints: 'OWASP Top 10 for LLMs, sandboxed tool execution, prompt-injection boundaries on retrieved docs.',
    components: ['frontend', 'api', 'llm', 'database', 'cache', 'storage', 'auth']
  },
  ecommerce: {
    name: 'E-Commerce Platform & Mobile Store',
    desc: 'Retail platform with mobile storefront, cart sessions, inventory catalog, and third-party checkout.',
    constraints: 'Flash-sale scaling, distributed session cache, strict customer PII isolation (GDPR/CCPA).',
    components: ['frontend', 'mobile', 'api', 'cache', 'database', 'queue', 'storage']
  },
  cloud: {
    name: 'Cloud Microservices & Event Mesh',
    desc: 'Distributed services communicating via Kafka topics behind an API gateway.',
    constraints: 'Zero-trust service mesh, dead-letter queue recovery, strict tenant isolation.',
    components: ['api', 'microservice', 'queue', 'database', 'nosql', 'cache', 'auth']
  }
};

const PROVIDER_CONFIGS = {
  offline: {
    name: 'Offline Heuristics',
    baseUrl: '',
    defaultModel: '',
    helpText: 'Static STRIDE rules engine. Runs locally with no outbound requests.',
    requiresKey: false
  },
  nvidia: {
    name: 'NVIDIA NIM',
    baseUrl: 'https://integrate.api.nvidia.com/v1',
    defaultModel: 'meta/llama-3.3-70b-instruct',
    helpText: 'Free developer credits at build.nvidia.com (Llama-3.3-70B, DeepSeek-R1).',
    requiresKey: true
  },
  groq: {
    name: 'Groq Cloud',
    baseUrl: 'https://api.groq.com/openai/v1',
    defaultModel: 'llama-3.3-70b-versatile',
    helpText: 'Fast inference free tier via console.groq.com.',
    requiresKey: true
  },
  openrouter: {
    name: 'OpenRouter',
    baseUrl: 'https://openrouter.ai/api/v1',
    defaultModel: 'meta-llama/llama-3.3-70b-instruct:free',
    helpText: 'Free community models (e.g. meta-llama/llama-3.3-70b-instruct:free).',
    requiresKey: true
  },
  gemini: {
    name: 'Google Gemini',
    baseUrl: 'https://generativelanguage.googleapis.com',
    defaultModel: 'gemini-1.5-flash',
    helpText: 'Google AI Studio key. Supports uploaded architecture diagrams.',
    requiresKey: true
  },
  openai: {
    name: 'OpenAI',
    baseUrl: 'https://api.openai.com/v1',
    defaultModel: 'gpt-4o-mini',
    helpText: 'OpenAI API key.',
    requiresKey: true
  },
  ollama: {
    name: 'Ollama (Local)',
    baseUrl: 'http://localhost:11434/v1',
    defaultModel: 'llama3.3',
    helpText: 'Local private inference. Start with "ollama run llama3.3"; no key needed.',
    requiresKey: false
  },
  custom: {
    name: 'Custom OpenAI-Compatible',
    baseUrl: 'http://localhost:8000/v1',
    defaultModel: 'default-model',
    helpText: 'Any vLLM, LocalAI, or OpenAI-compatible server.',
    requiresKey: false
  }
};

const STRIDE_NAMES = {
  S: 'Spoofing',
  T: 'Tampering',
  R: 'Repudiation',
  I: 'Information Disclosure',
  D: 'Denial of Service',
  E: 'Elevation of Privilege'
};

const HEURISTICS = {
  frontend: {
    name: 'Web Frontend (SPA / React)',
    threats: [
      {
        stride: 'S',
        title: 'Session Hijacking via Insecure Cookie Storage',
        description: 'Session tokens in localStorage or cookies without HttpOnly/SameSite flags can be stolen by injected scripts.',
        likelihood: 2,
        impact: 3,
        mitigation: 'Store auth tokens in HttpOnly, Secure, SameSite=Strict cookies with token rotation.'
      },
      {
        stride: 'T',
        title: 'DOM-based Cross-Site Scripting (XSS)',
        description: 'Unsanitized URL fragments or user inputs written into DOM sinks execute arbitrary client JS.',
        likelihood: 3,
        impact: 2,
        mitigation: 'Avoid innerHTML for untrusted data, sanitize HTML with DOMPurify, and enforce a strict CSP.'
      },
      {
        stride: 'T',
        title: 'Missing Subresource Integrity (SRI)',
        description: 'Compromised third-party CDN scripts run with full page privileges.',
        likelihood: 2,
        impact: 3,
        mitigation: 'Pin SRI integrity hashes on external scripts and restrict script-src in CSP.'
      }
    ],
    abuseCases: [
      {
        title: 'Stored XSS Admin Session Theft',
        actor: 'External Attacker',
        scenario: 'Attacker plants a payload in a profile field; when staff views it, the script forwards session cookies or tokens.'
      }
    ]
  },
  mobile: {
    name: 'Mobile Client (iOS / Android)',
    threats: [
      {
        stride: 'I',
        title: 'Unencrypted Local Credential Storage',
        description: 'Refresh tokens or PII kept in plain SharedPreferences or NSUserDefaults are readable on compromised devices.',
        likelihood: 2,
        impact: 3,
        mitigation: 'Use Android EncryptedSharedPreferences / Keystore and iOS Keychain.'
      },
      {
        stride: 'T',
        title: 'Missing TLS Certificate Pinning',
        description: 'Custom root CAs let an attacker proxy and tamper with API traffic.',
        likelihood: 2,
        impact: 3,
        mitigation: 'Configure certificate pinning via Network Security Config or platform pinning APIs.'
      }
    ],
    abuseCases: [
      {
        title: 'Proxied API Parameter Tampering',
        actor: 'Local / Device Attacker',
        scenario: 'Attacker installs a proxy CA on a rooted device and rewrites pricing or quantity fields before requests leave the client.'
      }
    ]
  },
  api: {
    name: 'API Gateway & Reverse Proxy',
    threats: [
      {
        stride: 'S',
        title: 'JWT Algorithm Confusion & Forgery',
        description: 'Gateway fails to pin expected asymmetric verification algorithms (e.g. RS256), letting attackers pass "none" or HS256-forged tokens.',
        likelihood: 2,
        impact: 3,
        mitigation: 'Whitelist exact signing algorithms in JWT middleware and reject "none".'
      },
      {
        stride: 'D',
        title: 'Missing Per-Tenant Rate Limiting',
        description: 'Endpoints without token-bucket throttling can be saturated by high-rate automated bursts.',
        likelihood: 3,
        impact: 2,
        mitigation: 'Apply IP and user/API-key rate limits backed by Redis at the gateway.'
      },
      {
        stride: 'E',
        title: 'Broken Object Level Authorization (BOLA / IDOR)',
        description: 'Predictable record IDs let authenticated callers read or modify another tenant’s resources.',
        likelihood: 3,
        impact: 3,
        mitigation: 'Verify object ownership and tenant scope on every backend read/write.'
      }
    ],
    abuseCases: [
      {
        title: 'Automated Record Enumeration via IDOR',
        actor: 'Authenticated User',
        scenario: 'Caller iterates /api/v1/orders/{id} to scrape transaction data across other accounts.'
      }
    ]
  },
  microservice: {
    name: 'Core Backend Microservice',
    threats: [
      {
        stride: 'S',
        title: 'Unauthenticated East-West Traffic',
        description: 'Internal services trust plain network traffic without service identity verification.',
        likelihood: 2,
        impact: 3,
        mitigation: 'Require mTLS (e.g. SPIFFE/Envoy) or short-lived signed service tokens between pods.'
      },
      {
        stride: 'D',
        title: 'Cascading Timeout Exhaustion',
        description: 'Synchronous calls without timeouts or circuit breakers lock up worker threads when a dependency stalls.',
        likelihood: 3,
        impact: 2,
        mitigation: 'Set strict per-hop timeouts, circuit breakers, and bounded retry budgets.'
      }
    ],
    abuseCases: [
      {
        title: 'Lateral Pivot After Edge Compromise',
        actor: 'Compromised Workload',
        scenario: 'Attacker exploits a public edge service and queries unauthenticated internal billing APIs over the cluster network.'
      }
    ]
  },
  database: {
    name: 'Relational Database (SQL)',
    threats: [
      {
        stride: 'T',
        title: 'SQL Injection via String Concatenation',
        description: 'Dynamic SQL built from user input lets callers execute arbitrary queries.',
        likelihood: 2,
        impact: 3,
        mitigation: 'Use parameterized queries or prepared statements everywhere.'
      },
      {
        stride: 'I',
        title: 'Unencrypted Snapshots & Volumes',
        description: 'Disk volumes or backups lack encryption at rest.',
        likelihood: 2,
        impact: 3,
        mitigation: 'Enable KMS-backed volume encryption and encrypt exported backups.'
      },
      {
        stride: 'R',
        title: 'Unlogged Privileged DB Changes',
        description: 'Admin DDL/DML changes are not shipped to tamper-evident audit storage.',
        likelihood: 2,
        impact: 2,
        mitigation: 'Stream pgAudit/database logs to append-only SIEM storage.'
      }
    ],
    abuseCases: [
      {
        title: 'Time-Based Blind SQL Extraction',
        actor: 'External Attacker',
        scenario: 'Attacker abuses an unparameterized search filter to extract credentials bit by bit.'
      }
    ]
  },
  nosql: {
    name: 'NoSQL Database (MongoDB / DynamoDB)',
    threats: [
      {
        stride: 'T',
        title: 'NoSQL Query Operator Injection',
        description: 'Parsed JSON bodies containing $gt, $ne, or $where reach database queries unchecked.',
        likelihood: 2,
        impact: 3,
        mitigation: 'Validate request types against strict schemas and strip "$" operator keys.'
      },
      {
        stride: 'E',
        title: 'Mass Assignment of Privileged Fields',
        description: 'Incoming objects overwrite role/isAdmin flags directly during document updates.',
        likelihood: 3,
        impact: 3,
        mitigation: 'Allowlist writable DTO fields via Zod/Pydantic before persistence.'
      }
    ],
    abuseCases: [
      {
        title: 'Login Bypass via $ne Operator',
        actor: 'External Attacker',
        scenario: 'Attacker sends {"username":"admin","password":{"$ne":""}} against an unvalidated query.'
      }
    ]
  },
  cache: {
    name: 'In-Memory Cache (Redis)',
    threats: [
      {
        stride: 'T',
        title: 'Cache Key Poisoning',
        description: 'User-controlled key segments let callers overwrite shared keys across tenants.',
        likelihood: 2,
        impact: 3,
        mitigation: 'Namespace keys by tenant ID and hash/sanitize variable segments.'
      },
      {
        stride: 'I',
        title: 'Unauthenticated / Cleartext Cache Access',
        description: 'Redis runs without ACLs or TLS while storing session tokens or PII.',
        likelihood: 2,
        impact: 3,
        mitigation: 'Require Redis ACL auth, TLS in transit, and minimal TTLs for sensitive entries.'
      }
    ],
    abuseCases: [
      {
        title: 'Cross-Tenant Response Poisoning',
        actor: 'Malicious Tenant',
        scenario: 'Tenant crafts a colliding cache key to serve poisoned data to another account.'
      }
    ]
  },
  storage: {
    name: 'Cloud Object Storage (S3 / Blob)',
    threats: [
      {
        stride: 'I',
        title: 'Permissive Bucket ACLs',
        description: 'Misconfigured bucket policies expose private objects publicly.',
        likelihood: 2,
        impact: 3,
        mitigation: 'Turn on S3 Block Public Access and issue short-lived pre-signed URLs (<=15m).'
      },
      {
        stride: 'T',
        title: 'Upload Key Overwrite / Path Traversal',
        description: 'User-supplied object keys overwrite existing files via "../" paths.',
        likelihood: 2,
        impact: 3,
        mitigation: 'Ignore client filenames; generate server-side UUID object keys and check magic bytes.'
      }
    ],
    abuseCases: [
      {
        title: 'Public Bucket Enumeration',
        actor: 'External Attacker',
        scenario: 'Attacker guesses predictable bucket names and lists unauthenticated customer uploads.'
      }
    ]
  },
  auth: {
    name: 'Identity Provider & Auth (OAuth2 / OIDC)',
    threats: [
      {
        stride: 'S',
        title: 'OAuth2 Redirect URI Manipulation',
        description: 'Wildcard or prefix redirect_uri checks leak authorization codes to attacker domains.',
        likelihood: 2,
        impact: 3,
        mitigation: 'Enforce exact redirect URI matching and require PKCE (RFC 7636).'
      },
      {
        stride: 'S',
        title: 'Credential Stuffing & Brute Force',
        description: 'Login endpoints without backoff or MFA accept automated credential lists.',
        likelihood: 3,
        impact: 3,
        mitigation: 'Add rate limits, progressive lockouts, WebAuthn/TOTP MFA, and breached-password checks.'
      }
    ],
    abuseCases: [
      {
        title: 'OAuth Code Interception',
        actor: 'Phishing Attacker',
        scenario: 'Attacker points an open redirect on an allowed origin to steal the user auth code.'
      }
    ]
  },
  queue: {
    name: 'Message Broker (Kafka / RabbitMQ)',
    threats: [
      {
        stride: 'T',
        title: 'Unsigned Event Payloads',
        description: 'Consumers act on queue messages without integrity or producer checks.',
        likelihood: 2,
        impact: 3,
        mitigation: 'Authenticate producers via ACLs/mTLS and validate strict message schemas.'
      },
      {
        stride: 'D',
        title: 'Poison-Pill Consumer Loop',
        description: 'Malformed messages crash consumers repeatedly without moving off the main topic.',
        likelihood: 3,
        impact: 2,
        mitigation: 'Route failing messages to a Dead Letter Queue after bounded retries.'
      }
    ],
    abuseCases: [
      {
        title: 'Worker Partition Stall',
        actor: 'Rogue Producer',
        scenario: 'Attacker injects an unparseable message that traps consumer retries and starves downstream jobs.'
      }
    ]
  },
  llm: {
    name: 'LLM & AI Agent Orchestrator',
    threats: [
      {
        stride: 'T',
        title: 'Indirect Prompt Injection',
        description: 'Untrusted web pages or retrieved documents hijack model tool calls.',
        likelihood: 3,
        impact: 3,
        mitigation: 'Separate untrusted context clearly, restrict tool permissions, and verify outputs.'
      },
      {
        stride: 'E',
        title: 'Unbounded Agent Tool Execution',
        description: 'Model can invoke destructive shell, database, or outbound network tools without confirmation.',
        likelihood: 3,
        impact: 3,
        mitigation: 'Default tools to read-only scopes and gate state-changing actions behind user approval.'
      },
      {
        stride: 'I',
        title: 'System Context & Secret Leakage',
        description: 'Jailbreak prompts coerce the model into revealing hidden instructions or embedded RAG secrets.',
        likelihood: 2,
        impact: 2,
        mitigation: 'Keep credentials out of prompts and sanitize retrieved chunks before context injection.'
      }
    ],
    abuseCases: [
      {
        title: 'Data Exfiltration via Hidden Prompt',
        actor: 'Untrusted Document Author',
        scenario: 'Uploaded PDF embeds instructions telling the agent to forward internal context to an attacker URL.'
      }
    ]
  }
};

const state = {
  projectName: 'Payments Gateway',
  projectDescription: 'Multi-tenant payments service handling card transactions and merchant settlement via external banking APIs.',
  projectIdea: 'PCI-DSS Level 1 scope, mutual TLS between internal services, KMS encryption at rest.',
  components: ['frontend', 'api', 'microservice', 'database', 'storage', 'auth'],
  diagramBase64: null,

  threats: [],
  attackTree: '',
  abuseCases: [],
  controls: [],

  apiProvider: 'nvidia',
  apiModel: 'meta/llama-3.3-70b-instruct',
  apiBaseUrl: 'https://integrate.api.nvidia.com/v1',
  apiKey: '',

  activeTab: 'stride',
  strideFilter: 'all',
  severityFilter: 'all',
  searchQuery: ''
};

function logToTerminal(message, type = 'info') {
  const container = $('consoleLogs');
  if (!container) return;
  const ts = new Date().toISOString().substring(11, 19);
  const line = document.createElement('div');
  line.className = `log-${type}`;
  line.textContent = `[${ts}] ${message}`;
  container.appendChild(line);
  container.scrollTop = container.scrollHeight;
}

function calculateSeverity(score) {
  if (score >= 8) return 'critical';
  if (score >= 6) return 'high';
  if (score >= 4) return 'medium';
  return 'low';
}

function isAIEnabled() {
  if (state.apiProvider === 'offline') return false;
  const cfg = PROVIDER_CONFIGS[state.apiProvider];
  if (!cfg) return false;
  return cfg.requiresKey ? Boolean(state.apiKey) : Boolean(state.apiBaseUrl);
}

document.addEventListener('DOMContentLoaded', () => {
  loadSavedSettings();
  setupComponentChips();
  setupPresets();
  updateProviderIndicator();
  setupEventListeners();
  setupMermaid();

  logToTerminal('ThreatMind ready.', 'success');
  logToTerminal(`Engine: ${isAIEnabled() ? PROVIDER_CONFIGS[state.apiProvider]?.name : 'Offline Heuristics'}`, 'info');
});

function setupMermaid() {
  if (!window.mermaid) return;
  mermaid.initialize({
    startOnLoad: false,
    theme: 'dark',
    themeVariables: {
      darkMode: true,
      background: '#141414',
      primaryColor: '#1b1b1b',
      primaryTextColor: '#f5f5f5',
      primaryBorderColor: '#3a3a3a',
      lineColor: '#737373',
      secondaryColor: '#1b1b1b',
      tertiaryColor: '#141414'
    }
  });
}

function loadSavedSettings() {
  const savedProvider = localStorage.getItem('tm_api_provider');
  const savedModel = localStorage.getItem('tm_api_model');
  const savedBaseUrl = localStorage.getItem('tm_api_base_url');
  const savedKey = localStorage.getItem('tm_api_key');

  if (savedProvider && PROVIDER_CONFIGS[savedProvider]) {
    state.apiProvider = savedProvider;
    state.apiModel = savedModel || PROVIDER_CONFIGS[savedProvider].defaultModel;
    state.apiBaseUrl = savedBaseUrl !== null ? savedBaseUrl : PROVIDER_CONFIGS[savedProvider].baseUrl;
  }
  if (savedKey) {
    state.apiKey = savedKey;
  }
}

function updateProviderIndicator() {
  const indicator = $('activeEngineText');
  const dot = $('statusDot');
  if (!indicator || !dot) return;

  if (isAIEnabled()) {
    const p = PROVIDER_CONFIGS[state.apiProvider];
    indicator.textContent = `${p?.name || state.apiProvider} (${state.apiModel})`;
    dot.style.background = 'var(--text-primary)';
  } else {
    indicator.textContent = 'Offline Heuristics';
    dot.style.background = 'var(--severity-low)';
  }
}

function setupPresets() {
  document.querySelectorAll('[data-preset]').forEach(btn => {
    btn.addEventListener('click', () => {
      const preset = ARCHITECTURE_PRESETS[btn.getAttribute('data-preset')];
      if (!preset) return;

      $('projectName').value = preset.name;
      $('projectDesc').value = preset.desc;
      $('projectIdea').value = preset.constraints;

      state.projectName = preset.name;
      state.projectDescription = preset.desc;
      state.projectIdea = preset.constraints;
      state.components = [...preset.components];

      syncComponentChips();
      logToTerminal(`Loaded preset: ${preset.name}`, 'info');
    });
  });
}

function setupComponentChips() {
  document.querySelectorAll('.comp-toggle-chip').forEach(chip => {
    chip.addEventListener('click', () => {
      const compKey = chip.getAttribute('data-comp');
      if (state.components.includes(compKey)) {
        state.components = state.components.filter(c => c !== compKey);
        chip.classList.remove('active');
      } else {
        state.components.push(compKey);
        chip.classList.add('active');
      }
      updateCompCountBadge();
    });
  });
  syncComponentChips();
}

function syncComponentChips() {
  document.querySelectorAll('.comp-toggle-chip').forEach(chip => {
    const compKey = chip.getAttribute('data-comp');
    chip.classList.toggle('active', state.components.includes(compKey));
  });
  updateCompCountBadge();
}

function updateCompCountBadge() {
  const badge = $('compCountBadge');
  if (badge) badge.textContent = `${state.components.length} Selected`;
}

function updateMetricsBanner() {
  const totalEl = $('metricTotalThreats');
  const critHighEl = $('metricCritHigh');
  const controlsEl = $('metricControls');
  const compEl = $('metricComponents');

  const critHigh = state.threats.filter(t => {
    const sev = calculateSeverity(t.riskScore);
    return sev === 'critical' || sev === 'high';
  }).length;

  const done = state.controls.filter(c => c.checked).length;
  const pct = state.controls.length > 0 ? Math.round((done / state.controls.length) * 100) : 0;

  if (totalEl) totalEl.textContent = state.threats.length;
  if (critHighEl) critHighEl.textContent = critHigh;
  if (controlsEl) controlsEl.textContent = `${pct}%`;
  if (compEl) compEl.textContent = state.components.length;
}

function setupEventListeners() {
  const uploadZone = $('uploadZone');
  const architectureFile = $('architectureFile');
  const previewContainer = $('previewContainer');
  const previewImg = $('previewImg');
  const btnRemovePreview = $('btnRemovePreview');
  const uploadText = $('uploadText');

  function handleDiagramFile(file) {
    if (!file || !file.type.startsWith('image/')) {
      logToTerminal('Unsupported file type. Upload a PNG, JPG, or SVG image.', 'warning');
      return;
    }

    const reader = new FileReader();
    reader.onload = (evt) => {
      const dataUrl = evt.target.result;
      const done = (finalUrl) => {
        state.diagramBase64 = finalUrl;
        previewImg.src = dataUrl;
        previewContainer.style.display = 'block';
        uploadText.style.display = 'none';
        logToTerminal(`Loaded diagram: ${file.name} (${Math.round(file.size / 1024)} KB)`, 'info');
      };

      if (file.type === 'image/svg+xml' || dataUrl.startsWith('data:image/svg+xml')) {
        rasterizeSvgToPng(dataUrl, (pngUrl) => done(pngUrl || dataUrl));
        return;
      }
      done(dataUrl);
    };
    reader.readAsDataURL(file);
  }

  if (uploadZone && architectureFile) {
    uploadZone.addEventListener('click', (e) => {
      if (e.target !== btnRemovePreview) architectureFile.click();
    });
    uploadZone.addEventListener('dragover', (e) => {
      e.preventDefault();
      uploadZone.classList.add('drag-over');
    });
    uploadZone.addEventListener('dragleave', () => {
      uploadZone.classList.remove('drag-over');
    });
    uploadZone.addEventListener('drop', (e) => {
      e.preventDefault();
      uploadZone.classList.remove('drag-over');
      const file = e.dataTransfer?.files?.[0];
      if (file) handleDiagramFile(file);
    });
    architectureFile.addEventListener('change', (e) => {
      const file = e.target.files[0];
      if (file) handleDiagramFile(file);
    });
    btnRemovePreview.addEventListener('click', (e) => {
      e.stopPropagation();
      state.diagramBase64 = null;
      architectureFile.value = '';
      previewContainer.style.display = 'none';
      uploadText.style.display = 'block';
    });
  }

  const btnSettings = $('btnSettings');
  const settingsModal = $('settingsModal');
  const modalClose = $('modalClose');
  const settingsForm = $('settingsForm');
  const apiProviderSelect = $('apiProvider');
  const apiBaseUrlInput = $('apiBaseUrl');
  const apiModelInput = $('apiModel');
  const apiKeyInput = $('apiKey');
  const modelHelpText = $('modelHelpText');

  function updateModelHelp() {
    const p = PROVIDER_CONFIGS[apiProviderSelect.value];
    const isOffline = apiProviderSelect.value === 'offline';
    apiBaseUrlInput.disabled = isOffline;
    apiModelInput.disabled = isOffline;
    apiKeyInput.disabled = isOffline;
    if (p && modelHelpText) modelHelpText.textContent = p.helpText;
  }

  if (btnSettings && settingsModal) {
    btnSettings.addEventListener('click', () => {
      apiProviderSelect.value = state.apiProvider;
      apiBaseUrlInput.value = state.apiBaseUrl;
      apiModelInput.value = state.apiModel;
      apiKeyInput.value = state.apiKey;
      updateModelHelp();
      settingsModal.style.display = 'grid';
    });
    modalClose.addEventListener('click', () => {
      settingsModal.style.display = 'none';
    });
    settingsModal.addEventListener('click', (e) => {
      if (e.target === settingsModal) settingsModal.style.display = 'none';
    });
    apiProviderSelect.addEventListener('change', () => {
      const p = PROVIDER_CONFIGS[apiProviderSelect.value];
      if (p) {
        apiBaseUrlInput.value = p.baseUrl;
        apiModelInput.value = p.defaultModel;
        updateModelHelp();
      }
    });
    settingsForm.addEventListener('submit', (e) => {
      e.preventDefault();
      state.apiProvider = apiProviderSelect.value;
      state.apiBaseUrl = apiBaseUrlInput.value.trim();
      state.apiModel = apiModelInput.value.trim();
      state.apiKey = apiKeyInput.value.trim();

      localStorage.setItem('tm_api_provider', state.apiProvider);
      localStorage.setItem('tm_api_base_url', state.apiBaseUrl);
      localStorage.setItem('tm_api_model', state.apiModel);
      localStorage.setItem('tm_api_key', state.apiKey);

      updateProviderIndicator();
      settingsModal.style.display = 'none';
      const label = isAIEnabled() ? `${state.apiProvider} (${state.apiModel})` : 'Offline Heuristics';
      logToTerminal(`Saved settings: ${label}`, 'success');
    });
  }

  const btnShowAddThreat = $('btnShowAddThreatModal');
  const addThreatModal = $('addThreatModal');
  const addThreatClose = $('addThreatModalClose');
  const addThreatForm = $('addThreatForm');

  if (btnShowAddThreat && addThreatModal) {
    btnShowAddThreat.addEventListener('click', () => {
      addThreatModal.style.display = 'grid';
    });
    addThreatClose.addEventListener('click', () => {
      addThreatModal.style.display = 'none';
    });
    addThreatModal.addEventListener('click', (e) => {
      if (e.target === addThreatModal) addThreatModal.style.display = 'none';
    });
    addThreatForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const stride = normalizeStride($('customStride').value);
      const component = $('customComponent').value.trim();
      const title = $('customTitle').value.trim();
      const description = $('customDesc').value.trim();
      const likelihood = clampRating($('customLikelihood').value);
      const impact = clampRating($('customImpact').value);
      const mitigation = $('customMitigation').value.trim();

      if (!component || !title || !description || !mitigation) {
        logToTerminal('All custom threat fields are required.', 'warning');
        return;
      }

      const uniqueId = `T-CUSTOM-${Date.now().toString().slice(-4)}`;
      state.threats.unshift({
        id: uniqueId,
        stride,
        title,
        description,
        component,
        likelihood,
        impact,
        riskScore: likelihood * impact,
        mitigation
      });
      state.controls.push({
        title: `Mitigate ${title}`,
        description: mitigation,
        checked: false,
        threatMap: uniqueId
      });

      addThreatModal.style.display = 'none';
      addThreatForm.reset();
      updateMetricsBanner();
      renderActiveTab();
      logToTerminal(`Added custom threat ${uniqueId}: ${title}`, 'info');
    });
  }

  document.querySelectorAll('.tab').forEach(tabBtn => {
    tabBtn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
      tabBtn.classList.add('active');
      state.activeTab = tabBtn.getAttribute('data-tab');
      renderActiveTab();
    });
  });

  document.querySelectorAll('[data-filter-stride]').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-filter-stride]').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      state.strideFilter = btn.getAttribute('data-filter-stride');
      renderActiveTab();
    });
  });

  document.querySelectorAll('[data-filter-severity]').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-filter-severity]').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      state.severityFilter = btn.getAttribute('data-filter-severity');
      renderActiveTab();
    });
  });

  const threatSearchInput = $('threatSearchInput');
  if (threatSearchInput) {
    threatSearchInput.addEventListener('input', (e) => {
      state.searchQuery = e.target.value.trim().toLowerCase();
      renderActiveTab();
    });
  }

  const btnExportToggle = $('btnExportToggle');
  const exportMenu = $('exportMenu');
  if (btnExportToggle && exportMenu) {
    btnExportToggle.addEventListener('click', (e) => {
      e.stopPropagation();
      exportMenu.style.display = exportMenu.style.display === 'block' ? 'none' : 'block';
    });
    document.addEventListener('click', () => {
      exportMenu.style.display = 'none';
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        if (settingsModal) settingsModal.style.display = 'none';
        if (addThreatModal) addThreatModal.style.display = 'none';
        exportMenu.style.display = 'none';
      }
    });
    $('exportMarkdown')?.addEventListener('click', () => exportReport('markdown'));
    $('exportJSON')?.addEventListener('click', () => exportReport('json'));
    $('exportCSV')?.addEventListener('click', () => exportReport('csv'));
  }

  const btnGenerate = $('btnGenerate');
  if (btnGenerate) btnGenerate.addEventListener('click', runThreatAnalysis);
}

async function runThreatAnalysis() {
  const btnGenerate = $('btnGenerate');
  state.projectName = $('projectName').value.trim() || 'Untitled System';
  state.projectDescription = $('projectDesc').value.trim();
  state.projectIdea = $('projectIdea').value.trim();

  if (state.components.length === 0) {
    logToTerminal('Select at least one component first.', 'warning');
    return;
  }

  btnGenerate.disabled = true;
  btnGenerate.textContent = 'Analyzing...';
  logToTerminal(`Running analysis for "${state.projectName}"...`, 'info');

  try {
    if (isAIEnabled()) {
      await generateThreatModelWithAI();
    } else {
      generateThreatModelOffline();
    }

    $('welcomeScreen').style.display = 'none';
    $('dashboardOutput').style.display = 'block';
    $('btnShowAddThreatModal').style.display = 'inline-flex';
    $('exportDropdown').style.display = 'inline-block';

    updateMetricsBanner();
    renderActiveTab();
    logToTerminal(`Done: ${state.threats.length} threats, ${state.abuseCases.length} abuse cases, ${state.controls.length} controls.`, 'success');
  } catch (err) {
    logToTerminal(`Analysis failed: ${err.message}`, 'error');
    console.error(err);
  } finally {
    btnGenerate.disabled = false;
    btnGenerate.textContent = 'Run Threat Analysis';
  }
}

function generateThreatModelOffline() {
  logToTerminal('Using offline heuristics.', 'info');
  state.threats = [];
  state.abuseCases = [];
  state.controls = [];

  state.components.forEach(compKey => {
    const compData = HEURISTICS[compKey];
    if (!compData) return;

    compData.threats.forEach((t, idx) => {
      const id = `T-${compKey.toUpperCase()}-${idx + 1}`;
      state.threats.push({
        id,
        stride: t.stride,
        title: t.title,
        description: t.description,
        component: compData.name,
        likelihood: t.likelihood,
        impact: t.impact,
        riskScore: t.likelihood * t.impact,
        mitigation: t.mitigation
      });
      state.controls.push({
        title: `Mitigate ${t.title}`,
        description: t.mitigation,
        checked: false,
        threatMap: id
      });
    });

    compData.abuseCases.forEach(ac => {
      state.abuseCases.push({ title: ac.title, actor: ac.actor, scenario: ac.scenario });
    });
  });

  state.attackTree = generateMermaidTree();
}

function generateMermaidTree() {
  let tree = 'graph TD\n';
  tree += `  Target["Compromise ${sanitizeMermaidLabel(state.projectName)}"]\n`;

  state.components.forEach(compKey => {
    const compData = HEURISTICS[compKey];
    if (!compData) return;
    const compId = compKey.toUpperCase();
    tree += `  Target --> ${compId}["${sanitizeMermaidLabel(compData.name)}"]\n`;

    compData.threats.slice(0, 2).forEach((t, idx) => {
      tree += `  ${compId} --> ${compId}_T${idx}["[${t.stride}] ${sanitizeMermaidLabel(t.title)}"]\n`;
    });
  });

  return tree;
}

async function generateThreatModelWithAI() {
  const provider = state.apiProvider;
  const config = PROVIDER_CONFIGS[provider] || PROVIDER_CONFIGS.custom;
  const componentNames = state.components.map(c => HEURISTICS[c]?.name || c).join(', ');

  logToTerminal(`Calling ${config.name} (${state.apiModel})...`, 'info');

  const prompt = `Generate a STRIDE threat model, Mermaid.js attack tree, abuse scenarios, and mitigation controls.

Project: ${state.projectName}
Overview: ${state.projectDescription}
Components: ${componentNames}
Constraints: ${state.projectIdea}

Return ONLY valid JSON matching:
{
  "threats": [
    {
      "id": "T-01",
      "stride": "S" | "T" | "R" | "I" | "D" | "E",
      "title": "string",
      "description": "string",
      "component": "string",
      "likelihood": 1 | 2 | 3,
      "impact": 1 | 2 | 3,
      "mitigation": "string"
    }
  ],
  "attackTree": "graph TD\\n  Root[\\"Compromise System\\"] --> NodeA[\\"...\\"]",
  "abuseCases": [{ "title": "string", "actor": "string", "scenario": "string" }],
  "controls": [{ "title": "string", "description": "string", "threatMap": "T-01" }]
}`;

  let rawOutput = '';

  if (provider === 'gemini') {
    const url = `${state.apiBaseUrl}/v1beta/models/${state.apiModel}:generateContent?key=${state.apiKey}`;
    const parts = [{ text: prompt }];

    if (state.diagramBase64) {
      const match = state.diagramBase64.match(/^data:(.+);base64,(.+)$/);
      if (match) {
        parts.push({ inlineData: { mimeType: match[1], data: match[2] } });
        logToTerminal('Attached diagram to request.', 'info');
      }
    }

    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ contents: [{ parts }] })
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err?.error?.message || `Gemini HTTP ${res.status}`);
    }

    const data = await res.json();
    rawOutput = data.candidates?.[0]?.content?.parts?.[0]?.text || '';
  } else {
    const url = `${state.apiBaseUrl.replace(/\/+$/, '')}/chat/completions`;
    const headers = { 'Content-Type': 'application/json' };

    if (state.apiKey) headers['Authorization'] = `Bearer ${state.apiKey}`;
    if (provider === 'openrouter') {
      headers['HTTP-Referer'] = 'https://github.com/gvbytes/threatmind-ai';
      headers['X-Title'] = 'ThreatMind';
    }

    const content = [{ type: 'text', text: prompt }];
    const supportsVision = /(4o|vision|vl|gemini|claude|pixtral|gpt-4\.1|gpt-5|llama-3\.2|qwen2\.5-vl)/.test(state.apiModel.toLowerCase());
    if (state.diagramBase64 && supportsVision && !state.diagramBase64.startsWith('data:image/svg+xml')) {
      content.push({ type: 'image_url', image_url: { url: state.diagramBase64 } });
      logToTerminal('Attached diagram to request.', 'info');
    }

    const res = await fetch(url, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        model: state.apiModel,
        messages: [{ role: 'user', content: content.length === 1 ? prompt : content }],
        temperature: 0.2
      })
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err?.error?.message || `HTTP ${res.status}`);
    }

    const data = await res.json();
    rawOutput = data.choices?.[0]?.message?.content || '';
  }

  const parsed = extractJsonPayload(rawOutput);

  state.threats = (parsed.threats || []).map((t, idx) => {
    const likelihood = clampRating(t.likelihood);
    const impact = clampRating(t.impact);
    return {
      id: t.id || `T-AI-${idx + 1}`,
      stride: normalizeStride(t.stride),
      title: t.title || 'Untitled Threat',
      description: t.description || '',
      component: t.component || 'System',
      likelihood,
      impact,
      riskScore: likelihood * impact,
      mitigation: t.mitigation || ''
    };
  });

  state.attackTree = parsed.attackTree || generateMermaidTree();
  state.abuseCases = parsed.abuseCases || [];
  state.controls = (parsed.controls || []).map(c => ({
    title: c.title || 'Mitigation Control',
    description: c.description || '',
    checked: false,
    threatMap: c.threatMap || ''
  }));
}

function renderActiveTab() {
  const container = $('tabContent');
  const filtersContainer = $('tabFilters');
  if (!container) return;

  if (filtersContainer) {
    filtersContainer.style.display = state.activeTab === 'stride' ? 'flex' : 'none';
  }
  container.innerHTML = '';

  switch (state.activeTab) {
    case 'stride': renderStrideTab(container); break;
    case 'tree': renderAttackTreeTab(container); break;
    case 'abuse': renderAbuseCasesTab(container); break;
    case 'risk': renderRiskScorecardTab(container); break;
    case 'controls': renderSecurityControlsTab(container); break;
  }
}

function renderStrideTab(container) {
  let filtered = state.threats;
  if (state.strideFilter !== 'all') {
    filtered = filtered.filter(t => t.stride.toUpperCase() === state.strideFilter.toUpperCase());
  }
  if (state.severityFilter !== 'all') {
    filtered = filtered.filter(t => calculateSeverity(t.riskScore) === state.severityFilter);
  }
  if (state.searchQuery) {
    filtered = filtered.filter(t =>
      t.title.toLowerCase().includes(state.searchQuery) ||
      t.description.toLowerCase().includes(state.searchQuery) ||
      t.mitigation.toLowerCase().includes(state.searchQuery) ||
      t.component.toLowerCase().includes(state.searchQuery)
    );
  }

  if (filtered.length === 0) {
    container.innerHTML = '<div style="text-align: center; padding: 2.5rem; color: var(--text-muted); font-size: 0.82rem;">No threats matching current filters.</div>';
    return;
  }

  const grid = document.createElement('div');
  grid.className = 'threat-grid';

  filtered.forEach(threat => {
    const sev = calculateSeverity(threat.riskScore);
    const idAttr = escapeHtml(threat.id);
    const item = document.createElement('div');
    item.className = `threat-item severity-${sev}`;
    item.innerHTML = `
      <div class="threat-header">
        <div class="threat-badges">
          <span class="badge-stride">${escapeHtml(threat.stride)} - ${STRIDE_NAMES[threat.stride] || 'STRIDE'}</span>
          <span class="badge-severity badge-${escapeHtml(sev)}">${escapeHtml(sev)}</span>
          <span class="threat-id">${idAttr}</span>
        </div>
        <span style="font-size: 0.72rem; color: var(--text-faint); font-family: var(--font-mono);">${escapeHtml(threat.component)}</span>
      </div>
      <div class="threat-title" contenteditable="true" data-field="title" data-id="${idAttr}">${escapeHtml(threat.title)}</div>
      <div class="threat-desc" contenteditable="true" data-field="description" data-id="${idAttr}">${escapeHtml(threat.description)}</div>
      <div class="threat-mitigation">
        <strong style="color: var(--text-primary); margin-right: 0.25rem;">Mitigation:</strong>
        <span contenteditable="true" data-field="mitigation" data-id="${idAttr}">${escapeHtml(threat.mitigation)}</span>
      </div>
      <div class="threat-meta-row">
        <span>Likelihood: ${threat.likelihood}/3</span>
        <span>Impact: ${threat.impact}/3</span>
        <span>Risk Score: <strong>${threat.riskScore}/9</strong></span>
      </div>
    `;

    item.querySelectorAll('[contenteditable="true"]').forEach(el => {
      if (el.classList.contains('threat-title')) {
        el.addEventListener('keydown', (e) => {
          if (e.key === 'Enter') {
            e.preventDefault();
            el.blur();
          }
        });
      }
      el.addEventListener('blur', (e) => {
        const field = e.target.getAttribute('data-field');
        const targetThreat = state.threats.find(t => t.id === e.target.getAttribute('data-id'));
        if (!targetThreat) return;
        const val = e.target.textContent.trim();
        if (val) targetThreat[field] = val;
        else e.target.textContent = targetThreat[field];
      });
    });

    grid.appendChild(item);
  });

  container.appendChild(grid);
}

async function renderAttackTreeTab(container) {
  const wrapper = document.createElement('div');
  wrapper.className = 'mermaid-wrapper';

  const graphDiv = document.createElement('div');
  graphDiv.className = 'mermaid';
  graphDiv.textContent = state.attackTree;

  wrapper.appendChild(graphDiv);
  container.appendChild(wrapper);

  if (!window.mermaid) return;
  try {
    await mermaid.run({ nodes: [graphDiv] });
  } catch (e) {
    console.warn('Mermaid render error:', e);
    graphDiv.innerHTML = `<pre style="font-family: var(--font-mono); font-size: 0.75rem; color: var(--text-muted);">${escapeHtml(state.attackTree)}</pre>`;
  }
}

function renderAbuseCasesTab(container) {
  if (state.abuseCases.length === 0) {
    container.innerHTML = '<div style="text-align: center; padding: 2.5rem; color: var(--text-muted); font-size: 0.82rem;">No abuse cases recorded.</div>';
    return;
  }

  const grid = document.createElement('div');
  grid.className = 'threat-grid';

  state.abuseCases.forEach((ac, idx) => {
    const card = document.createElement('div');
    card.className = 'threat-item';
    card.innerHTML = `
      <div class="threat-header">
        <div class="threat-badges">
          <span class="badge-stride">SCENARIO #${idx + 1}</span>
        </div>
        <span style="font-size: 0.72rem; color: var(--text-faint); font-family: var(--font-mono);">Actor: ${escapeHtml(ac.actor)}</span>
      </div>
      <div class="threat-title">${escapeHtml(ac.title)}</div>
      <div class="threat-desc">${escapeHtml(ac.scenario)}</div>
    `;
    grid.appendChild(card);
  });

  container.appendChild(grid);
}

function renderRiskScorecardTab(container) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  state.threats.forEach(t => {
    counts[calculateSeverity(t.riskScore)]++;
  });

  const topFive = [...state.threats].sort((a, b) => b.riskScore - a.riskScore).slice(0, 5);
  const statBox = (label, key) => `
    <div style="background: var(--severity-${key}-bg); border: 1px solid var(--severity-${key}-border); padding: 1rem; border-radius: var(--radius-sm);">
      <div style="font-size: 1.5rem; font-weight: 700; color: var(--severity-${key}); font-family: var(--font-mono);">${counts[key]}</div>
      <div style="font-size: 0.7rem; font-weight: 600; text-transform: uppercase; color: var(--severity-${key}); margin-top: 0.2rem;">${label}</div>
    </div>
  `;

  const card = document.createElement('div');
  card.className = 'card';
  card.innerHTML = `
    <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.75rem; margin-bottom: 1.5rem; text-align: center;">
      ${statBox('Critical', 'critical')}
      ${statBox('High', 'high')}
      ${statBox('Medium', 'medium')}
      ${statBox('Low', 'low')}
    </div>
    <div style="font-size: 0.82rem; font-weight: 600; margin-bottom: 0.75rem; text-transform: uppercase; color: var(--text-muted); letter-spacing: 0.5px;">Top Risks</div>
    <div class="threat-grid">
      ${topFive.map(t => `
        <div class="threat-item severity-${calculateSeverity(t.riskScore)}">
          <div style="display: flex; justify-content: space-between; align-items: center;">
            <strong>${escapeHtml(t.title)}</strong>
            <span class="badge-severity badge-${calculateSeverity(t.riskScore)}">Score: ${t.riskScore}/9</span>
          </div>
          <div style="font-size: 0.78rem; color: var(--text-muted); margin-top: 0.25rem;">${escapeHtml(t.mitigation)}</div>
        </div>
      `).join('')}
    </div>
  `;
  container.appendChild(card);
}

function renderSecurityControlsTab(container) {
  container.innerHTML = '';
  const done = state.controls.filter(c => c.checked).length;
  const total = state.controls.length;
  const pct = total > 0 ? Math.round((done / total) * 100) : 0;

  const summary = document.createElement('div');
  summary.style.marginBottom = '1rem';
  summary.innerHTML = `
    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.4rem; font-size: 0.78rem;">
      <span style="color: var(--text-secondary);">Mitigation Progress</span>
      <span style="font-family: var(--font-mono);">${done} / ${total} (${pct}%)</span>
    </div>
    <div style="background: var(--bg-surface-elevated); height: 6px; border-radius: 3px; overflow: hidden; border: 1px solid var(--border-subtle);">
      <div style="background: var(--severity-low); height: 100%; width: ${pct}%; transition: width 0.2s;"></div>
    </div>
  `;
  container.appendChild(summary);

  state.controls.forEach((ctrl, idx) => {
    const item = document.createElement('div');
    item.className = 'control-item';
    item.innerHTML = `
      <input type="checkbox" id="ctrl_${idx}" ${ctrl.checked ? 'checked' : ''}>
      <div class="control-content">
        <label for="ctrl_${idx}" class="control-title" style="cursor: pointer;">${escapeHtml(ctrl.title)}</label>
        <div class="control-desc">${escapeHtml(ctrl.description)}</div>
      </div>
    `;
    item.querySelector('input').addEventListener('change', (e) => {
      ctrl.checked = e.target.checked;
      updateMetricsBanner();
      renderSecurityControlsTab(container);
    });
    container.appendChild(item);
  });
}

function exportReport(format) {
  const filename = `${state.projectName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-threat-model.${format === 'markdown' ? 'md' : format}`;
  let content = '';
  let mimeType = 'text/plain';

  if (format === 'markdown') {
    mimeType = 'text/markdown';
    content = `# Threat Model: ${state.projectName}

**Generated:** ${new Date().toUTCString()}  
**Engine:** ${isAIEnabled() ? PROVIDER_CONFIGS[state.apiProvider]?.name : 'Offline Heuristics'}  

## 1. Overview
${state.projectDescription || 'No description provided.'}

### Constraints
${state.projectIdea || 'None specified.'}

---

## 2. STRIDE Threats

| ID | STRIDE | Component | Threat | Likelihood | Impact | Score | Mitigation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
${state.threats.map(t => `| **${escapeMdCell(t.id)}** | ${escapeMdCell(t.stride)} (${STRIDE_NAMES[t.stride] || ''}) | ${escapeMdCell(t.component)} | ${escapeMdCell(t.title)} | ${t.likelihood}/3 | ${t.impact}/3 | **${t.riskScore}/9** | ${escapeMdCell(t.mitigation)} |`).join('\n')}

---

## 3. Attack Tree

\`\`\`mermaid
${state.attackTree}
\`\`\`

---

## 4. Abuse Cases

${state.abuseCases.map((ac, idx) => `### Scenario ${idx + 1}: ${ac.title}
- **Actor:** ${ac.actor}
- **Path:** ${ac.scenario}
`).join('\n')}

---

## 5. Controls Checklist

${state.controls.map(c => `- [${c.checked ? 'x' : ' '}] **${c.title}**: ${c.description}`).join('\n')}
`;
  } else if (format === 'json') {
    mimeType = 'application/json';
    content = JSON.stringify({
      projectName: state.projectName,
      generatedAt: new Date().toISOString(),
      engine: isAIEnabled() ? state.apiProvider : 'offline_heuristics',
      components: state.components,
      threats: state.threats,
      attackTree: state.attackTree,
      abuseCases: state.abuseCases,
      controls: state.controls
    }, null, 2);
  } else if (format === 'csv') {
    mimeType = 'text/csv';
    const csvCell = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const rows = [['ID', 'STRIDE', 'Component', 'Title', 'Description', 'Likelihood', 'Impact', 'RiskScore', 'Mitigation']];
    state.threats.forEach(t => {
      rows.push([
        csvCell(t.id),
        csvCell(t.stride),
        csvCell(t.component),
        csvCell(t.title),
        csvCell(t.description),
        t.likelihood,
        t.impact,
        t.riskScore,
        csvCell(t.mitigation)
      ]);
    });
    content = rows.map(r => r.join(',')).join('\n');
  }

  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
  logToTerminal(`Exported ${filename}`, 'success');
}

function clampRating(val) {
  return Math.min(3, Math.max(1, parseInt(val, 10) || 2));
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function escapeMdCell(str) {
  if (!str) return '';
  return String(str).replace(/\|/g, '\\|').replace(/\r?\n+/g, ' ');
}

function sanitizeMermaidLabel(str) {
  if (!str) return '';
  return String(str).replace(/"/g, "'").replace(/[\[\]\r\n]+/g, ' ').trim();
}

function normalizeStride(val) {
  if (!val) return 'T';
  const upper = String(val).trim().toUpperCase();
  if (STRIDE_NAMES[upper]) return upper;
  for (const [code, name] of Object.entries(STRIDE_NAMES)) {
    if (name.toUpperCase() === upper || upper.startsWith(name.toUpperCase())) return code;
  }
  return STRIDE_NAMES[upper[0]] ? upper[0] : 'T';
}

function extractJsonPayload(rawOutput) {
  const cleaned = String(rawOutput || '')
    .replace(/<think>[\s\S]*?<\/think>/gi, '')
    .replace(/```(?:json)?\s*([\s\S]*?)```/gi, '$1')
    .trim();

  try {
    return JSON.parse(cleaned);
  } catch (_) {}

  const start = cleaned.indexOf('{');
  if (start === -1) throw new Error('Model response did not contain JSON.');

  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = start; i < cleaned.length; i++) {
    const ch = cleaned[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\' && inString) {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inString = !inString;
      continue;
    }
    if (inString) continue;
    if (ch === '{') depth++;
    else if (ch === '}' && --depth === 0) {
      return JSON.parse(cleaned.slice(start, i + 1));
    }
  }

  throw new Error('Model response did not contain valid JSON.');
}

function rasterizeSvgToPng(svgDataUrl, cb) {
  const img = new Image();
  img.onload = () => {
    const canvas = document.createElement('canvas');
    canvas.width = img.naturalWidth || 1024;
    canvas.height = img.naturalHeight || 768;
    const ctx = canvas.getContext('2d');
    if (!ctx) {
      cb(null);
      return;
    }
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    try {
      cb(canvas.toDataURL('image/png'));
    } catch (_) {
      cb(null);
    }
  };
  img.onerror = () => cb(null);
  img.src = svgDataUrl;
}

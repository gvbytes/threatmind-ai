# ThreatMind

Browser-based STRIDE threat modeling workbench. Runs statically with a built-in heuristic rule set or connects directly to OpenAI-compatible, Gemini, or local Ollama endpoints.

## Features

- Offline STRIDE heuristics covering 11 common component types (frontend, mobile, API gateway, microservices, SQL, NoSQL, Redis, S3/blob storage, OAuth2/OIDC, queues, LLM agents)
- Custom LLM provider support: NVIDIA NIM, Groq, OpenRouter, Google Gemini, OpenAI, local Ollama, or any OpenAI-compatible URL
- Drag-and-drop architecture diagram upload (auto-rasterizes SVG to PNG for vision models)
- Interactive Mermaid attack tree, abuse case scenarios, risk scorecard, inline threat editing, and mitigation checklist
- Markdown, JSON, and CSV exports

## Local Setup

Static files only, no build step required:

```bash
git clone https://github.com/gvbytes/threatmind-ai.git
cd threatmind-ai
python3 -m http.server 8000
```

Open `http://localhost:8000`.

## Providers

Open the settings icon in the top bar:

- **Offline Heuristics:** Default mode when no key is set; runs entirely in the browser.
- **Ollama:** Select **Ollama**, keep `http://localhost:11434/v1`, no API key needed.
- **Cloud APIs (NVIDIA NIM / Groq / OpenRouter / Gemini / OpenAI):** Select provider and paste an API key (saved in `localStorage`).

## Files

- `index.html` — layout and modals
- `styles.css` — neutral dark theme
- `app.js` — heuristic database, provider clients, rendering, and exports

## License

[MIT](LICENSE)

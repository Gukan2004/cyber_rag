# 📌 Security Workbench

## 1. Overview

**Security Workbench** is an enterprise-grade cybersecurity operations application designed to aggregate, parse, analyze, and visualize vulnerability scan reports automatically. Equipped with a state-of-the-art modular architecture, it transforms raw scanner data into actionable insights through interactive dashboards, graph database mapping, and AI-driven retrieval-augmented generation (RAG) assistance.

**Purpose**: Streamlines the post-scan review phase for security analysts, saving critical triage time while contextualizing attack surface risks automatically.

**Key Features**:
* **Scan Assembly Engine**: Ingests raw scanner outputs to generate an automated, consolidated Markdown report serving as a unified Source of Truth.
* **Dashboard Studio**: Compiles markdown outputs seamlessly into shareable, fully-styled HTML dashboards designed for executive review and triage.
* **Neo4j Graph Visualization**: Automatically analyzes findings and attack vectors, mapping them locally to Neo4j to visualize complex attack paths, high-risk relationships, and pivot points.
* **AI Security Assistant (RAG)**: Employs a robust Retrieval-Augmented Generation pipeline combining dense (FAISS) and sparse (BM25) metrics to securely query scan data alongside remediation intelligence using user-configured LLM models.

**Target Users**: Security Analysts, Penetration Testers, Security Operations Center (SOC) personnel, and IT Leadership.

---

## 2. Tech Stack

* **Frontend**: Vanilla JavaScript (ES6+), HTML5, custom enterprise CSS with glassmorphism components
* **Backend**: Python 3, Flask framework 
* **Database / Integrations**: Neo4j (Graph Visualization), FAISS-CPU (Dense indexing), BM25 (Sparse indexing)
* **AI / ML**: `sentence-transformers` (Bi-encoder embeddings & Cross-encoders for re-ranking), integrations with custom LLM endpoints (OpenAI / vLLM / Ollama APIs via standard inference endpoints)
* **DevOps / Utility**: Werkzeug, Python `logging`, `markdown` parsers

---

## 3. Project Structure

```text
/
├── security_workbench.py             # Main Flask application API and backend orchestration
├── scan_report.py                    # Core logic for analyzing raw scan files and building Markdown reports
├── report_webapp.py                  # Module for converting the Markdown output into the static HTML Dashboard
├── a_rag.py                          # The core AI retrieval-augmented generation and pipeline handler
├── neo4j_attack_path_automation.py   # Cypher query generation and Neo4j DB connectivity
├── requirements.txt                  # Python dependency list
├── static/                           # Publicly accessible static assets
│   ├── app.css                       # Application styling (responsive design, UI tokens, glassmorphism)
│   └── app.js                        # Frontend functional logic, state management, and API bridging
├── templates/                        # Jinja templates 
│   ├── index.html                    # The primary responsive SOC dashboard interface
│   └── artifact_preview.html         # Wrapper template for generated markdown preview frames
└── workbench_data/                   # Local storage for actively cached jobs and workflow artifacts
```

---

## 4. Setup & Installation

### Prerequisites
* Python 3.9+
* Neo4j Desktop or Server (Required only if utilizing the Graph Module)
* Compatible local/remote LLM endpoint (Required only if utilizing the AI Assistant)

### Installation
1. **Clone the repository:**
   ```bash
   git clone <repository-url>
   cd "New project"
   ```
2. **Setup your virtual environment:**
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # On Windows use: .\.venv\Scripts\Activate
   ```
3. **Install exact dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
4. **Cache the embedding models (First time only):**
   Run local model caching for SentenceTransformers to speed up your first execution:
   ```bash
   python -c "from sentence_transformers import SentenceTransformer, CrossEncoder; SentenceTransformer('all-MiniLM-L6-v2'); CrossEncoder('cross-encoder/ms-marco-MiniLM-L-6-v2')"
   ```

### Run Command
```bash
# General application launch
python security_workbench.py

# Launching in Debug mode on specific ports
python security_workbench.py --host 127.0.0.1 --port 5055 --debug
```

---

## 5. Usage Guide

1. **Dashboard Initialization**: Navigate to `http://127.0.0.1:5055` (Ensure your terminal says `Running on http://127.0.0.1:5055`).
2. **Scan Assembly (Stage 1)**: Upload files directly exported from security tools (e.g., Nmap XML, Nessus CSV, etc.). Click **Generate Combined Report**.
3. **Artifact Generation (Stage 2)**: Once successful, trigger the **Dashboard Studio** to generate the presentation-ready HTML asset. You can dynamically view these via the Report Panel at the bottom of the UI.
4. **Graph Build (Stage 3)**: Verify your local Neo4j Server credentials in the bottom-right connection accordion, map the main target IP block, and click **Create Neo4j Graph**.
5. **AI Assistant**: Launch the fixed **AI Assistant FAB** in the bottom-right corner. Configure your endpoint API details entirely from the side panel inside the overlay popup and click **Initialize RAG**.

---

## 6. Core Features & Modules

* **Job Management Tracker**
  Handles localized UUID job tracking utilizing `werkzeug`. Persists states across workflow stages to ensure scan items are accurately logged in `/workbench_data/` and readily retrieved locally seamlessly without traditional relational databases.
* **Scan Ingestion Module (`scan_report.py`)**
  Intelligently deciphers raw scanner data using internal regex patterns and mapping algorithms to format the data into compliant, unified markdown.
* **Semantic Analysis Engine (`a_rag.py`)**
  Chunks the produced unified incident markdown and embeds it into dual indices alongside BM25. Uses a dual-encoder ranking schema with custom Semantic Thresholding to fetch the most accurate report contexts for the connected LLM.
* **Attack Path Generator (`neo4j_attack_path_automation.py`)**
  Interprets CVE and network vulnerabilities parsed from the markdown reports to auto-generate logical Cypher relationship maps connecting assets to known exploits automatically.

---

## 7. API Documentation

The UI framework relies entirely on RESTful endpoints defined in `security_workbench.py`.

* **`GET /api/jobs/<job_id>`**: Retrieves the serialized state of an existing workflow job tracking parameters.
* **`POST /api/jobs/scan`**: Accepts `multipart/form-data` uploads containing root-level scanner outputs. Returns the structured `job_id` JSON payload.
* **`POST /api/jobs/dashboard`**: Generates `/artifacts/dashboard_html` from existing parsed dependencies inside the `job_id` tracker.
* **`POST /api/jobs/rag/init`**: Configures the embedding dimensions and synchronizes the LLM connection metrics.
* **`POST /api/jobs/rag/chat`**: Bridges the end-user messages to the localized semantic search engine to dispatch contextually-fed prompts against the configured LLM endpoint.

---

## 8. ⚠️ Architecture 

### System Design Overview

* **The Web Client** provides the interactive dashboard and utilizes vanilla Javascript (`app.js`) to asynchronously execute `POST` stage deployments. UI states are held via HTML/DOM attributes avoiding deep framework payloads.
* **The REST App Layer** initiates threaded controllers locally storing variables dynamically.
* **File I/O Data Persistence** maps every request implicitly toward `workbench_data/{job_id}/...`. No external Relational DB dependencies are required for core operations.
* **Inference Compute** operates as independent modular pipelines. RAG searches load the cached Markdown into-memory vector-stores per session, prioritizing absolute minimal storage footprints.

---

## 9. Data Flow

1. **Input**: User uploads heterogeneous security scan records.
2. **Processing (Backend Normalization)**: `scan_report.py` sanitizes logic -> Extracts Vulnerabilities -> Writes the normalized `.md` payload to disk.
3. **Branch 1 (Visualization)**: `report_webapp.py` builds the static `.html` dependency serving the frontend report panel.
4. **Branch 2 (Attack Path Mapping)**: `neo4j...py` reads the static `.md` text -> Extracts target IPS -> Pushes direct connection updates to the user's remote DB node container over `bolt://` protocol.
5. **Branch 3 (AI RAG Compute)**: `a_rag.py` splits the raw text -> Generates FAISS indexes -> Compares user queries efficiently -> Sends enriched prompts to generic LLM APIs -> Propagates results continuously via the API layer.
6. **Output**: Live UI DOM injections bridging chat context, status indicators, and Neo4j connection updates onto the analyst's secure workbench UI.

---

## 10. Security Considerations 

* **Authentication/Authorization**: By default, this local toolkit has **NO inherently secured web-facing authorization**. `app.run` must explicitly be run on `127.0.0.1` unless routed behind an enterprise gateway proxy.
* **Data handling**: Processing handles highly critical vulnerability information dynamically pulled directly into disk via `.md` and `.json`. Assure your underlying root filesystem enforces aggressive local RBAC configurations.
* **Known risks**: Passing highly restrictive customer findings directly natively to commercial public LLMs. By default, it is highly recommended to override the LLM endpoints to local compute solutions (i.e. `LocalAI`, `Ollama`, `vLLM`) within the UI.

---

## 11. Configuration

Configuration relies directly on local UI form fields and caching:
* `--port 5055` / `--host 0.0.0.0` passed globally as startup runtime variables.
* UI stores last-known-configurations directly to HTML `localStorage` ensuring analysts retrieve their specific local LLM endpoints quickly and safely.
* Advanced RAG retrieval configuration overrides (Semantic threshold limits `min=0 max=1`) are injected gracefully upon `POST /rag/init`.

---

## 12. Testing

*Not universally defined in this codebase build iteration*.
It is recommended engineers write explicit unit testing targets toward `tests/test_scan_report.py` executing localized regex validity on complex NMAP and generic CVE configurations.
A comprehensive integration test utilizing generic LLM prompt simulations can validate `/api/jobs/rag/chat` stability.

---

## 13. Deployment

* **Environments**: Typically served as a fully local (127.0.0.1) secure executable or securely bound behind restrictive corporate SSO internal proxies.
* **Build Steps**: Use standard Docker containerization `Dockerfile` passing over requirements and specifying `-e FLASK_APP=security_workbench.py` allowing standardized cross-team platform launches internally.

---

## 14. Known Issues / Limitations

* **Session States**: Relying strictly on Javascript `localStorage` and OS file mapping for active states makes simultaneous multi-tab usage slightly convoluted if Jobs actively intersect.
* **LLM Timeouts**: The app API operates asynchronously via Javascript but backend timeout parameters directly onto external LLMs may block processing queues if offline architectures go down mid-conversation.

---

## 15. Future Improvements

* **Caching Upgrades**: Moving Job ID storage out of direct `workbench_data` storage and indexing the reports dynamically into a specialized metadata tracking instance (Postgres/Redis).
* **Docker Compose Configurations**: Expanding a `docker-compose.yml` baseline to universally boot Neo4J, local LLM infrastructure, and this architecture simultaneously as a cohesive ecosystem natively securely offline.

---

## 16. Contributing Guide

All contributions must follow `PEP-8` standards for Python implementation. Be mindful to preserve the separation-of-concerns logic maintaining static DOM manipulators within `app.js` and strict REST JSON objects within Flask deployments.

---

## 17. License

Property of local development implementation – Handle with appropriate authorization mapping configurations standard for vulnerability analysis handling.

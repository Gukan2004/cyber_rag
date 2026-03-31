"""
CyberRAG — Production-Level Cybersecurity RAG Pipeline
=======================================================
Architecture:
  ┌─ INGESTION (one-time) ──────────────────────────────────────────┐
  │  Semantic Chunking → Metadata Extraction → Embedding Cache      │
  │  → FAISS (dense) + BM25 (sparse) indexes                        │
  └─────────────────────────────────────────────────────────────────┘
  ┌─ QUERY (per-turn) ──────────────────────────────────────────────┐
  │  Intent Classifier → [GENERAL] → LLM direct                     │
  │                    → [RAG]     → Metadata Filter                 │
  │                                → Hybrid Retrieve (RRF)           │
  │                                → MMR Diversify                   │
  │                                → Cross-Encoder Rerank            │
  │                                → Context Compression             │
  │                                → Relevance Gate                  │
  │                                → Grounded Prompt → LLM           │
  │                                → Sufficiency Check → [retry]     │
  └─────────────────────────────────────────────────────────────────┘

Intelligent Routing:
  • GENERAL MODE  — greetings, generic cybersecurity concepts,
                    questions with no overlap with the report
  • RAG MODE      — questions about findings, assets, vulnerabilities,
                    or anything the report can answer

Output Format (RAG mode):
  1. Identified Issue   (from report context)
  2. Details            (from report context)
  3. Mitigation         (from general knowledge, clearly labeled)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import sys
import textwrap
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import faiss
import numpy as np
import requests
from rank_bm25 import BM25Okapi
from sentence_transformers import CrossEncoder, SentenceTransformer

# ─────────────────────────────────────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.WARNING,
    format="%(levelname)s  %(message)s",
)
log = logging.getLogger("cyberrag")


# ─────────────────────────────────────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────────────────────────────────────

SECTION_HEADING_RE = re.compile(r"^(#{1,3})\s+(.+?)\s*$", re.MULTILINE)
SEVERITY_RE        = re.compile(r"\b(critical|high|medium|low|informational)\b", re.IGNORECASE)
ASSET_RE           = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?)\b")
STATUS_RE          = re.compile(r"\b(confirmed|likely|needs\s+review|candidate)\b", re.IGNORECASE)
CVE_RE             = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

CACHE_DIR              = Path(".rag_cache")
EMBEDDING_CACHE_FILE   = CACHE_DIR / "embeddings.json"
RESPONSE_CACHE_FILE    = CACHE_DIR / "responses.json"

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0, "": 0}

# Keywords that strongly indicate a RAG question about the loaded report
REPORT_SIGNAL_PATTERNS = re.compile(
    r"\b(vuln|finding|severity|critical|high|medium|low|cve|cvss|exploit|"
    r"injection|xss|sqli|csrf|cors|header|exposed|asset|host|port|scan|report|"
    r"issue|risk|remediat|patch|fix|mitigat|attack|payload|bypass|disclose|"
    r"pentest|nmap|nikto|nuclei|sqlmap|wapiti|zap|dirsearch|whatweb|"
    r"10\.247\.|:3000|:3306|:8080|package\.json|\.git|trace|delete|put method|"
    r"x-frame|csp|cors|referrer|permission|content-type|x-powered)\b",
    re.IGNORECASE,
)

GREETING_PATTERNS = re.compile(
    r"^\s*(hi|hello|hey|good\s+(morning|afternoon|evening)|how\s+are\s+you|"
    r"what('s|\s+is)\s+(up|your\s+name)|thanks|thank\s+you|bye|goodbye|"
    r"help\s*me|what\s+can\s+you\s+do)\s*[!?.]?\s*$",
    re.IGNORECASE,
)

# Anything that is clearly NOT about a security report
OFF_TOPIC_PATTERNS = re.compile(
    # Pure arithmetic / math expressions  e.g. "4544644 + 47847584"
    r"^\s*[\d\s\+\-\*\/\^\(\)\.%,]+\s*$"
    # Calculator-style questions
    r"|what\s+is\s+[\d\s\+\-\*\/\^\(\)\.,%]+\??"
    r"|calculate|compute\s+[\d]|sum\s+of\s+[\d]|[\d]+\s*[\+\-\*\/]\s*[\d]+"
    # Coding / programming (not security scripting)
    r"|\b(write\s+(a\s+)?(python|java|javascript|c\+\+|rust|go|ruby|php|bash|"
    r"shell)\s+(script|code|program|function|class)|"
    r"how\s+to\s+(code|program|implement)\s+(?!.*exploit|.*bypass|.*inject))"
    # General knowledge completely off-topic
    r"|\b(recipe|cooking|weather|sports|movie|song|lyrics|translate|"
    r"capital\s+of|population\s+of|who\s+(is|was)\s+(?!.*ceo|.*founder|.*hacker)|"
    r"what\s+year\s+(was|did)|history\s+of\s+(?!.*cyber|.*hack|.*attack))\b",
    re.IGNORECASE,
)


# ─────────────────────────────────────────────────────────────────────────────
# Data Model
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class Chunk:
    index: int
    title: str
    text: str
    severity: str = ""
    assets: List[str] = field(default_factory=list)
    status: str = ""
    cves: List[str] = field(default_factory=list)
    source_type: str = "narrative"  # narrative | finding | summary


@dataclass
class QueryResult:
    mode: str           # "RAG" | "GENERAL" | "FALLBACK"
    answer: str
    chunks_used: List[Chunk] = field(default_factory=list)
    context_relevance: float = 0.0
    latency_ms: float = 0.0
    cached: bool = False


# ─────────────────────────────────────────────────────────────────────────────
# Intent Classification  (no LLM needed — rule-based is fast and reliable)
# ─────────────────────────────────────────────────────────────────────────────

class IntentClassifier:
    """
    Classify user intent without calling the LLM.
    Returns: "GREETING" | "GENERAL_CYBER" | "REPORT_QUERY"
    """

    GENERAL_CYBER_PATTERNS = re.compile(
        r"\b(what\s+is|explain|define|how\s+does|tell\s+me\s+about|describe|"
        r"difference\s+between|example\s+of|what\s+are)\b.{0,60}"
        r"\b(sql\s*injection|xss|cross.site|csrf|cors|buffer\s+overflow|"
        r"owasp|penetration\s+test|vulnerability|zero.day|ransomware|phishing|"
        r"firewall|encryption|tls|ssl|http|https|authentication|authorization|"
        r"jwt|oauth|session|cookie|header|cve|cvss|nmap|nikto|burp|metasploit|"
        r"port\s+scan|dns|arp|tcp|udp|http\s+method|trace\s+method|put\s+method|"
        r"delete\s+method)\b",
        re.IGNORECASE | re.DOTALL,
    )

    GENERAL_KNOWLEDGE_PATTERNS = re.compile(
        r"^\s*(what\s+is\s+(?!.*finding|.*vuln|.*asset|.*report)|"
        r"how\s+(does|do|can|should)\s+(?!.*fix\s+the|.*remediat|.*patch\s+the)|"
        r"explain\s+(?!.*finding|.*issue\s+#|.*vuln\s+in)|"
        r"tell\s+me\s+(about|how)|"
        r"can\s+you\s+help|"
        r"what\s+are\s+(the\s+)?(best|common|typical|general))\b",
        re.IGNORECASE,
    )

    def classify(self, question: str) -> str:
        q = question.strip()

        # 1. Greeting
        if GREETING_PATTERNS.match(q):
            return "GREETING"

        # 2. Off-topic (math, pure coding, sports, etc.) — answer directly
        if OFF_TOPIC_PATTERNS.search(q):
            return "OFF_TOPIC"

        # 3. Explicit report signal — always goes to RAG
        if REPORT_SIGNAL_PATTERNS.search(q):
            return "REPORT_QUERY"

        # 4. General cybersecurity concept explanation
        if self.GENERAL_CYBER_PATTERNS.search(q):
            return "GENERAL_CYBER"

        # 5. Broad general-knowledge question with no report signals
        if self.GENERAL_KNOWLEDGE_PATTERNS.match(q) and len(q.split()) < 12:
            return "GENERAL_CYBER"

        # 6. Default → attempt RAG; relevance gate will fall back if needed
        return "REPORT_QUERY"


# ─────────────────────────────────────────────────────────────────────────────
# Semantic Chunking
# ─────────────────────────────────────────────────────────────────────────────

def _normalize(text: str) -> str:
    text = text.replace("\ufeff", "").replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _extract_metadata(text: str) -> Tuple[str, List[str], str, List[str]]:
    sev   = (SEVERITY_RE.search(text) or type("", (), {"group": lambda s, n: ""})()).group(1)
    sev   = sev.lower() if sev else ""
    assets = list(set(ASSET_RE.findall(text)))
    status = (STATUS_RE.search(text) or type("", (), {"group": lambda s, n: ""})()).group(1)
    status = status.lower() if status else ""
    cves   = list(set(CVE_RE.findall(text)))
    return sev, assets, status, cves


def _split_sentences(text: str) -> List[str]:
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z\-\d])", text)
    return [p.strip() for p in parts if p.strip()]


def _cosine(a: np.ndarray, b: np.ndarray) -> float:
    return float(np.dot(a, b) / (np.linalg.norm(a) * np.linalg.norm(b) + 1e-9))


def semantic_chunk(
    text: str,
    model: SentenceTransformer,
    threshold: float = 0.45,
    max_chunk_chars: int = 1200,
) -> List[Chunk]:
    cleaned  = _normalize(text)
    raw      = re.split(SECTION_HEADING_RE, cleaned)
    sections: List[Tuple[str, str]] = []

    if raw[0].strip():
        sections.append(("Document Overview", raw[0].strip()))
    i = 1
    while i + 2 < len(raw):
        title = raw[i + 1].strip()
        body  = raw[i + 2].strip()
        if body:
            sections.append((title, body))
        i += 3

    chunks: List[Chunk] = []
    idx = 0

    for sec_title, sec_body in sections:
        sentences = _split_sentences(sec_body)
        if not sentences:
            continue

        src = "finding" if re.match(r"^\d+\.", sec_title.strip()) else (
              "summary" if "summary" in sec_title.lower() else "narrative")

        if len(sentences) < 3:
            body = " ".join(sentences)
            sev, assets, status, cves = _extract_metadata(body)
            chunks.append(Chunk(index=idx, title=sec_title,
                                text=f"{sec_title}\n{body}",
                                severity=sev, assets=assets,
                                status=status, cves=cves, source_type=src))
            idx += 1
            continue

        embs = model.encode(sentences, convert_to_numpy=True, normalize_embeddings=True)
        cur_sents = [sentences[0]]
        cur_emb   = embs[0].copy()

        for j in range(1, len(sentences)):
            sim      = _cosine(cur_emb, embs[j])
            combined = " ".join(cur_sents + [sentences[j]])
            if sim >= threshold and len(combined) <= max_chunk_chars:
                cur_sents.append(sentences[j])
                n = len(cur_sents)
                cur_emb = (cur_emb * (n - 1) + embs[j]) / n
            else:
                body = " ".join(cur_sents)
                sev, assets, status, cves = _extract_metadata(body)
                chunks.append(Chunk(index=idx, title=sec_title,
                                    text=f"{sec_title}\n{body}",
                                    severity=sev, assets=assets,
                                    status=status, cves=cves, source_type=src))
                idx += 1
                cur_sents = [sentences[j]]
                cur_emb   = embs[j].copy()

        body = " ".join(cur_sents)
        sev, assets, status, cves = _extract_metadata(body)
        chunks.append(Chunk(index=idx, title=sec_title,
                            text=f"{sec_title}\n{body}",
                            severity=sev, assets=assets,
                            status=status, cves=cves, source_type=src))
        idx += 1

    return chunks


# ─────────────────────────────────────────────────────────────────────────────
# Embedding Cache
# ─────────────────────────────────────────────────────────────────────────────

def _load_emb_cache() -> Dict[str, List[float]]:
    CACHE_DIR.mkdir(exist_ok=True)
    if EMBEDDING_CACHE_FILE.exists():
        try:
            return json.loads(EMBEDDING_CACHE_FILE.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def _save_emb_cache(cache: Dict) -> None:
    CACHE_DIR.mkdir(exist_ok=True)
    EMBEDDING_CACHE_FILE.write_text(json.dumps(cache), encoding="utf-8")


def embed_cached(
    chunks: Sequence[Chunk],
    model: SentenceTransformer,
    batch_size: int = 32,
) -> np.ndarray:
    cache  = _load_emb_cache()
    texts  = [c.text for c in chunks]
    hashes = [hashlib.md5(t.encode()).hexdigest() for t in texts]
    miss   = [i for i, h in enumerate(hashes) if h not in cache]

    if miss:
        new_embs = model.encode(
            [texts[i] for i in miss],
            batch_size=max(1, min(batch_size, len(miss))),
            show_progress_bar=False,
            convert_to_numpy=True,
            normalize_embeddings=True,
        )
        for i, emb in zip(miss, new_embs):
            cache[hashes[i]] = emb.tolist()
        _save_emb_cache(cache)

    return np.array([cache[h] for h in hashes], dtype=np.float32)


# ─────────────────────────────────────────────────────────────────────────────
# Index Building
# ─────────────────────────────────────────────────────────────────────────────

def build_indexes(
    chunks: Sequence[Chunk],
    model: SentenceTransformer,
    batch_size: int = 32,
):
    if not chunks:
        raise ValueError("No chunks to index.")
    embs = embed_cached(chunks, model, batch_size)
    fi   = faiss.IndexFlatIP(embs.shape[1])
    fi.add(embs)
    tokenized = [re.findall(r"\w+", c.text.lower()) for c in chunks]
    bm25      = BM25Okapi(tokenized)
    return fi, bm25, embs


# ─────────────────────────────────────────────────────────────────────────────
# Metadata Filtering
# ─────────────────────────────────────────────────────────────────────────────

def filter_chunks(
    chunks: List[Chunk],
    severity_filter: Optional[str] = None,
    asset_filter: Optional[str]    = None,
    status_filter: Optional[str]   = None,
) -> List[Chunk]:
    result = chunks
    if severity_filter:
        min_lv = SEVERITY_ORDER.get(severity_filter.lower(), 0)
        result = [c for c in result if SEVERITY_ORDER.get(c.severity, 0) >= min_lv]
    if asset_filter:
        result = [c for c in result if any(asset_filter in a for a in c.assets) or not c.assets]
    if status_filter:
        result = [c for c in result if c.status == status_filter.lower() or not c.status]
    return result if len(result) >= max(3, len(chunks) // 10) else chunks


# ─────────────────────────────────────────────────────────────────────────────
# Hybrid Retrieval  (Dense + Sparse + RRF)
# ─────────────────────────────────────────────────────────────────────────────

def _rrf(rank: int, k: int = 60) -> float:
    return 1.0 / (k + rank)


def hybrid_retrieve(
    query: str,
    model: SentenceTransformer,
    faiss_index,
    bm25: BM25Okapi,
    chunks: List[Chunk],
    top_k: int = 10,
    dense_w: float = 0.6,
    sparse_w: float = 0.4,
) -> List[Tuple[Chunk, float]]:
    if not chunks:
        return []
    k = min(top_k * 3, len(chunks))

    q_emb = model.encode([query], show_progress_bar=False,
                         convert_to_numpy=True, normalize_embeddings=True).astype(np.float32)
    _, idxs = faiss_index.search(q_emb, k)
    dense_ranks = {int(i): r for r, i in enumerate(idxs[0])}

    tokens      = re.findall(r"\w+", query.lower())
    bm25_scores = bm25.get_scores(tokens)
    sparse_order = np.argsort(bm25_scores)[::-1][:k]
    sparse_ranks = {int(i): r for r, i in enumerate(sparse_order)}

    all_idxs = set(dense_ranks) | set(sparse_ranks)
    fused    = {
        i: dense_w * _rrf(dense_ranks.get(i, k + 1)) +
           sparse_w * _rrf(sparse_ranks.get(i, k + 1))
        for i in all_idxs
    }
    top = sorted(fused, key=lambda x: fused[x], reverse=True)[:top_k]
    return [(chunks[i], fused[i]) for i in top if i < len(chunks)]


# ─────────────────────────────────────────────────────────────────────────────
# Relevance Gate  — decides RAG vs FALLBACK after retrieval
# ─────────────────────────────────────────────────────────────────────────────

def relevance_score(
    query: str,
    candidates: List[Tuple[Chunk, float]],
    model: SentenceTransformer,
) -> float:
    """
    Compute max cosine similarity between query and top candidates.
    Below threshold → context is not relevant → fall back to GENERAL.
    """
    if not candidates:
        return 0.0
    q_emb  = model.encode([query], convert_to_numpy=True, normalize_embeddings=True)[0]
    c_embs = model.encode([c.text for c, _ in candidates[:3]],
                          convert_to_numpy=True, normalize_embeddings=True)
    return float(np.max(c_embs @ q_emb))


# ─────────────────────────────────────────────────────────────────────────────
# MMR
# ─────────────────────────────────────────────────────────────────────────────

def mmr(
    q_emb: np.ndarray,
    candidates: List[Tuple[Chunk, float]],
    all_embs: np.ndarray,
    top_k: int = 5,
    lam: float = 0.6,
) -> List[Tuple[Chunk, float]]:
    if not candidates:
        return []
    idxs  = [c.index for c, _ in candidates]
    cembs = all_embs[idxs]
    rels  = (cembs @ q_emb).flatten()
    selected, remaining = [], list(range(len(candidates)))

    while len(selected) < min(top_k, len(candidates)):
        if not selected:
            best = int(np.argmax(rels))
        else:
            sel_embs = cembs[selected]
            scores   = [lam * rels[i] - (1 - lam) * float(np.max(cembs[i] @ sel_embs.T))
                        for i in remaining]
            best = remaining[int(np.argmax(scores))]
        selected.append(best)
        remaining.remove(best)

    return [(candidates[i][0], candidates[i][1]) for i in selected]


# ─────────────────────────────────────────────────────────────────────────────
# Cross-Encoder Rerank
# ─────────────────────────────────────────────────────────────────────────────

def rerank(
    query: str,
    candidates: List[Tuple[Chunk, float]],
    cross_encoder: CrossEncoder,
) -> List[Tuple[Chunk, float]]:
    if not candidates:
        return []
    scores = cross_encoder.predict([(query, c.text) for c, _ in candidates])
    return sorted(zip([c for c, _ in candidates], scores),
                  key=lambda x: x[1], reverse=True)


# ─────────────────────────────────────────────────────────────────────────────
# Context Compression
# ─────────────────────────────────────────────────────────────────────────────

def compress_context(
    query: str,
    chunks: List[Tuple[Chunk, float]],
    model: SentenceTransformer,
    keep_ratio: float = 0.65,
) -> str:
    q_emb = model.encode([query], convert_to_numpy=True, normalize_embeddings=True)[0]
    blocks = []
    for rank, (chunk, score) in enumerate(chunks, 1):
        sents = _split_sentences(chunk.text)
        if len(sents) <= 2:
            blocks.append(
                f"[Chunk {rank} | {chunk.title} | score={score:.3f} | "
                f"severity={chunk.severity or 'n/a'} | status={chunk.status or 'n/a'}]\n"
                f"{chunk.text}"
            )
            continue
        s_embs = model.encode(sents, convert_to_numpy=True, normalize_embeddings=True)
        sims   = s_embs @ q_emb
        n_keep = max(2, int(len(sents) * keep_ratio))
        kept   = [sents[i] for i in sorted(np.argsort(sims)[::-1][:n_keep])]
        blocks.append(
            f"[Chunk {rank} | {chunk.title} | score={score:.3f} | "
            f"severity={chunk.severity or 'n/a'} | status={chunk.status or 'n/a'}]\n"
            + " ".join(kept)
        )
    return "\n\n".join(blocks)


# ─────────────────────────────────────────────────────────────────────────────
# LLM Interface
# ─────────────────────────────────────────────────────────────────────────────

def _call_llm(
    messages: List[Dict],
    endpoint: str,
    model_name: str,
    temperature: float = 0.2,
    timeout: int = 120,
    retries: int = 2,
) -> str:
    payload = {"model": model_name, "messages": messages, "temperature": temperature}
    last_exc: Exception = RuntimeError("No attempt made")

    for attempt in range(1, retries + 2):
        try:
            resp = requests.post(
                endpoint,
                json=payload,
                headers={"Content-Type": "application/json"},
                timeout=timeout,
            )
            resp.raise_for_status()
            data    = resp.json()
            choices = data.get("choices", [])
            if not choices:
                raise ValueError(f"Empty choices in LLM response: {data}")
            content = choices[0].get("message", {}).get("content", "")
            if isinstance(content, list):
                content = "".join(p.get("text", "") for p in content
                                  if isinstance(p, dict) and p.get("type") == "text")
            return content.strip()
        except requests.exceptions.RequestException as exc:
            last_exc = exc
            if attempt <= retries:
                time.sleep(1.5 * attempt)
            continue

    raise last_exc


# ─────────────────────────────────────────────────────────────────────────────
# System Prompts
# ─────────────────────────────────────────────────────────────────────────────

# ── RAG MODE ──────────────────────────────────────────────────────────────────
RAG_SYSTEM = """You are a cybersecurity assistant integrated with a RAG system analyzing a vulnerability scan report.

=== DECISION RULE ===
The context below was retrieved from the report. Use it as the PRIMARY source of truth.
Do NOT invent, assume, or hallucinate any vulnerabilities, CVEs, assets, or findings not present in the context.

=== RAG MODE RULES ===
• Extract vulnerabilities, findings, severity, and technical details ONLY from the context.
• If a detail (e.g. CVE number, exact payload) is not in the context, say so explicitly.
• Base ALL conclusions strictly on retrieved content.

=== MITIGATION RULE ===
• You MAY use your general cybersecurity knowledge to suggest mitigation/best practices.
• ALWAYS clearly distinguish:
    [From Report]       — facts pulled from the retrieved context
    [General Knowledge] — your own cybersecurity expertise

=== REQUIRED OUTPUT FORMAT ===
Structure every answer as:

**1. Identified Issue** *(from report)*
   — What was found, on which asset, with what severity and confidence.

**2. Details** *(from report)*
   — Technical specifics: parameters, tools that found it, evidence, status.

**3. Mitigation / Recommendation** *(general knowledge)*
   — Concrete remediation steps, best practices, references.

=== FALLBACK ===
If the context does not contain enough information to answer:
• State briefly what is missing.
• Then provide a helpful general cybersecurity answer.

=== ABSOLUTE RULES ===
• Never hallucinate vulnerabilities or CVEs.
• Never ignore relevant context.
• Never merge [From Report] facts with [General Knowledge] without labeling.
• Always prioritize correctness and clarity."""

# ── GENERAL MODE ──────────────────────────────────────────────────────────────
GENERAL_SYSTEM = """You are a helpful cybersecurity assistant.
The user's question is a general query not specific to any scan report.
Answer naturally, helpfully, and accurately using your cybersecurity knowledge.
Be concise, technically precise, and friendly."""

# ── GREETING ─────────────────────────────────────────────────────────────────
GREETING_SYSTEM = """You are CyberRAG, a cybersecurity assistant that can answer questions
about vulnerability scan reports and general cybersecurity topics.
Respond to greetings warmly and briefly describe what you can help with."""

# ── OFF-TOPIC ─────────────────────────────────────────────────────────────────
OFF_TOPIC_SYSTEM = """You are a helpful general-purpose assistant.
The user's question is not related to cybersecurity or any scan report.
Answer it directly, helpfully, and accurately using your knowledge.
For math, calculate and show the result clearly.
For coding questions, provide working code with a brief explanation.
Keep responses concise and correct."""

# ── SUFFICIENCY CHECK ─────────────────────────────────────────────────────────
SUFFICIENCY_SYSTEM = (
    "You are a judge evaluating an answer. "
    "Reply with exactly one word: SUFFICIENT or INSUFFICIENT. "
    "SUFFICIENT = the answer directly addresses the question with specific details. "
    "INSUFFICIENT = the answer is vague, says 'I don't know', or misses the main point."
)


def build_rag_messages(context: str, question: str) -> List[Dict]:
    return [
        {"role": "system", "content": RAG_SYSTEM},
        {"role": "user", "content": (
            f"## Retrieved Report Context\n\n{context}\n\n"
            f"## User Question\n\n{question}"
        )},
    ]


def build_general_messages(question: str, system: str = GENERAL_SYSTEM) -> List[Dict]:
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": question},
    ]


# ─────────────────────────────────────────────────────────────────────────────
# Response Cache
# ─────────────────────────────────────────────────────────────────────────────

def _load_resp_cache() -> Dict[str, str]:
    CACHE_DIR.mkdir(exist_ok=True)
    if RESPONSE_CACHE_FILE.exists():
        try:
            return json.loads(RESPONSE_CACHE_FILE.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def _save_resp_cache(cache: Dict) -> None:
    CACHE_DIR.mkdir(exist_ok=True)
    RESPONSE_CACHE_FILE.write_text(json.dumps(cache, indent=2), encoding="utf-8")


def _resp_key(question: str, context: str) -> str:
    return hashlib.md5(f"{question}||{context}".encode()).hexdigest()


# ─────────────────────────────────────────────────────────────────────────────
# Sufficiency Check
# ─────────────────────────────────────────────────────────────────────────────

def is_sufficient(question: str, answer: str, endpoint: str, model_name: str) -> bool:
    try:
        verdict = _call_llm(
            [{"role": "system", "content": SUFFICIENCY_SYSTEM},
             {"role": "user", "content": f"Question: {question}\nAnswer: {answer}"}],
            endpoint=endpoint, model_name=model_name, temperature=0.0,
        )
        return "SUFFICIENT" in verdict.upper()
    except Exception:
        return True


# ─────────────────────────────────────────────────────────────────────────────
# Core Engine
# ─────────────────────────────────────────────────────────────────────────────

class CyberRAGEngine:
    """
    Production RAG engine with intelligent mode routing.
    Instantiate once; call .query() for each user question.
    """

    def __init__(
        self,
        chunks: List[Chunk],
        faiss_index,
        bm25: BM25Okapi,
        chunk_embeddings: np.ndarray,
        embed_model: SentenceTransformer,
        cross_encoder: CrossEncoder,
        llm_endpoint: str,
        llm_model: str,
        top_k: int = 5,
        dense_weight: float = 0.6,
        mmr_lambda: float = 0.6,
        relevance_threshold: float = 0.30,
        max_iterations: int = 2,
        metadata_filters: Optional[Dict] = None,
    ):
        self.chunks              = chunks
        self.faiss_index         = faiss_index
        self.bm25                = bm25
        self.chunk_embeddings    = chunk_embeddings
        self.embed_model         = embed_model
        self.cross_encoder       = cross_encoder
        self.llm_endpoint        = llm_endpoint
        self.llm_model           = llm_model
        self.top_k               = top_k
        self.dense_weight        = dense_weight
        self.mmr_lambda          = mmr_lambda
        self.relevance_threshold = relevance_threshold
        self.max_iterations      = max_iterations
        self.metadata_filters    = metadata_filters or {}
        self.classifier          = IntentClassifier()
        self._resp_cache         = _load_resp_cache()

    # ── Public API ────────────────────────────────────────────────────────────

    def query(self, question: str) -> QueryResult:
        t0     = time.time()
        intent = self.classifier.classify(question)
        log.debug("Intent: %s | Question: %s", intent, question[:80])

        if intent == "GREETING":
            return self._general_answer(question, GREETING_SYSTEM, t0, mode="GENERAL")

        if intent == "OFF_TOPIC":
            return self._general_answer(question, OFF_TOPIC_SYSTEM, t0, mode="GENERAL")

        if intent == "GENERAL_CYBER":
            return self._general_answer(question, GENERAL_SYSTEM, t0, mode="GENERAL")

        # REPORT_QUERY — attempt RAG, fall back to GENERAL if context is irrelevant
        return self._rag_answer(question, t0)

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _general_answer(
        self, question: str, system: str, t0: float, mode: str = "GENERAL"
    ) -> QueryResult:
        key = _resp_key(question, "GENERAL")
        if key in self._resp_cache:
            return QueryResult(mode=mode, answer=self._resp_cache[key],
                               cached=True, latency_ms=(time.time()-t0)*1000)
        answer = _call_llm(build_general_messages(question, system),
                           endpoint=self.llm_endpoint, model_name=self.llm_model)
        self._resp_cache[key] = answer
        _save_resp_cache(self._resp_cache)
        return QueryResult(mode=mode, answer=answer,
                           latency_ms=(time.time()-t0)*1000)

    def _rag_answer(self, question: str, t0: float) -> QueryResult:
        active_chunks = filter_chunks(self.chunks, **self.metadata_filters)
        final_answer  = ""
        final_context = ""
        final_chunks: List[Chunk] = []
        final_rel     = 0.0

        for iteration in range(1, self.max_iterations + 1):
            pool = active_chunks if iteration == 1 else self.chunks

            # Hybrid retrieval
            candidates: Dict[int, Tuple[Chunk, float]] = {}
            hits = hybrid_retrieve(
                question, self.embed_model, self.faiss_index,
                self.bm25, pool,
                top_k=self.top_k * 2,
                dense_w=self.dense_weight,
                sparse_w=1.0 - self.dense_weight,
            )
            for c, s in hits:
                if c.index not in candidates or s > candidates[c.index][1]:
                    candidates[c.index] = (c, s)

            cand_list = list(candidates.values())

            # Relevance gate — if top results are unrelated, go to GENERAL
            rel = relevance_score(question, cand_list, self.embed_model)
            final_rel = rel
            if rel < self.relevance_threshold and iteration == self.max_iterations:
                log.debug("Relevance %.3f < threshold %.3f → FALLBACK",
                          rel, self.relevance_threshold)
                result = self._general_answer(question, GENERAL_SYSTEM, t0, mode="FALLBACK")
                result.context_relevance = rel
                return result

            # MMR → rerank
            q_emb     = self.embed_model.encode(
                [question], convert_to_numpy=True, normalize_embeddings=True
            ).astype(np.float32)[0]
            diversified = mmr(q_emb, cand_list, self.chunk_embeddings,
                              top_k=self.top_k + 3, lam=self.mmr_lambda)
            reranked    = rerank(question, diversified, self.cross_encoder)[:self.top_k]

            final_chunks = [c for c, _ in reranked]
            context      = compress_context(question, reranked, self.embed_model)
            final_context = context

            # Response cache
            key = _resp_key(question, context)
            if key in self._resp_cache:
                return QueryResult(
                    mode="RAG", answer=self._resp_cache[key],
                    chunks_used=final_chunks, context_relevance=rel,
                    cached=True, latency_ms=(time.time()-t0)*1000,
                )

            # Generate answer
            messages = build_rag_messages(context, question)
            answer   = _call_llm(messages, endpoint=self.llm_endpoint,
                                 model_name=self.llm_model)
            final_answer = answer

            if is_sufficient(question, answer, self.llm_endpoint, self.llm_model):
                break

        # Cache and return
        key = _resp_key(question, final_context)
        self._resp_cache[key] = final_answer
        _save_resp_cache(self._resp_cache)

        return QueryResult(
            mode="RAG", answer=final_answer,
            chunks_used=final_chunks, context_relevance=final_rel,
            latency_ms=(time.time()-t0)*1000,
        )


# ─────────────────────────────────────────────────────────────────────────────
# Model Loading
# ─────────────────────────────────────────────────────────────────────────────

def load_embed_model(name: str) -> SentenceTransformer:
    try:
        return SentenceTransformer(name, device="cpu", local_files_only=True)
    except (TypeError, OSError):
        try:
            return SentenceTransformer(name, device="cpu")
        except Exception as exc:
            raise RuntimeError(
                f"Embedding model '{name}' could not be loaded. "
                "Run: python -c \"from sentence_transformers import SentenceTransformer; "
                f"SentenceTransformer('{name}')\" to download it first."
            ) from exc


def load_cross_encoder(name: str) -> CrossEncoder:
    try:
        return CrossEncoder(name, device="cpu")
    except Exception as exc:
        raise RuntimeError(
            f"Cross-encoder '{name}' could not be loaded. "
            "Run: python -c \"from sentence_transformers import CrossEncoder; "
            f"CrossEncoder('{name}')\" to download it first."
        ) from exc


# ─────────────────────────────────────────────────────────────────────────────
# CLI Display Helpers
# ─────────────────────────────────────────────────────────────────────────────

_BOLD  = "\033[1m"
_CYAN  = "\033[96m"
_GREEN = "\033[92m"
_AMBER = "\033[93m"
_RESET = "\033[0m"
_DIM   = "\033[2m"
_RED   = "\033[91m"

def _mode_badge(mode: str) -> str:
    if mode == "RAG":     return f"{_GREEN}[RAG]{_RESET}"
    if mode == "GENERAL": return f"{_CYAN}[GENERAL]{_RESET}"
    return f"{_AMBER}[FALLBACK]{_RESET}"

def _print_banner() -> None:
    print(f"""
{_BOLD}{_CYAN}╔══════════════════════════════════════════════╗
║          CyberRAG — Security Assistant        ║
╚══════════════════════════════════════════════╝{_RESET}
{_DIM}Modes: RAG (report context) · GENERAL (open knowledge) · FALLBACK (context gap){_RESET}
Type {_BOLD}exit{_RESET} to quit · {_BOLD}--help{_RESET} flags below
""")

def _wrap(text: str, width: int = 88) -> str:
    lines = text.split("\n")
    out   = []
    for line in lines:
        if len(line) <= width:
            out.append(line)
        else:
            out.extend(textwrap.wrap(line, width=width, subsequent_indent="  "))
    return "\n".join(out)


# ─────────────────────────────────────────────────────────────────────────────
# CLI Entry Point
# ─────────────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="CyberRAG — Production cybersecurity RAG pipeline.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("file_path",
                        help="Path to the markdown vulnerability scan report.")
    parser.add_argument("--llm-model",    default="mistral-7b-instruct-v0.3",
                        help="Model ID served by LM Studio.")
    parser.add_argument("--llm-endpoint", default="http://localhost:1234/v1/chat/completions",
                        help="LM Studio OpenAI-compatible endpoint.")
    parser.add_argument("--embedding-model", default="all-MiniLM-L6-v2",
                        help="Sentence-transformer bi-encoder model.")
    parser.add_argument("--cross-encoder",
                        default="cross-encoder/ms-marco-MiniLM-L-6-v2",
                        help="Cross-encoder reranker model.")
    parser.add_argument("--top-k",         type=int,   default=5,
                        help="Chunks passed to LLM after reranking.")
    parser.add_argument("--batch-size",    type=int,   default=32)
    parser.add_argument("--sem-threshold", type=float, default=0.45,
                        help="Cosine threshold for semantic chunking.")
    parser.add_argument("--mmr-lambda",    type=float, default=0.6,
                        help="MMR lambda (1.0=relevance, 0.0=diversity).")
    parser.add_argument("--dense-weight",  type=float, default=0.6,
                        help="Weight of dense scores in RRF fusion.")
    parser.add_argument("--rel-threshold", type=float, default=0.30,
                        help="Min cosine relevance to use RAG context.")
    parser.add_argument("--no-iterative",  action="store_true",
                        help="Disable iterative retrieval (1 pass only).")
    parser.add_argument("--show-context",  action="store_true",
                        help="Print compressed context before each answer.")
    parser.add_argument("--show-meta",     action="store_true",
                        help="Print mode, relevance score, latency, cached flag.")
    parser.add_argument("--verbose",       action="store_true",
                        help="Enable debug logging.")
    # Metadata filters
    parser.add_argument("--filter-severity",
                        help="Minimum severity: critical|high|medium|low")
    parser.add_argument("--filter-asset",
                        help="Filter to a specific asset IP:port")
    parser.add_argument("--filter-status",
                        help="Filter by status: confirmed|likely|needs review")
    args = parser.parse_args()

    if args.verbose:
        log.setLevel(logging.DEBUG)

    # ── Load report ──────────────────────────────────────────────────────────
    try:
        report_text = Path(args.file_path).read_text(encoding="utf-8")
    except FileNotFoundError:
        print(f"{_RED}Error: Report file not found: {args.file_path}{_RESET}", file=sys.stderr)
        sys.exit(1)

    # ── Load models ───────────────────────────────────────────────────────────
    print(f"Loading embedding model  : {args.embedding_model}")
    try:
        embed_model = load_embed_model(args.embedding_model)
    except RuntimeError as exc:
        print(f"{_RED}{exc}{_RESET}", file=sys.stderr)
        sys.exit(1)

    print(f"Loading cross-encoder    : {args.cross_encoder}")
    try:
        cross_encoder = load_cross_encoder(args.cross_encoder)
    except RuntimeError as exc:
        print(f"{_RED}{exc}{_RESET}", file=sys.stderr)
        sys.exit(1)

    # ── Build indexes ─────────────────────────────────────────────────────────
    print("Semantic chunking...")
    chunks = semantic_chunk(report_text, embed_model, threshold=args.sem_threshold)
    print(f"  → {len(chunks)} semantic chunks")

    print("Building FAISS + BM25 indexes...")
    faiss_index, bm25, chunk_embeddings = build_indexes(
        chunks, embed_model, batch_size=args.batch_size
    )
    print("  → Indexes ready\n")

    # ── Init engine ───────────────────────────────────────────────────────────
    engine = CyberRAGEngine(
        chunks=chunks,
        faiss_index=faiss_index,
        bm25=bm25,
        chunk_embeddings=chunk_embeddings,
        embed_model=embed_model,
        cross_encoder=cross_encoder,
        llm_endpoint=args.llm_endpoint,
        llm_model=args.llm_model,
        top_k=args.top_k,
        dense_weight=args.dense_weight,
        mmr_lambda=args.mmr_lambda,
        relevance_threshold=args.rel_threshold,
        max_iterations=1 if args.no_iterative else 2,
        metadata_filters={
            "severity_filter": args.filter_severity,
            "asset_filter":    args.filter_asset,
            "status_filter":   args.filter_status,
        },
    )

    _print_banner()

    if args.filter_severity or args.filter_asset or args.filter_status:
        print(f"{_DIM}Active filters — "
              f"severity≥{args.filter_severity or 'any'}  "
              f"asset={args.filter_asset or 'any'}  "
              f"status={args.filter_status or 'any'}{_RESET}\n")

    # ── REPL ──────────────────────────────────────────────────────────────────
    while True:
        try:
            question = input(f"{_BOLD}You>{_RESET} ").strip()
        except (EOFError, KeyboardInterrupt):
            print(f"\n{_DIM}Goodbye.{_RESET}")
            break
        if not question:
            continue
        if question.lower() in {"exit", "quit", "q"}:
            print(f"{_DIM}Goodbye.{_RESET}")
            break

        try:
            result = engine.query(question)
        except requests.exceptions.RequestException as exc:
            print(f"\n{_RED}[LLM Error] {exc}{_RESET}\n", file=sys.stderr)
            print("Make sure LM Studio is running and the model is loaded.\n")
            continue
        except Exception as exc:
            print(f"\n{_RED}[Unexpected Error] {exc}{_RESET}\n", file=sys.stderr)
            log.exception("Unexpected error during query")
            continue

        # ── Print result ──────────────────────────────────────────────────────
        print()

        if args.show_meta:
            cached_str = f"{_DIM}(cached){_RESET}" if result.cached else ""
            print(
                f"{_mode_badge(result.mode)}  "
                f"relevance={result.context_relevance:.2f}  "
                f"latency={result.latency_ms:.0f}ms  {cached_str}"
            )

        if args.show_context and result.chunks_used:
            print(f"{_DIM}── Compressed Context {'─'*50}{_RESET}")
            for i, chunk in enumerate(result.chunks_used, 1):
                print(f"{_DIM}  [{i}] {chunk.title} | "
                      f"sev={chunk.severity or 'n/a'} | "
                      f"status={chunk.status or 'n/a'}{_RESET}")
            print(f"{_DIM}{'─'*68}{_RESET}")

        mode_label = f"{_mode_badge(result.mode)} "
        print(f"{mode_label}{_BOLD}Answer{_RESET}")
        print(f"{'─'*68}")
        print(_wrap(result.answer))
        print(f"{'─'*68}\n")


if __name__ == "__main__":
    main()

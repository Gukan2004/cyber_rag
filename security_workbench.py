from __future__ import annotations

import argparse
import importlib
import json
import shutil
import sys
import threading
import traceback
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, abort, jsonify, render_template, request, send_file, url_for
from markdown import markdown as render_markdown
from werkzeug.utils import secure_filename


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "workbench_data"
JOBS_DIR = DATA_DIR / "jobs"
DEFAULT_MARKDOWN_NAME = "combined_scan_report.md"
DEFAULT_DASHBOARD_NAME = "combined_scan_report_dashboard.html"
NEO4J_BROWSER_URL = "http://localhost:7474/"

DEFAULTS = {
    "llm_model": "qwen2.5-14b-instruct-uncensored",
    "llm_endpoint": "http://localhost:1234/v1/chat/completions",
    "embedding_model": "all-MiniLM-L6-v2",
    "cross_encoder": "cross-encoder/ms-marco-MiniLM-L-6-v2",
    "top_k": 5,
    "batch_size": 32,
    "sem_threshold": 0.45,
    "mmr_lambda": 0.6,
    "dense_weight": 0.6,
    "rel_threshold": 0.30,
    "neo4j_uri": "bolt://localhost:7687",
    "neo4j_username": "neo4j",
    "neo4j_password": "12345678",
}

if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

DATA_DIR.mkdir(parents=True, exist_ok=True)
JOBS_DIR.mkdir(parents=True, exist_ok=True)

MODULE_CACHE: dict[str, Any] = {}
RAG_ENGINE_CACHE: dict[str, dict[str, Any]] = {}
RAG_CACHE_LOCK = threading.Lock()
RAG_JOB_LOCKS: dict[str, threading.Lock] = {}
RAG_JOB_LOCKS_LOCK = threading.Lock()

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024
app.config["JSON_SORT_KEYS"] = False


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def import_local_module(name: str) -> Any:
    cached = MODULE_CACHE.get(name)
    if cached is not None:
        return cached
    module = importlib.import_module(name)
    MODULE_CACHE[name] = module
    return module


def job_dir(job_id: str) -> Path:
    return JOBS_DIR / job_id


def job_meta_path(job_id: str) -> Path:
    return job_dir(job_id) / "job.json"


def new_job_record(job_id: str | None = None) -> dict[str, Any]:
    identifier = job_id or uuid.uuid4().hex[:12]
    timestamp = utc_now_iso()
    return {
        "job_id": identifier,
        "created_at": timestamp,
        "updated_at": timestamp,
        "source": {
            "type": "",
            "display_name": "",
            "input_dir": "",
            "output_dir": "",
        },
        "artifacts": {
            "combined_report": "",
            "dashboard_html": "",
        },
        "summary": {
            "assets": [],
            "total_findings": 0,
            "severity_counts": {},
        },
        "graph": {
            "status": "idle",
            "host_ip": "",
            "browser_url": NEO4J_BROWSER_URL,
            "paths": [],
            "settings": {},
            "error": "",
            "updated_at": "",
        },
        "rag": {
            "status": "idle",
            "config": {},
            "messages": [],
            "engine_key": "",
            "chunk_count": 0,
            "error": "",
            "updated_at": "",
        },
        "activity": [],
    }


def append_activity(job: dict[str, Any], stage: str, message: str, level: str = "info") -> None:
    job["activity"].append(
        {
            "stage": stage,
            "level": level,
            "message": message,
            "timestamp": utc_now_iso(),
        }
    )
    job["activity"] = job["activity"][-80:]
    job["updated_at"] = utc_now_iso()


def save_job(job: dict[str, Any]) -> None:
    target_dir = job_dir(job["job_id"])
    target_dir.mkdir(parents=True, exist_ok=True)
    job["updated_at"] = utc_now_iso()
    job_meta_path(job["job_id"]).write_text(json.dumps(job, indent=2), encoding="utf-8")


def load_job(job_id: str) -> dict[str, Any]:
    path = job_meta_path(job_id)
    if not path.exists():
        raise FileNotFoundError(f"Job not found: {job_id}")
    return json.loads(path.read_text(encoding="utf-8"))


def load_or_create_job(job_id: str | None = None) -> dict[str, Any]:
    if job_id:
        try:
            return load_job(job_id)
        except FileNotFoundError:
            pass
    job = new_job_record(job_id)
    save_job(job)
    return job


def rag_job_lock(job_id: str) -> threading.Lock:
    with RAG_JOB_LOCKS_LOCK:
        return RAG_JOB_LOCKS.setdefault(job_id, threading.Lock())


def clear_workbench_jobs() -> None:
    JOBS_DIR.mkdir(parents=True, exist_ok=True)
    for child in JOBS_DIR.iterdir():
        if child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink()

    with RAG_CACHE_LOCK:
        RAG_ENGINE_CACHE.clear()

    with RAG_JOB_LOCKS_LOCK:
        RAG_JOB_LOCKS.clear()


def safe_path_text(path_value: str | Path) -> str:
    return str(Path(path_value).expanduser())


def resolve_existing_input_dir(folder_path: str) -> Path:
    path = Path(folder_path.strip()).expanduser()
    if not path.exists():
        raise ValueError(f"Input folder does not exist: {path}")
    if not path.is_dir():
        raise ValueError(f"Input path is not a folder: {path}")
    return path


def save_uploaded_reports(job: dict[str, Any], uploaded_files: list[Any]) -> Path:
    input_dir = job_dir(job["job_id"]) / "uploaded_reports"
    input_dir.mkdir(parents=True, exist_ok=True)

    for existing in input_dir.iterdir():
        if existing.is_file():
            existing.unlink()

    saved_count = 0
    for uploaded in uploaded_files:
        if not uploaded or not uploaded.filename:
            continue
        file_name = secure_filename(Path(uploaded.filename).name)
        if not file_name:
            continue
        uploaded.save(input_dir / file_name)
        saved_count += 1

    if not saved_count:
        raise ValueError("No files were uploaded. Select the scan report folder or upload its files first.")

    append_activity(job, "scan", f"Saved {saved_count} uploaded report files into the local workspace.")
    return input_dir


def configure_job_source(
    job: dict[str, Any],
    folder_path: str | None = None,
    uploaded_files: list[Any] | None = None,
) -> dict[str, Any]:
    uploaded_files = uploaded_files or []

    if folder_path and folder_path.strip():
        input_dir = resolve_existing_input_dir(folder_path)
        job["source"] = {
            "type": "path",
            "display_name": safe_path_text(input_dir),
            "input_dir": safe_path_text(input_dir),
            "output_dir": safe_path_text(input_dir),
        }
        append_activity(job, "scan", f"Using existing scan folder {input_dir}.")
        reset_downstream_state(job)
        save_job(job)
        return job

    if uploaded_files:
        input_dir = save_uploaded_reports(job, uploaded_files)
        job["source"] = {
            "type": "upload",
            "display_name": f"Uploaded report bundle ({len(uploaded_files)} files)",
            "input_dir": safe_path_text(input_dir),
            "output_dir": safe_path_text(input_dir),
        }
        reset_downstream_state(job)
        save_job(job)
        return job

    if job["source"]["input_dir"]:
        return job

    raise ValueError("Provide a scan folder path or upload the report files from that folder.")


def reset_downstream_state(job: dict[str, Any]) -> None:
    job["artifacts"] = {"combined_report": "", "dashboard_html": ""}
    job["summary"] = {"assets": [], "total_findings": 0, "severity_counts": {}}
    job["graph"] = {
        "status": "idle",
        "host_ip": "",
        "browser_url": NEO4J_BROWSER_URL,
        "paths": [],
        "settings": {},
        "error": "",
        "updated_at": "",
    }
    job["rag"] = {
        "status": "idle",
        "config": {},
        "messages": [],
        "engine_key": "",
        "chunk_count": 0,
        "error": "",
        "updated_at": "",
    }


def get_output_dir(job: dict[str, Any]) -> Path:
    output_dir = Path(job["source"]["output_dir"]).expanduser()
    output_dir.mkdir(parents=True, exist_ok=True)
    return output_dir


def markdown_to_html(markdown_text: str) -> str:
    return render_markdown(
        markdown_text,
        extensions=["tables", "fenced_code", "sane_lists"],
        output_format="html5",
    )


def artifact_payload(job: dict[str, Any], artifact_key: str, label: str) -> dict[str, Any]:
    path_text = job["artifacts"].get(artifact_key, "")
    if not path_text:
        return {"key": artifact_key, "label": label, "path": "", "url": "", "download_url": "", "exists": False}

    path = Path(path_text)
    exists = path.exists()
    return {
        "key": artifact_key,
        "label": label,
        "path": safe_path_text(path),
        "url": url_for("preview_artifact", job_id=job["job_id"], artifact_key=artifact_key) if exists else "",
        "download_url": (
            url_for("get_artifact", job_id=job["job_id"], artifact_key=artifact_key, download=1) if exists else ""
        ),
        "exists": exists,
        "size_bytes": path.stat().st_size if exists else 0,
    }


def serialize_job(job: dict[str, Any]) -> dict[str, Any]:
    combined_report_path = job["artifacts"].get("combined_report", "")
    markdown_raw = ""
    markdown_html = ""

    if combined_report_path:
        path = Path(combined_report_path)
        if path.exists():
            markdown_raw = path.read_text(encoding="utf-8", errors="ignore")
            markdown_html = markdown_to_html(markdown_raw)

    return {
        "job_id": job["job_id"],
        "created_at": job["created_at"],
        "updated_at": job["updated_at"],
        "source": job["source"],
        "summary": job["summary"],
        "artifacts": {
            "combined_report": artifact_payload(job, "combined_report", "Combined Markdown Report"),
            "dashboard_html": artifact_payload(job, "dashboard_html", "HTML Dashboard Report"),
        },
        "markdown_preview": {
            "raw": markdown_raw,
            "html": markdown_html,
        },
        "graph": job["graph"],
        "rag": job["rag"],
        "activity": job["activity"],
    }


def build_summary_from_payload(payload: dict[str, Any]) -> dict[str, Any]:
    summary = payload.get("summary", {})
    return {
        "assets": summary.get("assets", []),
        "total_findings": summary.get("total_findings", 0),
        "severity_counts": summary.get("severity_counts", {}),
        "top_findings": summary.get("top_findings", []),
    }


def run_scan_stage(job: dict[str, Any]) -> dict[str, Any]:
    scan_report = import_local_module("scan_report")
    input_dir = Path(job["source"]["input_dir"]).expanduser()
    output_path = get_output_dir(job) / DEFAULT_MARKDOWN_NAME

    append_activity(job, "scan", f"Combining scan outputs from {input_dir}.")
    result, markdown_text = scan_report.build_report(input_dir)
    output_path.write_text(markdown_text, encoding="utf-8")

    severity_counts: dict[str, int] = {}
    for finding in result.findings:
        severity_counts[finding.risk_label] = severity_counts.get(finding.risk_label, 0) + 1

    job["artifacts"]["combined_report"] = safe_path_text(output_path)
    job["summary"] = {
        "assets": sorted(result.inventory),
        "total_findings": len([finding for finding in result.findings if finding.risk_score >= 1.0]),
        "severity_counts": severity_counts,
        "top_findings": [
            {
                "title": finding.title,
                "asset": finding.asset,
                "risk_label": finding.risk_label,
                "risk_score": finding.risk_score,
            }
            for finding in result.findings[:3]
        ],
    }
    append_activity(job, "scan", f"Combined markdown report written to {output_path}.")
    save_job(job)
    return serialize_job(job)


def run_dashboard_stage(job: dict[str, Any]) -> dict[str, Any]:
    if not job["source"]["input_dir"]:
        raise ValueError("Run the scan aggregation stage first.")

    report_webapp = import_local_module("report_webapp")
    input_dir = Path(job["source"]["input_dir"]).expanduser()
    output_path = get_output_dir(job) / DEFAULT_DASHBOARD_NAME

    append_activity(job, "dashboard", f"Generating HTML dashboard for {input_dir}.")
    payload = report_webapp.build_payload(input_dir)
    html = report_webapp.build_dashboard_html(payload)
    output_path.write_text(html, encoding="utf-8")

    job["artifacts"]["dashboard_html"] = safe_path_text(output_path)
    job["summary"] = build_summary_from_payload(payload)
    append_activity(job, "dashboard", f"HTML dashboard written to {output_path}.")
    save_job(job)
    return serialize_job(job)


def normalize_float(value: str | None, fallback: float) -> float:
    try:
        return float(value) if value not in {None, ""} else fallback
    except ValueError:
        return fallback


def normalize_int(value: str | None, fallback: int) -> int:
    try:
        return int(value) if value not in {None, ""} else fallback
    except ValueError:
        return fallback


def collect_rag_config(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "llm_model": raw.get("llm_model") or DEFAULTS["llm_model"],
        "llm_endpoint": raw.get("llm_endpoint") or DEFAULTS["llm_endpoint"],
        "embedding_model": raw.get("embedding_model") or DEFAULTS["embedding_model"],
        "cross_encoder": raw.get("cross_encoder") or DEFAULTS["cross_encoder"],
        "top_k": normalize_int(raw.get("top_k"), DEFAULTS["top_k"]),
        "batch_size": normalize_int(raw.get("batch_size"), DEFAULTS["batch_size"]),
        "sem_threshold": normalize_float(raw.get("sem_threshold"), DEFAULTS["sem_threshold"]),
        "mmr_lambda": normalize_float(raw.get("mmr_lambda"), DEFAULTS["mmr_lambda"]),
        "dense_weight": normalize_float(raw.get("dense_weight"), DEFAULTS["dense_weight"]),
        "rel_threshold": normalize_float(raw.get("rel_threshold"), DEFAULTS["rel_threshold"]),
    }


def engine_cache_key(report_path: str, config: dict[str, Any]) -> str:
    return json.dumps({"report_path": report_path, "config": config}, sort_keys=True)


def build_rag_engine(report_path: str, config: dict[str, Any]) -> dict[str, Any]:
    rag = import_local_module("a_rag")
    report_text = Path(report_path).read_text(encoding="utf-8", errors="ignore")
    embed_model = rag.load_embed_model(config["embedding_model"])
    cross_encoder = rag.load_cross_encoder(config["cross_encoder"])
    chunks = rag.semantic_chunk(report_text, embed_model, threshold=config["sem_threshold"])
    faiss_index, bm25, chunk_embeddings = rag.build_indexes(
        chunks,
        embed_model,
        batch_size=config["batch_size"],
    )
    engine = rag.CyberRAGEngine(
        chunks=chunks,
        faiss_index=faiss_index,
        bm25=bm25,
        chunk_embeddings=chunk_embeddings,
        embed_model=embed_model,
        cross_encoder=cross_encoder,
        llm_endpoint=config["llm_endpoint"],
        llm_model=config["llm_model"],
        top_k=config["top_k"],
        dense_weight=config["dense_weight"],
        mmr_lambda=config["mmr_lambda"],
        relevance_threshold=config["rel_threshold"],
        max_iterations=2,
        metadata_filters={},
    )
    return {"engine": engine, "chunk_count": len(chunks)}


def ensure_rag_engine(job: dict[str, Any], config: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    report_path = job["artifacts"].get("combined_report", "")
    if not report_path:
        raise ValueError("Run the scan stage before starting the RAG assistant.")

    key = engine_cache_key(report_path, config)
    with RAG_CACHE_LOCK:
        cached = RAG_ENGINE_CACHE.get(key)
    if cached is not None:
        return key, cached

    bundle = build_rag_engine(report_path, config)
    with RAG_CACHE_LOCK:
        RAG_ENGINE_CACHE[key] = bundle
    return key, bundle


def serialize_chunks(chunks_used: list[Any]) -> list[dict[str, Any]]:
    payload: list[dict[str, Any]] = []
    for chunk in chunks_used:
        payload.append(
            {
                "title": getattr(chunk, "title", ""),
                "severity": getattr(chunk, "severity", ""),
                "status": getattr(chunk, "status", ""),
                "assets": getattr(chunk, "assets", []),
            }
        )
    return payload


def run_graph_stage(job: dict[str, Any], settings: dict[str, Any]) -> dict[str, Any]:
    report_path = job["artifacts"].get("combined_report", "")
    if not report_path:
        raise ValueError("Generate the combined markdown report before building the Neo4j attack graph.")

    neo4j_module = import_local_module("neo4j_attack_path_automation")
    host_ip = (settings.get("host_ip") or "").strip()
    uri = settings.get("neo4j_uri") or DEFAULTS["neo4j_uri"]
    username = settings.get("neo4j_username") or DEFAULTS["neo4j_username"]
    password = settings.get("neo4j_password") or DEFAULTS["neo4j_password"]

    append_activity(job, "graph", "Syncing the combined report into Neo4j.")
    driver = neo4j_module.connect(uri=uri, username=username, password=password)
    try:
        neo4j_module.build_graph(driver, report_path)
        paths = neo4j_module.query_attack_paths(driver, host_ip or None)
    finally:
        driver.close()

    job["graph"] = {
        "status": "ready",
        "host_ip": host_ip,
        "browser_url": NEO4J_BROWSER_URL,
        "paths": paths,
        "settings": {
            "neo4j_uri": uri,
            "neo4j_username": username,
        },
        "error": "",
        "updated_at": utc_now_iso(),
    }
    append_activity(job, "graph", f"Neo4j graph synced successfully with {len(paths)} attack path entries.")
    save_job(job)
    return serialize_job(job)


def rag_ready_payload(job: dict[str, Any], config: dict[str, Any], bundle: dict[str, Any], engine_key: str) -> None:
    job["rag"]["status"] = "ready"
    job["rag"]["config"] = config
    job["rag"]["engine_key"] = engine_key
    job["rag"]["chunk_count"] = bundle["chunk_count"]
    job["rag"]["error"] = ""
    job["rag"]["updated_at"] = utc_now_iso()


def error_response(message: str, status_code: int = 400, *, job: dict[str, Any] | None = None, stage: str = ""):
    payload: dict[str, Any] = {"ok": False, "error": message}
    if stage:
        payload["stage"] = stage
    if job is not None:
        payload["job"] = serialize_job(job)
    return jsonify(payload), status_code


def exception_message(exc: Exception) -> str:
    return str(exc).strip() or exc.__class__.__name__


@app.route("/")
def index():
    return render_template("index.html", defaults=DEFAULTS, neo4j_browser_url=NEO4J_BROWSER_URL)


@app.post("/api/workbench/reset")
def reset_workbench():
    try:
        clear_workbench_jobs()
        return jsonify({"ok": True})
    except Exception as exc:
        return error_response(exception_message(exc), 500)


@app.get("/api/jobs/<job_id>")
def get_job(job_id: str):
    try:
        job = load_job(job_id)
    except FileNotFoundError:
        return error_response(f"Job not found: {job_id}", 404)
    return jsonify({"ok": True, "job": serialize_job(job)})


@app.post("/api/jobs/scan")
def scan_job():
    job_id = request.form.get("job_id", "").strip() or None
    folder_path = request.form.get("scan_folder", "")
    uploaded_files = request.files.getlist("report_files")
    job = load_or_create_job(job_id)

    try:
        configure_job_source(job, folder_path=folder_path, uploaded_files=uploaded_files)
        payload = run_scan_stage(job)
        return jsonify({"ok": True, "job": payload})
    except Exception as exc:
        append_activity(job, "scan", exception_message(exc), level="error")
        save_job(job)
        return error_response(exception_message(exc), 400, job=job, stage="scan")


@app.post("/api/jobs/dashboard")
def dashboard_job():
    job_id = request.form.get("job_id", "").strip()
    if not job_id:
        return error_response("Job id is required for the dashboard stage.")

    try:
        job = load_job(job_id)
        payload = run_dashboard_stage(job)
        return jsonify({"ok": True, "job": payload})
    except FileNotFoundError:
        return error_response(f"Job not found: {job_id}", 404)
    except Exception as exc:
        job = load_or_create_job(job_id)
        append_activity(job, "dashboard", exception_message(exc), level="error")
        save_job(job)
        return error_response(exception_message(exc), 400, job=job, stage="dashboard")


@app.post("/api/jobs/graph")
def graph_job():
    job_id = request.form.get("job_id", "").strip()
    if not job_id:
        return error_response("Job id is required for the Neo4j stage.")

    try:
        job = load_job(job_id)
        settings = {
            "host_ip": request.form.get("host_ip", ""),
            "neo4j_uri": request.form.get("neo4j_uri", ""),
            "neo4j_username": request.form.get("neo4j_username", ""),
            "neo4j_password": request.form.get("neo4j_password", ""),
        }
        payload = run_graph_stage(job, settings)
        return jsonify({"ok": True, "job": payload})
    except FileNotFoundError:
        return error_response(f"Job not found: {job_id}", 404)
    except Exception as exc:
        job = load_or_create_job(job_id)
        job["graph"]["status"] = "error"
        job["graph"]["error"] = exception_message(exc)
        job["graph"]["updated_at"] = utc_now_iso()
        append_activity(job, "graph", exception_message(exc), level="error")
        save_job(job)
        return error_response(exception_message(exc), 400, job=job, stage="graph")


@app.post("/api/jobs/pipeline")
def full_pipeline():
    job_id = request.form.get("job_id", "").strip() or None
    folder_path = request.form.get("scan_folder", "")
    uploaded_files = request.files.getlist("report_files")
    run_graph = request.form.get("run_graph", "true").lower() != "false"

    job = load_or_create_job(job_id)
    try:
        configure_job_source(job, folder_path=folder_path, uploaded_files=uploaded_files)
        run_scan_stage(job)
        run_dashboard_stage(job)
        if run_graph:
            settings = {
                "host_ip": request.form.get("host_ip", ""),
                "neo4j_uri": request.form.get("neo4j_uri", ""),
                "neo4j_username": request.form.get("neo4j_username", ""),
                "neo4j_password": request.form.get("neo4j_password", ""),
            }
            run_graph_stage(job, settings)
        return jsonify({"ok": True, "job": serialize_job(job)})
    except Exception as exc:
        append_activity(job, "pipeline", exception_message(exc), level="error")
        save_job(job)
        return error_response(exception_message(exc), 400, job=job, stage="pipeline")


@app.post("/api/jobs/rag/init")
def rag_init():
    job_id = request.form.get("job_id", "").strip()
    if not job_id:
        return error_response("Job id is required for the RAG assistant.")

    try:
        job = load_job(job_id)
        config = collect_rag_config(request.form)
        append_activity(job, "rag", f"Preparing the RAG assistant with model {config['llm_model']}.")
        engine_key, bundle = ensure_rag_engine(job, config)
        rag_ready_payload(job, config, bundle, engine_key)
        append_activity(job, "rag", f"RAG assistant is ready with {bundle['chunk_count']} indexed chunks.")
        save_job(job)
        return jsonify({"ok": True, "job": serialize_job(job)})
    except FileNotFoundError:
        return error_response(f"Job not found: {job_id}", 404)
    except Exception as exc:
        job = load_or_create_job(job_id)
        job["rag"]["status"] = "error"
        job["rag"]["error"] = exception_message(exc)
        job["rag"]["updated_at"] = utc_now_iso()
        append_activity(job, "rag", exception_message(exc), level="error")
        save_job(job)
        return error_response(exception_message(exc), 400, job=job, stage="rag")


@app.post("/api/jobs/rag/chat")
def rag_chat():
    payload = request.get_json(silent=True) or {}
    job_id = str(payload.get("job_id", "")).strip()
    question = str(payload.get("question", "")).strip()
    if not job_id:
        return error_response("Job id is required for chat.")
    if not question:
        return error_response("Enter a question for the RAG assistant.")

    lock = rag_job_lock(job_id)
    if not lock.acquire(blocking=False):
        try:
            job = load_job(job_id)
        except FileNotFoundError:
            return error_response(f"Job not found: {job_id}", 404)
        return error_response(
            "The RAG assistant is already processing a question. Please wait for the current reply.",
            409,
            job=job,
            stage="rag",
        )

    job: dict[str, Any] | None = None
    try:
        job = load_job(job_id)
        config = collect_rag_config(payload)
        engine_key, bundle = ensure_rag_engine(job, config)

        append_activity(job, "rag", f"Answering chat prompt: {question[:80]}")
        job["rag"]["status"] = "running"
        job["rag"]["config"] = config
        job["rag"]["engine_key"] = engine_key
        job["rag"]["chunk_count"] = bundle["chunk_count"]
        job["rag"]["error"] = ""
        job["rag"]["updated_at"] = utc_now_iso()
        save_job(job)

        result = bundle["engine"].query(question)
        rag_ready_payload(job, config, bundle, engine_key)
        assistant_message = {
            "role": "assistant",
            "content": result.answer,
            "mode": result.mode,
            "context_relevance": round(result.context_relevance, 3),
            "latency_ms": round(result.latency_ms, 1),
            "cached": result.cached,
            "chunks_used": serialize_chunks(result.chunks_used),
            "timestamp": utc_now_iso(),
        }
        user_message = {"role": "user", "content": question, "timestamp": utc_now_iso()}
        job["rag"]["messages"].extend([user_message, assistant_message])
        job["rag"]["messages"] = job["rag"]["messages"][-40:]
        job["rag"]["updated_at"] = utc_now_iso()
        save_job(job)
        return jsonify({"ok": True, "job": serialize_job(job), "reply": assistant_message})
    except FileNotFoundError:
        return error_response(f"Job not found: {job_id}", 404)
    except Exception as exc:
        job = job or load_or_create_job(job_id)
        job["rag"]["status"] = "error"
        job["rag"]["error"] = exception_message(exc)
        job["rag"]["updated_at"] = utc_now_iso()
        append_activity(job, "rag", exception_message(exc), level="error")
        save_job(job)
        return error_response(exception_message(exc), 400, job=job, stage="rag")
    finally:
        lock.release()


@app.post("/api/jobs/rag/reset")
def rag_reset():
    job_id = request.form.get("job_id", "").strip()
    if not job_id:
        return error_response("Job id is required to reset the chat.")

    try:
        job = load_job(job_id)
        job["rag"]["messages"] = []
        job["rag"]["error"] = ""
        job["rag"]["updated_at"] = utc_now_iso()
        append_activity(job, "rag", "Cleared the chat timeline.")
        save_job(job)
        return jsonify({"ok": True, "job": serialize_job(job)})
    except FileNotFoundError:
        return error_response(f"Job not found: {job_id}", 404)


@app.post("/api/jobs/activity/clear")
def clear_activity():
    job_id = request.form.get("job_id", "").strip()
    if not job_id:
        return error_response("Job id is required to clear the activity log.")

    try:
        job = load_job(job_id)
        job["activity"] = []
        job["updated_at"] = utc_now_iso()
        save_job(job)
        return jsonify({"ok": True, "job": serialize_job(job)})
    except FileNotFoundError:
        return error_response(f"Job not found: {job_id}", 404)


@app.get("/jobs/<job_id>/artifacts/<artifact_key>/preview")
def preview_artifact(job_id: str, artifact_key: str):
    try:
        job = load_job(job_id)
    except FileNotFoundError:
        abort(404)

    path_text = job["artifacts"].get(artifact_key, "")
    if not path_text:
        abort(404)

    path = Path(path_text)
    if not path.exists() or not path.is_file():
        abort(404)

    if artifact_key == "combined_report":
        markdown_text = path.read_text(encoding="utf-8", errors="ignore")
        return render_template(
            "artifact_preview.html",
            title="Combined Markdown Report",
            source_path=safe_path_text(path),
            body_html=markdown_to_html(markdown_text),
            download_url=url_for("get_artifact", job_id=job_id, artifact_key=artifact_key, download=1),
        )

    if artifact_key == "dashboard_html":
        return send_file(path, as_attachment=False, mimetype="text/html")

    return send_file(path, as_attachment=False)


@app.get("/jobs/<job_id>/artifacts/<artifact_key>")
def get_artifact(job_id: str, artifact_key: str):
    try:
        job = load_job(job_id)
    except FileNotFoundError:
        abort(404)

    path_text = job["artifacts"].get(artifact_key, "")
    if not path_text:
        abort(404)

    path = Path(path_text)
    if not path.exists() or not path.is_file():
        abort(404)

    download = request.args.get("download") == "1"
    return send_file(path, as_attachment=download, download_name=path.name)


@app.errorhandler(500)
def internal_error(exc):
    if request.path.startswith("/api/"):
        return jsonify(
            {
                "ok": False,
                "error": "Unexpected server error.",
                "details": traceback.format_exception_only(type(exc), exc)[-1].strip(),
            }
        ), 500
    return "Unexpected server error.", 500


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Integrated local web app for scan aggregation, dashboards, Neo4j graphing, and RAG chat.")
    parser.add_argument("--host", default="127.0.0.1", help="Host interface for the local Flask server.")
    parser.add_argument("--port", type=int, default=5055, help="Port for the local Flask server.")
    parser.add_argument("--debug", action="store_true", help="Enable Flask debug mode.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    app.run(host=args.host, port=args.port, debug=args.debug)


if __name__ == "__main__":
    main()

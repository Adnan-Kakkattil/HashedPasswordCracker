import os
import threading
import time
import uuid
from dataclasses import dataclass, asdict
from typing import Optional, Dict, Any, Iterable

from flask import Flask, jsonify, redirect, render_template, request, url_for
from werkzeug.utils import secure_filename

from hash_cracker import HashCracker, HashIdentifier


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
DEFAULT_WORDLIST = os.path.join(BASE_DIR, "wordlist.txt")


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50MB
app.config["TEMPLATES_AUTO_RELOAD"] = True


@dataclass
class Job:
    id: str
    hash_string: str
    hash_type: Optional[str]
    created_at: float
    started_at: Optional[float] = None
    finished_at: Optional[float] = None
    status: str = "queued"  # queued|running|done|error
    attempts: int = 0
    password: Optional[str] = None
    error: Optional[str] = None
    wordlist_name: str = "default"

    @property
    def elapsed_seconds(self) -> Optional[float]:
        if self.started_at is None:
            return None
        end = self.finished_at if self.finished_at is not None else time.time()
        return max(0.0, end - self.started_at)


_jobs: Dict[str, Job] = {}
_jobs_lock = threading.Lock()


def _iter_wordlist(path: str) -> Iterable[str]:
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.strip()
            if w:
                yield w


def _ensure_dirs() -> None:
    os.makedirs(UPLOAD_DIR, exist_ok=True)


def _save_uploaded_wordlist(job_id: str) -> Optional[str]:
    """
    Returns absolute path to saved wordlist or None.
    Accepts either a file upload (wordlist_file) or textarea (wordlist_text).
    """
    _ensure_dirs()

    file = request.files.get("wordlist_file")
    if file and file.filename:
        filename = secure_filename(file.filename)
        if not filename.lower().endswith((".txt", ".list", ".wordlist")):
            filename = f"{filename}.txt"
        dest = os.path.join(UPLOAD_DIR, f"{job_id}__{filename}")
        file.save(dest)
        return dest

    wordlist_text = (request.form.get("wordlist_text") or "").strip()
    if wordlist_text:
        dest = os.path.join(UPLOAD_DIR, f"{job_id}__pasted.txt")
        with open(dest, "w", encoding="utf-8", newline="\n") as f:
            f.write(wordlist_text)
            if not wordlist_text.endswith("\n"):
                f.write("\n")
        return dest

    return None


def _run_job(job_id: str, wordlist_path: str) -> None:
    with _jobs_lock:
        job = _jobs.get(job_id)
        if job is None:
            return
        job.status = "running"
        job.started_at = time.time()

    def on_progress(attempts: int) -> None:
        with _jobs_lock:
            j = _jobs.get(job_id)
            if j is not None:
                j.attempts = attempts

    try:
        cracker = HashCracker()

        password = cracker.crack(
            job.hash_string,
            job.hash_type,
            wordlist=_iter_wordlist(wordlist_path),
            verbose=False,
            progress_every=1000,
            progress_callback=on_progress,
        )

        with _jobs_lock:
            j = _jobs.get(job_id)
            if j is not None:
                j.attempts = cracker.attempts
                j.password = password
                j.status = "done"
                j.finished_at = time.time()
    except Exception as e:
        with _jobs_lock:
            j = _jobs.get(job_id)
            if j is not None:
                j.status = "error"
                j.error = str(e)
                j.finished_at = time.time()


@app.get("/")
def index():
    hash_types = ["auto"] + sorted(HashIdentifier.HASH_PATTERNS.keys())
    return render_template("index.html", hash_types=hash_types)


@app.post("/start")
def start():
    hash_string = (request.form.get("hash_string") or "").strip()
    if not hash_string:
        return redirect(url_for("index"))

    selected = (request.form.get("hash_type") or "auto").strip()
    hash_type = None if selected == "auto" else selected

    job_id = uuid.uuid4().hex

    # Save wordlist if provided; else fall back to repo wordlist.txt
    saved = _save_uploaded_wordlist(job_id)
    wordlist_path = saved if saved else DEFAULT_WORDLIST
    wordlist_name = os.path.basename(wordlist_path)

    # If the user chose "auto", store the best guess early for display
    display_type = hash_type
    if display_type is None:
        guessed = HashIdentifier.identify(hash_string)
        display_type = guessed[0] if guessed else None

    with _jobs_lock:
        _jobs[job_id] = Job(
            id=job_id,
            hash_string=hash_string,
            hash_type=hash_type,
            created_at=time.time(),
            wordlist_name=wordlist_name,
        )

    t = threading.Thread(target=_run_job, args=(job_id, wordlist_path), daemon=True)
    t.start()

    return redirect(url_for("job_page", job_id=job_id))


@app.get("/job/<job_id>")
def job_page(job_id: str):
    with _jobs_lock:
        job = _jobs.get(job_id)
        if job is None:
            return redirect(url_for("index"))
        data = asdict(job)
        data["elapsed_seconds"] = job.elapsed_seconds

    # Best-effort guess for display if auto
    guessed = HashIdentifier.identify(data["hash_string"])
    data["guessed_types"] = guessed
    return render_template("job.html", job=data)


@app.get("/api/status/<job_id>")
def job_status(job_id: str):
    with _jobs_lock:
        job = _jobs.get(job_id)
        if job is None:
            return jsonify({"error": "not_found"}), 404
        payload: Dict[str, Any] = asdict(job)
        payload["elapsed_seconds"] = job.elapsed_seconds
    return jsonify(payload)


if __name__ == "__main__":
    _ensure_dirs()
    # Dev server (for production use waitress; see README)
    app.run(host="127.0.0.1", port=5000, debug=True, threaded=True)


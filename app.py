import uuid
import time
from io import BytesIO
from fastapi import FastAPI, BackgroundTasks, HTTPException, Request
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from fpdf import FPDF
from scanner.engine import run_full_scan

app = FastAPI(title="VulnScan Lite - Passive Web Security Auditor")
templates = Jinja2Templates(directory="templates")

# In-memory job queue store & scan history (zero external Redis cost)
jobs_db = {}
scan_history = []
rate_limit_tracker = {}

class ScanRequest(BaseModel):
    url: str

def execute_scan_job(job_id: str, url: str):
    jobs_db[job_id]["status"] = "running"
    try:
        result = run_full_scan(url)
        jobs_db[job_id]["status"] = "completed"
        jobs_db[job_id]["result"] = result
        scan_history.insert(0, {
            "job_id": job_id,
            "url": result["url"],
            "score": result["score"],
            "grade": result["grade"],
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
        })
        del scan_history[15:]  # Keep latest 15 scans
    except Exception as e:
        jobs_db[job_id]["status"] = "failed"
        jobs_db[job_id]["error"] = str(e)

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return templates.TemplateResponse(request=request, name="index.html")

@app.post("/api/scan")
async def start_scan(payload: ScanRequest, background_tasks: BackgroundTasks, request: Request):
    client_ip = request.client.host if request.client else "local"
    now = time.time()
    last_time = rate_limit_tracker.get(client_ip, 0)
    if now - last_time < 5:
        raise HTTPException(status_code=429, detail="Rate limit: Please wait 5 seconds between scans.")
    rate_limit_tracker[client_ip] = now

    job_id = str(uuid.uuid4())[:8]
    jobs_db[job_id] = {"status": "queued", "url": payload.url, "result": None, "error": None}
    background_tasks.add_task(execute_scan_job, job_id, payload.url)
    return {"job_id": job_id, "status": "queued"}

@app.get("/api/scan/{job_id}/status")
async def get_scan_status(job_id: str):
    job = jobs_db.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    return job

@app.get("/api/history")
async def get_history():
    return {"history": scan_history}

@app.get("/api/scan/{job_id}/pdf")
async def export_pdf(job_id: str):
    job = jobs_db.get(job_id)
    if not job or job["status"] != "completed":
        raise HTTPException(status_code=404, detail="Completed scan report not found.")

    res = job["result"]
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 12, "VulnScan Lite - Passive Security Health Report", ln=True)

    pdf.set_font("Helvetica", "", 11)
    pdf.cell(0, 8, f"Target URL: {res['url']}", ln=True)
    pdf.cell(0, 8, f"Overall Security Score: {res['score']}/100  |  Grade: {res['grade']}", ln=True)
    pdf.ln(6)

    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 10, f"Passed Checks ({len(res['passed'])})", ln=True)
    pdf.set_font("Helvetica", "", 10)
    for item in res["passed"]:
        pdf.multi_cell(0, 7, f"[PASS] {item['module']} - {item['check']}: {item['detail']}")

    pdf.ln(5)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 10, f"Failed Checks & Remediation ({len(res['failed'])})", ln=True)
    pdf.set_font("Helvetica", "", 10)
    for item in res["failed"]:
        pdf.multi_cell(0, 7, f"[FAIL] {item['module']} - {item['check']}\nHow to Fix: {item['fix']}")
        pdf.ln(2)

    pdf_bytes = bytes(pdf.output())
    return StreamingResponse(
        BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=VulnScan_{res['hostname']}.pdf"}
    )

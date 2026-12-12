import os
import re
import json
import mmap
import hashlib
import uuid
import ipaddress
from datetime import datetime
from functools import wraps
from flask import Flask, request, render_template, redirect, flash, send_from_directory, session, url_for
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors
import requests
import urllib3
from werkzeug.utils import secure_filename

# ── Suppress SSL warnings for local MobSF ──────────────────────────────────
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── MobSF config ────────────────────────────────────────────────────────────
MOBSF_URL = "http://127.0.0.1:8000"
API_KEY = os.environ.get("MOBSF_API_KEY", "eb64e40e2cc60925c4c3d3237142ab93dd72b0c3c1fcd239fc340b2375a5253e")

UPLOAD_FOLDER = "uploads"
REPORT_FOLDER = "reports"
ALLOWED_EXTENSIONS = {"apk"}

# ── Auth credentials ─────────────────────────────────────────────────────────
AUTH_USERNAME = "admin"
AUTH_PASSWORD = "admin"

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(REPORT_FOLDER, exist_ok=True)

app = Flask(__name__)
app.secret_key = "cybersecurity-project"
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024  # 200 MB


# ── Helpers ─────────────────────────────────────────────────────────────────

def login_required(f):
    """Decorator: redirect to /login if the user is not authenticated."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def calculate_sha256(file_path):
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            sha256.update(block)
    return sha256.hexdigest()


def unique_filename(original_name):
    base = secure_filename(original_name)
    return f"{uuid.uuid4().hex}_{base}"


def is_routable_ip(ip_str):
    try:
        addr = ipaddress.ip_address(ip_str)
        if addr.is_loopback or addr.is_private or addr.is_reserved or addr.is_link_local:
            return False
        parts = ip_str.split(".")
        if parts[0] in ("0", "255") or parts[-1] == "0":
            return False
        return True
    except ValueError:
        return False


def safe_float(value):
    """Convert value to float or return None if not possible."""
    if value is None or value == "" or value == "N/A":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def compute_cvss_from_code_analysis(findings):
    """
    Compute average CVSS score directly from code_analysis findings dict.
    MobSF's CVSS_SCORE_ENABLED may be off, so we do it ourselves.
    """
    if not isinstance(findings, dict):
        return None
    cvss_scores = []
    for finding in findings.values():
        if not isinstance(finding, dict):
            continue
        metadata = finding.get("metadata") or {}
        cvss = metadata.get("cvss")
        if cvss and float(cvss) != 0:
            cvss_scores.append(float(cvss))
    if cvss_scores:
        return round(sum(cvss_scores) / len(cvss_scores), 1)
    return None


# ── Analysis functions ───────────────────────────────────────────────────────

def run_static_analysis(apk_path):
    """
    1. Upload APK to MobSF
    2. Trigger scan
    3. Fetch /api/v1/report_json  → app info, permissions, code issues, trackers
    4. Fetch /api/v1/scorecard    → security_score, manifest issues (high/warning/info)
    Merges both into one result dict so all dashboard fields are populated.
    """
    if not API_KEY:
        return {
            "status": "failed",
            "reason": (
                "MobSF API key not configured. "
                "Set environment variable MOBSF_API_KEY to the key shown on MobSF home page."
            ),
        }

    headers = {"Authorization": API_KEY}

    try:
        # ── 1. Upload ────────────────────────────────────────────────────────
        with open(apk_path, "rb") as apk_file:
            upload_resp = requests.post(
                f"{MOBSF_URL}/api/v1/upload",
                files={"file": (os.path.basename(apk_path), apk_file, "application/octet-stream")},
                headers=headers,
                timeout=120,
            )
        upload_resp.raise_for_status()
        upload_data = upload_resp.json()
        file_hash = upload_data.get("hash")

        if not file_hash:
            return {"status": "failed", "reason": f"Upload failed: {upload_data}"}

        # ── 2. Scan ──────────────────────────────────────────────────────────
        scan_resp = requests.post(
            f"{MOBSF_URL}/api/v1/scan",
            data={"hash": file_hash, "re_scan": 0},
            headers=headers,
            timeout=300,
        )
        scan_resp.raise_for_status()

        # ── 3. Full JSON report ──────────────────────────────────────────────
        report_resp = requests.post(
            f"{MOBSF_URL}/api/v1/report_json",
            data={"hash": file_hash},
            headers=headers,
            timeout=120,
        )
        report_resp.raise_for_status()
        report_data = report_resp.json()

        # ── 4. Scorecard (security_score + structured manifest findings) ─────
        scorecard_data = {}
        try:
            sc_resp = requests.post(
                f"{MOBSF_URL}/api/v1/scorecard",
                data={"hash": file_hash},
                headers=headers,
                timeout=60,
            )
            if sc_resp.status_code == 200:
                scorecard_data = sc_resp.json()
        except Exception:
            pass  # scorecard is supplemental — never let it block the result

        # ── Dangerous Permissions ────────────────────────────────────────────
        permissions = report_data.get("permissions", {})
        dangerous_perms = []
        if isinstance(permissions, dict):
            dangerous_perms = [
                p for p, v in permissions.items()
                if isinstance(v, dict) and v.get("status", "").lower() == "dangerous"
            ]

        # ── Manifest Issues ───────────────────────────────────────────────────
        # Prefer structured scorecard data (has high/warning/info buckets with
        # proper titles). Fall back to report_json manifest_analysis.
        manifest_issues = []

        sc_high    = scorecard_data.get("high",    []) if isinstance(scorecard_data, dict) else []
        sc_warning = scorecard_data.get("warning", []) if isinstance(scorecard_data, dict) else []
        sc_info    = scorecard_data.get("info",    []) if isinstance(scorecard_data, dict) else []

        for sev_label, items in [("HIGH", sc_high), ("WARNING", sc_warning), ("INFO", sc_info)]:
            for item in (items or []):
                if not isinstance(item, dict):
                    continue
                section = item.get("section", "")
                # Only include manifest-related entries from scorecard
                if section in ("manifest", "certificate", "network", "code", "permissions",
                               "trackers", "files", "domains", "firebase", "secrets", ""):
                    manifest_issues.append({
                        "severity":    sev_label,
                        "title":       item.get("title", ""),
                        "description": item.get("description", ""),
                    })

        # If scorecard gave nothing, fall back to report_json manifest_analysis
        if not manifest_issues:
            manifest_analysis = report_data.get("manifest_analysis", {})
            if isinstance(manifest_analysis, list):
                for item in manifest_analysis:
                    if not isinstance(item, dict):
                        continue
                    manifest_issues.append({
                        "severity":    str(item.get("severity", "INFO")).upper(),
                        "title":       item.get("title", item.get("issue", "")),
                        "description": item.get("description", item.get("desc", "")),
                    })
            elif isinstance(manifest_analysis, dict):
                # Old MobSF: dict with manifest_findings list
                mf = manifest_analysis.get("manifest_findings", [])
                if not mf:
                    # Even older: keyed by severity
                    for sev in ("high", "warning", "info"):
                        for item in manifest_analysis.get(sev, []):
                            if not isinstance(item, dict):
                                continue
                            manifest_issues.append({
                                "severity":    sev.upper(),
                                "title":       item.get("title", item.get("issue", "")),
                                "description": item.get("description", item.get("desc", "")),
                            })
                else:
                    for item in mf:
                        if not isinstance(item, dict):
                            continue
                        manifest_issues.append({
                            "severity":    str(item.get("severity", "INFO")).upper(),
                            "title":       item.get("title", item.get("issue", "")),
                            "description": item.get("description", item.get("desc", "")),
                        })

        # ── Code Analysis ────────────────────────────────────────────────────
        code_analysis = report_data.get("code_analysis", {})
        code_issues = []
        raw_findings = {}
        if isinstance(code_analysis, dict):
            raw_findings = code_analysis.get("findings") or {}
            if isinstance(raw_findings, dict):
                for rule_id, finding in raw_findings.items():
                    if not isinstance(finding, dict):
                        continue
                    metadata = finding.get("metadata") or {}
                    if not isinstance(metadata, dict):
                        metadata = {}
                    code_issues.append({
                        "rule":        rule_id,
                        "severity":    metadata.get("severity", ""),
                        "description": metadata.get("description", ""),
                        "files_count": len(finding.get("files") or []),
                    })

        # ── Trackers ──────────────────────────────────────────────────────────
        # Scorecard gives 'trackers' as int count (most reliable).
        # report_json 'trackers' may be int or dict.
        trackers_count = 0

        sc_trackers = scorecard_data.get("trackers") if isinstance(scorecard_data, dict) else None
        if sc_trackers is not None:
            try:
                trackers_count = int(sc_trackers)
            except (TypeError, ValueError):
                pass

        if trackers_count == 0:
            trackers_raw = report_data.get("trackers", 0)
            if isinstance(trackers_raw, dict):
                # {'detected_trackers': N, 'trackers': [...]}
                detected = trackers_raw.get("detected_trackers") or len(trackers_raw.get("trackers", []))
                try:
                    trackers_count = int(detected)
                except (TypeError, ValueError):
                    trackers_count = 0
            elif trackers_raw is not None:
                try:
                    trackers_count = int(trackers_raw)
                except (TypeError, ValueError):
                    trackers_count = 0

        # ── Security Score ────────────────────────────────────────────────────
        # scorecard 'security_score' is an int (0-100) computed by MobSF from
        # high/warning/secure counts. report_json always returns "N/A".
        security_score = None

        sc_score = scorecard_data.get("security_score") if isinstance(scorecard_data, dict) else None
        if sc_score is not None and sc_score != "N/A" and sc_score != "":
            security_score = safe_float(sc_score)

        # Fallback: compute ourselves from scorecard high/warning/secure counts
        if security_score is None and isinstance(scorecard_data, dict):
            high_count   = len(scorecard_data.get("high",    []) or [])
            warn_count   = len(scorecard_data.get("warning", []) or [])
            secure_count = len(scorecard_data.get("secure",  []) or [])
            total = high_count + warn_count + secure_count
            if total > 0:
                raw = 100 - (((high_count * 1) + (warn_count * 0.5) - (secure_count * 0.2)) / total) * 100
                security_score = float(max(0, min(100, round(raw))))

        # ── Average CVSS ──────────────────────────────────────────────────────
        # Computed directly from code_analysis findings (CVSS field per rule).
        # This works regardless of MobSF's CVSS_SCORE_ENABLED setting.
        average_cvss = compute_cvss_from_code_analysis(raw_findings)

        # Fallback to report_json field if computation gave nothing
        if average_cvss is None:
            average_cvss = safe_float(report_data.get("average_cvss"))

        return {
            "status":                "success",
            "hash":                  file_hash,
            "app_name":              report_data.get("app_name",     "N/A"),
            "package_name":          report_data.get("package_name", "N/A"),
            "version_name":          report_data.get("version_name", "N/A"),
            "min_sdk":               report_data.get("min_sdk",      "N/A"),
            "target_sdk":            report_data.get("target_sdk",   "N/A"),
            "security_score":        security_score,
            "average_cvss":          average_cvss,
            "dangerous_permissions": dangerous_perms,
            "manifest_issues":       manifest_issues[:15],
            "code_issues":           code_issues[:15],
            "trackers":              trackers_count,
        }

    except requests.exceptions.ConnectionError:
        return {
            "status": "failed",
            "reason": "Cannot connect to MobSF. Make sure MobSF is running at " + MOBSF_URL,
        }
    except requests.exceptions.Timeout:
        return {
            "status": "failed",
            "reason": "MobSF timed out while scanning. The APK may be very large — try again.",
        }
    except Exception as e:
        return {"status": "failed", "reason": str(e)}


def run_api_tests(apk_path):
    """Scan the APK binary for hardcoded plaintext HTTP URLs and public IPs."""
    findings = []
    severity = "Low"

    try:
        with open(apk_path, "rb") as f:
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                http_matches = re.findall(rb"http://[a-zA-Z0-9.\-_/?=&#%+:@]{5,100}", mm)
                unique_http = list({u.decode("utf-8", errors="ignore") for u in http_matches})[:15]

                ip_matches = re.findall(rb"\b(?:[1-9]\d{0,2}\.){3}[1-9]\d{0,2}\b", mm)
                unique_ips = list({
                    ip.decode()
                    for ip in ip_matches
                    if is_routable_ip(ip.decode())
                })[:15]

        if unique_http:
            findings.append({"issue": "Plaintext HTTP endpoints found in APK", "detail": unique_http})
            severity = "High"

        if unique_ips:
            findings.append({"issue": "Hardcoded public IP addresses found in APK", "detail": unique_ips})
            if severity == "Low":
                severity = "Medium"

        if not findings:
            findings.append({"issue": "No plaintext HTTP endpoints or hardcoded public IPs found", "detail": []})

        return {"status": "completed", "severity": severity, "findings": findings}

    except Exception as e:
        return {"status": "failed", "reason": str(e), "severity": "Unknown", "findings": []}


def generate_report(storage_filename, original_filename, sha256_hash, static, dynamic, api):
    report = {
        "timestamp":        str(datetime.now()),
        "file_name":        original_filename,
        "storage_filename": storage_filename,
        "sha256":           sha256_hash,
        "static_analysis":  static,
        "dynamic_analysis": dynamic,
        "api_testing":      api,
    }
    base        = os.path.splitext(storage_filename)[0]
    report_name = f"{base}_report.json"
    report_path = os.path.join(REPORT_FOLDER, report_name)
    with open(report_path, "w") as f:
        json.dump(report, f, indent=4)
    return report, report_name


def generate_pdf_report(report, storage_filename):
    base     = os.path.splitext(storage_filename)[0]
    pdf_name = f"{base}_report.pdf"
    pdf_path = os.path.join(REPORT_FOLDER, pdf_name)

    doc    = SimpleDocTemplate(pdf_path)
    styles = getSampleStyleSheet()
    elements = []

    def h(text, style="Heading2"):
        elements.append(Paragraph(text, styles[style]))
        elements.append(Spacer(1, 8))

    def body(text):
        safe = str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        elements.append(Paragraph(safe, styles["BodyText"]))
        elements.append(Spacer(1, 6))

    elements.append(Paragraph("Mobile Security Scan Report", styles["Title"]))
    elements.append(Spacer(1, 20))

    h("File Information")
    body(f"File Name : {report['file_name']}")
    body(f"SHA256    : {report['sha256']}")
    body(f"Scanned   : {report['timestamp']}")
    elements.append(Spacer(1, 12))

    h("Static Analysis")
    sa = report["static_analysis"]
    if sa.get("status") == "success":
        score_val = sa.get("security_score")
        cvss_val  = sa.get("average_cvss")
        score_display = f"{int(score_val)}/100" if score_val is not None else "N/A"
        cvss_display  = f"{cvss_val:.1f}"       if cvss_val  is not None else "N/A"
        rows = [
            ["App Name",              sa.get("app_name",     "N/A")],
            ["Package",               sa.get("package_name", "N/A")],
            ["Version",               sa.get("version_name", "N/A")],
            ["Security Score",        score_display],
            ["Avg CVSS",              cvss_display],
            ["Trackers Detected",     str(sa.get("trackers", 0))],
            ["Dangerous Permissions", str(len(sa.get("dangerous_permissions", [])))],
        ]
        t = Table(rows, colWidths=[160, 300])
        t.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (0, -1), colors.HexColor("#1e3a5f")),
            ("BACKGROUND",    (1, 0), (1, -1), colors.HexColor("#111827")),
            ("TEXTCOLOR",     (0, 0), (-1, -1), colors.white),
            ("FONTSIZE",      (0, 0), (-1, -1), 9),
            ("GRID",          (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING",    (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        elements.append(t)
        elements.append(Spacer(1, 10))
        if sa.get("manifest_issues"):
            body("Top Security Findings:")
            for issue in sa["manifest_issues"][:8]:
                sev   = issue.get("severity", "INFO")
                title = issue.get("title", "(no title)")
                body(f"  [{sev}] {title}")
    else:
        reason = sa.get("reason") or sa.get("error") or "Unknown error"
        body(f"Status: {sa.get('status', 'failed')} — {reason}")

    elements.append(Spacer(1, 12))

    h("Dynamic Analysis")
    da = report["dynamic_analysis"]
    body(f"Status: {da.get('status', 'N/A')}")
    if da.get("reason"):
        body(f"Reason: {da['reason']}")

    elements.append(Spacer(1, 12))

    h("API / Network Testing")
    api = report["api_testing"]
    body(f"Status: {api.get('status', 'N/A')}  |  Severity: {api.get('severity', 'N/A')}")
    for finding in api.get("findings", []):
        body(f"• {finding.get('issue', '')}")
        for d in (finding.get("detail") or [])[:5]:
            body(f"    - {d}")

    doc.build(elements)
    return pdf_name


# ── Routes ───────────────────────────────────────────────────────────────────

@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("logged_in"):
        return redirect(url_for("index"))

    error = None
    username = ""

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if username == AUTH_USERNAME and password == AUTH_PASSWORD:
            session["logged_in"] = True
            session["username"] = username
            return redirect(url_for("index"))
        else:
            error = "Invalid username or password. Please try again."

    return render_template("login.html", error=error, username=username)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
@login_required
def scan():
    if "apk" not in request.files:
        flash("No file uploaded")
        return redirect("/")

    file = request.files["apk"]

    if file.filename == "":
        flash("No file selected")
        return redirect("/")

    if not allowed_file(file.filename):
        flash("Only APK files are allowed")
        return redirect("/")

    original_filename = file.filename
    storage_filename  = unique_filename(original_filename)
    apk_path = os.path.join(app.config["UPLOAD_FOLDER"], storage_filename)
    file.save(apk_path)

    sha256_hash    = calculate_sha256(apk_path)
    static_result  = run_static_analysis(apk_path)
    dynamic_result = {
        "status": "skipped",
        "reason": "Dynamic analysis requires a connected Android device / emulator with Frida.",
    }
    api_result = run_api_tests(apk_path)

    report, report_name = generate_report(
        storage_filename, original_filename, sha256_hash,
        static_result, dynamic_result, api_result
    )
    pdf_name = generate_pdf_report(report, storage_filename)

    return render_template(
        "result.html",
        report=report,
        report_name=report_name,
        pdf_name=pdf_name,
    )


@app.route("/download/<path:filename>")
@login_required
def download(filename):
    return send_from_directory(
        os.path.abspath(REPORT_FOLDER),
        filename,
        as_attachment=True,
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)

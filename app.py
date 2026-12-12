import os
import re
import time
import smtplib
from datetime import datetime
from urllib.parse import urljoin, urlparse, parse_qs, urlencode
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email import encoders

import requests
import streamlit as st
from bs4 import BeautifulSoup
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

# ==========================================
# PAYLOADS & SIGNATURES
# ==========================================
SQL_PAYLOADS = ["'", "1' OR '1'='1", "1' AND '1'='2", "' UNION SELECT NULL--", "admin'--"]
XSS_PAYLOADS = [
    "<script>alert('XSS')</script>",
    "\"><script>alert('XSS')</script>",
    "<img src=x onerror=alert('XSS')>",
]
CMD_PAYLOADS = ["; whoami", "| whoami", "&& whoami", "; id"]
REDIRECT_PAYLOADS = ["http://evil.com", "//evil.com", "https://evil.com"]
DIR_TRAVERSAL_PAYLOADS = [
    "../../../etc/passwd",
    "..\\..\\..\\windows\\win.ini",
    "....//....//....//etc/passwd",
]

COMMON_PARAMS = ["id", "page", "file", "path", "q", "search", "redirect", "url"]

VULN_METADATA = {
    "SQL Injection": {
        "severity": "Critical",
        "remediation": "Use parameterized queries (prepared statements) and strict input validation. Avoid concatenating user input directly into SQL queries.",
    },
    "Command Injection": {
        "severity": "Critical",
        "remediation": "Avoid passing user-controlled input to system shells. Use safe language APIs and strict allowlist input validation.",
    },
    "Directory Traversal": {
        "severity": "High",
        "remediation": "Validate file paths against a strict allowlist, resolve canonical paths, and restrict file system access to a dedicated directory.",
    },
    "XSS": {
        "severity": "High",
        "remediation": "Apply context-aware output encoding (HTML, attribute, JS) and enforce a strong Content-Security-Policy (CSP) header.",
    },
    "Open Redirect": {
        "severity": "Medium",
        "remediation": "Avoid using unvalidated user input in redirect targets. Map redirect destinations to server-side IDs or validate against an allowlist.",
    },
    "Missing Security Header": {
        "severity": "Low / Informational",
        "remediation": "Configure web server or reverse proxy to include HSTS, X-Frame-Options, X-Content-Type-Options, and Content-Security-Policy headers.",
    },
    "Insecure Cookie": {
        "severity": "Medium",
        "remediation": "Set the 'Secure', 'HttpOnly', and 'SameSite=Strict/Lax' flags on all sensitive session and authentication cookies.",
    },
}


# ==========================================
# HTTP & URL HELPERS
# ==========================================
def make_request(url, method="get", verify=True, **kwargs):
    """Wrapper around requests with standard User-Agent and timeout."""
    headers = kwargs.pop("headers", {})
    headers.setdefault(
        "User-Agent",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    )
    allow_redirects = kwargs.pop("allow_redirects", True)

    if method.lower() == "get":
        return requests.get(
            url,
            headers=headers,
            timeout=12,
            verify=verify,
            allow_redirects=allow_redirects,
            **kwargs,
        )
    return requests.post(
        url,
        headers=headers,
        timeout=12,
        verify=verify,
        allow_redirects=allow_redirects,
        **kwargs,
    )


def extract_existing_params(url):
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    return list(qs.keys())


def set_param(url, param, payload):
    """Inject or add a query parameter cleanly."""
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [payload]
    new_query = urlencode(qs, doseq=True)
    return parsed._replace(query=new_query).geturl()


def append_path(url, suffix):
    """Safely append a path fragment to a URL."""
    parsed = urlparse(url)
    base_path = parsed.path.rstrip("/")
    clean_suffix = suffix.lstrip("/")
    new_path = f"{base_path}/{clean_suffix}" if base_path else f"/{clean_suffix}"
    return parsed._replace(path=new_path).geturl()


def dedupe_findings(findings):
    seen = set()
    unique = []
    for item in findings:
        key = (item["category"], item["detail"])
        if key not in seen:
            unique.append(item)
            seen.add(key)
    return unique


def build_finding(category, detail):
    meta = VULN_METADATA.get(
        category,
        {
            "severity": "Medium",
            "remediation": "Review affected endpoint and apply secure coding/configuration controls.",
        },
    )
    return {
        "category": category,
        "severity": meta["severity"],
        "detail": detail,
        "remediation": meta["remediation"],
    }


# ==========================================
# SECURITY SCAN MODULES
# ==========================================
def check_security_headers(response, target_url):
    found = []
    is_https = target_url.startswith("https://")

    if not is_https:
        soup = BeautifulSoup(response.text or "", "html.parser")
        has_login = bool(soup.find("input", {"type": "password"}))
        sensitive_keywords = ["login", "signin", "account", "password", "admin"]
        has_sensitive = any(
            kw in (response.text or "").lower() for kw in sensitive_keywords
        )
        if not (has_login or has_sensitive):
            return found

    critical_headers = [
        "Strict-Transport-Security",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Content-Security-Policy",
    ]

    for header in critical_headers:
        if header == "Strict-Transport-Security" and not is_https:
            continue
        if header not in response.headers:
            found.append(
                build_finding(
                    "Missing Security Header",
                    f"Missing '{header}' header on {target_url}",
                )
            )
    return found


def scan_insecure_cookies(response, target_url):
    found = []
    if not target_url.startswith("https://"):
        return found

    raw_headers = []
    if hasattr(response.raw, "headers") and hasattr(response.raw.headers, "getlist"):
        raw_headers = response.raw.headers.getlist("Set-Cookie")
    elif "Set-Cookie" in response.headers:
        raw_headers = [response.headers["Set-Cookie"]]

    for raw_cookie in raw_headers:
        cookie_name = raw_cookie.split("=", 1)[0].strip()
        lower_cookie = raw_cookie.lower()

        if "secure" not in lower_cookie:
            found.append(
                build_finding(
                    "Insecure Cookie",
                    f"Cookie '{cookie_name}' is missing the 'Secure' flag on HTTPS.",
                )
            )

        if "httponly" not in lower_cookie and any(
            tok in cookie_name.lower()
            for tok in ["session", "auth", "token", "jsessionid", "phpsessid"]
        ):
            found.append(
                build_finding(
                    "Insecure Cookie",
                    f"Sensitive cookie '{cookie_name}' is missing the 'HttpOnly' flag.",
                )
            )
    return found


def scan_sql_injection(url, baseline_response, logger=None):
    found = []
    existing_params = extract_existing_params(url)
    params_to_test = existing_params[:] if existing_params else COMMON_PARAMS

    if not existing_params and logger:
        logger("SQLi: No query parameters found; probing common parameter names.")

    sql_error_patterns = [
        r"SQL syntax.*?error",
        r"mysql_fetch",
        r"pg_query",
        r"SQLite.*?error",
        r"ORA-\d{5}",
        r"Microsoft OLE DB Provider",
        r"Unclosed quotation mark",
        r"syntax error.*?quoted string",
        r"SQLSTATE\[\d+\]",
    ]

    baseline_len = len(baseline_response.text or "")

    for param in params_to_test:
        for payload in SQL_PAYLOADS:
            test_url = set_param(url, param, payload)
            try:
                resp = make_request(test_url)
            except requests.RequestException:
                continue

            text = resp.text or ""
            for pattern in sql_error_patterns:
                if re.search(pattern, text, re.IGNORECASE):
                    detail = f"Database error signature triggered in parameter '{param}' using payload `{payload}`."
                    if logger:
                        logger(f"[SQLi] {detail}")
                    found.append(build_finding("SQL Injection", detail))
                    return found

            resp_len = len(text)
            threshold = max(500, 0.25 * max(1, baseline_len))
            if (
                abs(resp_len - baseline_len) > threshold
                and resp.status_code == 200
                and baseline_response.status_code == 200
            ):
                detail = f"Anomalous response length delta ({abs(resp_len - baseline_len)} bytes) in parameter '{param}' with payload `{payload}`."
                if logger:
                    logger(f"[SQLi] {detail}")
                found.append(build_finding("SQL Injection", detail))
                return found

    return found


def scan_xss(url, logger=None):
    found = []
    try:
        resp = make_request(url)
    except requests.RequestException as e:
        if logger:
            logger(f"XSS: Unable to fetch target page ({e})")
        return found

    soup = BeautifulSoup(resp.text or "", "html.parser")
    forms = soup.find_all("form")

    if forms:
        for form in forms:
            action = form.get("action") or ""
            method = (form.get("method") or "get").lower()
            form_url = urljoin(url, action) if action else url

            inputs = {}
            for inp in form.find_all("input"):
                name = inp.get("name")
                input_type = (inp.get("type") or "text").lower()
                if name and input_type not in ("submit", "button", "reset", "image"):
                    inputs[name] = inp.get("value") or "test"

            for textarea in form.find_all("textarea"):
                name = textarea.get("name")
                if name:
                    inputs[name] = "test"

            if not inputs:
                continue

            for input_name in inputs:
                for payload in XSS_PAYLOADS:
                    data = inputs.copy()
                    data[input_name] = payload
                    try:
                        if method == "post":
                            test_resp = make_request(form_url, method="post", data=data)
                        else:
                            test_resp = make_request(form_url, method="get", params=data)
                    except requests.RequestException:
                        continue

                    body = test_resp.text or ""
                    if payload in body and "&lt;script" not in body:
                        detail = f"Reflected XSS in form field '{input_name}' at {form_url} using payload `{payload}`."
                        if logger:
                            logger(f"[XSS] {detail}")
                        found.append(build_finding("XSS", detail))
                        return found
    else:
        if logger:
            logger("XSS: No HTML forms found; testing query parameters.")
        params_to_test = extract_existing_params(url) or COMMON_PARAMS
        for param in params_to_test:
            for payload in XSS_PAYLOADS:
                test_url = set_param(url, param, payload)
                try:
                    test_resp = make_request(test_url)
                except requests.RequestException:
                    continue

                body = test_resp.text or ""
                if payload in body and "&lt;script" not in body:
                    detail = f"Reflected XSS in URL parameter '{param}' using payload `{payload}`."
                    if logger:
                        logger(f"[XSS] {detail}")
                    found.append(build_finding("XSS", detail))
                    return found

    return found


def scan_open_redirect(url, logger=None):
    found = []
    existing_params = extract_existing_params(url)
    redirect_params = [
        p
        for p in existing_params
        if any(
            rp in p.lower()
            for rp in ["redirect", "url", "next", "return", "goto", "target"]
        )
    ]

    if not redirect_params:
        if logger:
            logger("Open Redirect: No redirect-related parameters detected.")
        return found

    for param in redirect_params:
        for payload in REDIRECT_PAYLOADS:
            test_url = set_param(url, param, payload)
            try:
                resp = make_request(test_url, allow_redirects=False)
            except requests.RequestException:
                continue

            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("Location", "")
                payload_domain = (
                    payload.replace("http://", "")
                    .replace("https://", "")
                    .replace("//", "")
                    .split("/")[0]
                )
                if payload_domain and payload_domain in location:
                    detail = f"Open Redirect in parameter '{param}' redirecting to '{location}'."
                    if logger:
                        logger(f"[Open Redirect] {detail}")
                    found.append(build_finding("Open Redirect", detail))
                    return found

    return found


def scan_cmd_injection(url, baseline_response, logger=None):
    found = []
    params_to_test = extract_existing_params(url) or COMMON_PARAMS
    cmd_patterns = [r"root:.*?:0:0:", r"uid=\d+", r"daemon:", r"\[boot loader\]"]
    baseline_text = baseline_response.text or ""

    for param in params_to_test:
        for payload in CMD_PAYLOADS:
            test_url = set_param(url, param, payload)
            try:
                resp = make_request(test_url)
            except requests.RequestException:
                continue

            text = resp.text or ""
            for pattern in cmd_patterns:
                if re.search(pattern, text, re.IGNORECASE) and not re.search(
                    pattern, baseline_text, re.IGNORECASE
                ):
                    detail = f"OS Command output detected in parameter '{param}' with payload `{payload}`."
                    if logger:
                        logger(f"[Command Injection] {detail}")
                    found.append(build_finding("Command Injection", detail))
                    return found

    return found


def scan_dir_traversal(url, logger=None):
    found = []
    existing_params = extract_existing_params(url)
    file_params = [
        p
        for p in existing_params
        if any(
            fp in p.lower()
            for fp in ["file", "path", "dir", "folder", "document", "page", "include"]
        )
    ]

    if not file_params:
        file_params = existing_params[:] if existing_params else COMMON_PARAMS

    traversal_indicators = [
        r"root:.*?:0:0:",
        r"\[extensions\]",
        r"\[fonts\]",
        r"for 16-bit app support",
    ]

    for param in file_params:
        for payload in DIR_TRAVERSAL_PAYLOADS:
            test_url = set_param(url, param, payload)
            try:
                resp = make_request(test_url)
            except requests.RequestException:
                continue

            text = resp.text or ""
            for pattern in traversal_indicators:
                if re.search(pattern, text, re.IGNORECASE):
                    detail = f"System file disclosure via parameter '{param}' with payload `{payload}`."
                    if logger:
                        logger(f"[Directory Traversal] {detail}")
                    found.append(build_finding("Directory Traversal", detail))
                    return found

    for payload in DIR_TRAVERSAL_PAYLOADS:
        try:
            test_url = append_path(url, payload)
            resp = make_request(test_url)
        except requests.RequestException:
            continue

        text = resp.text or ""
        for pattern in traversal_indicators:
            if re.search(pattern, text, re.IGNORECASE):
                detail = f"System file disclosure via URL path traversal with payload `{payload}`."
                if logger:
                    logger(f"[Directory Traversal] {detail}")
                found.append(build_finding("Directory Traversal", detail))
                return found

    return found


# ==========================================
# PDF REPORT GENERATOR & EMAIL DELIVERY
# ==========================================
def draw_wrapped_text(c, text, x, y, max_chars=88, line_height=14, page_height=842):
    words = text.split()
    line = ""
    for word in words:
        candidate = f"{line} {word}".strip()
        if len(candidate) > max_chars:
            c.drawString(x, y, line)
            y -= line_height
            line = word
            if y < 50:
                c.showPage()
                c.setFont("Helvetica", 10)
                y = page_height - 50
        else:
            line = candidate
    if line:
        c.drawString(x, y, line)
        y -= line_height
    return y


def generate_pdf_report(findings, target_url):
    os.makedirs("reports", exist_ok=True)
    report_name = os.path.join(
        "reports",
        f"Vulnerability_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
    )
    c = canvas.Canvas(report_name, pagesize=A4)
    _, height = A4

    c.setFont("Helvetica-Bold", 16)
    c.drawString(40, height - 50, "Automated Web Vulnerability Assessment Report")

    c.setFont("Helvetica", 10)
    c.drawString(40, height - 72, f"Target URL: {target_url}")
    c.drawString(
        40, height - 87, f"Scan Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    )
    c.drawString(40, height - 102, f"Total Findings: {len(findings)}")
    c.line(40, height - 112, 555, height - 112)

    y = height - 135
    if not findings:
        c.setFont("Helvetica", 11)
        c.drawString(40, y, "No vulnerabilities were identified during this automated scan.")
    else:
        for idx, item in enumerate(findings, 1):
            if y < 110:
                c.showPage()
                y = height - 50

            c.setFont("Helvetica-Bold", 11)
            c.drawString(
                40, y, f"{idx}. [{item['severity'].upper()}] {item['category']}"
            )
            y -= 16

            c.setFont("Helvetica", 10)
            y = draw_wrapped_text(
                c, f"Finding: {item['detail']}", 52, y, page_height=height
            )
            c.setFont("Helvetica-Oblique", 9.5)
            y = draw_wrapped_text(
                c,
                f"Remediation: {item['remediation']}",
                52,
                y,
                page_height=height,
            )
            y -= 10

    c.save()
    return report_name


def send_pdf_report(
    pdf_path,
    smtp_from,
    smtp_pass,
    recipient_email,
    smtp_host="smtp.gmail.com",
    smtp_port=587,
):
    if not pdf_path or not os.path.exists(pdf_path):
        return False, f"PDF report not found at: {pdf_path}"

    try:
        msg = MIMEMultipart()
        msg["From"] = smtp_from
        msg["To"] = recipient_email
        msg["Subject"] = "Automated Vulnerability Scanner Report"
        msg.attach(
            MIMEText(
                "Please find attached the automated web vulnerability assessment report.",
                "plain",
            )
        )

        with open(pdf_path, "rb") as f:
            part = MIMEBase("application", "pdf")
            part.set_payload(f.read())
        encoders.encode_base64(part)
        part.add_header(
            "Content-Disposition",
            f'attachment; filename="{os.path.basename(pdf_path)}"',
        )
        msg.attach(part)

        server = None
        try:
            server = smtplib.SMTP(smtp_host, smtp_port, timeout=30)
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(smtp_from, smtp_pass)
        except Exception as e_starttls:
            try:
                if server:
                    server.quit()
                server = smtplib.SMTP_SSL(smtp_host, 465, timeout=30)
                server.ehlo()
                server.login(smtp_from, smtp_pass)
            except Exception as e_ssl:
                return (
                    False,
                    f"SMTP login failed. STARTTLS: {e_starttls} | SSL: {e_ssl}",
                )

        try:
            server.sendmail(smtp_from, [recipient_email], msg.as_string())
        finally:
            server.quit()

        return True, f"PDF report emailed successfully to {recipient_email}."
    except Exception as e:
        return False, f"Failed to send email: {e}"


# ==========================================
# STREAMLIT USER INTERFACE
# ==========================================
st.set_page_config(page_title="Automated Vulnerability Scanner", layout="wide")

st.markdown(
    """
    <style>
    .stButton>button {
        background-color: #2563eb;
        color: white;
        font-size: 16px;
        padding: 10px 20px;
        border-radius: 8px;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

st.title("Automated Web Vulnerability Scanner")
st.caption("OWASP Top 10 Baseline Detection • Severity & Remediation PDF Reports • Email Alerts")
st.markdown("---")

with st.sidebar:
    st.header("Scan Settings")
    permission = st.checkbox(
        "I have written authorization to scan this target", value=False
    )

    with st.expander("Enabled Vulnerability Modules", expanded=True):
        enable_headers = st.checkbox("Security Headers", value=True)
        enable_cookies = st.checkbox("Cookie Security", value=True)
        enable_sqli = st.checkbox("SQL Injection (SQLi)", value=True)
        enable_xss = st.checkbox("Cross-Site Scripting (XSS)", value=True)
        enable_redirect = st.checkbox("Open Redirect", value=True)
        enable_cmd = st.checkbox("Command Injection", value=True)
        enable_dirtrav = st.checkbox("Directory Traversal", value=True)

    st.markdown("---")
    st.header("SMTP Email Alerts")
    smtp_from = st.text_input("Sender Email", placeholder="your-email@gmail.com")
    smtp_pass = st.text_input("SMTP / App Password", type="password")
    st.caption("For Gmail, use a 16-character Google App Password with 2FA enabled.")

    st.markdown("---")
    st.caption("Disclaimer: Only scan targets you own or have explicit written permission to test.")

col1, col2 = st.columns([3, 1])
with col1:
    target_url = st.text_input("Target URL", placeholder="http://testphp.vulnweb.com")
with col2:
    st.write("")
    st.write("")
    run_scan = st.button("Start Scan", use_container_width=True)

recipient_email = st.text_input("Report Recipient Email (Optional)", "")
st.markdown("---")

for key, default in [
    ("last_vulns", []),
    ("last_pdf", None),
    ("last_target", None),
    ("logs", []),
    ("last_scan_time", None),
]:
    if key not in st.session_state:
        st.session_state[key] = default


def log(msg):
    timestamp = datetime.now().strftime("%H:%M:%S")
    st.session_state.logs.append(f"[{timestamp}] {msg}")
    if len(st.session_state.logs) > 300:
        st.session_state.logs = st.session_state.logs[-300:]


if run_scan:
    st.session_state.logs = []

    if not permission:
        st.error("Authorization required: Confirm you have written permission before scanning.")
    elif not target_url or not target_url.startswith(("http://", "https://")):
        st.error("Invalid URL: Please enter a valid URL starting with http:// or https://")
    else:
        st.info(f"Scanning target: {target_url}")
        log(f"Starting scan on {target_url}")
        start_time = time.time()
        vulnerabilities = []

        try:
            baseline_resp = make_request(target_url)
            baseline_resp.raise_for_status()
            log(f"Connected to target (HTTP {baseline_resp.status_code})")
        except Exception as e:
            st.error(f"Connection failed: {e}")
            log(f"ERROR: Could not fetch target: {e}")
            st.stop()

        checks = [
            (enable_headers, "Checking security headers...", lambda: check_security_headers(baseline_resp, target_url)),
            (enable_cookies, "Auditing cookie flags...", lambda: scan_insecure_cookies(baseline_resp, target_url)),
            (enable_sqli, "Testing for SQL Injection...", lambda: scan_sql_injection(target_url, baseline_resp, logger=log)),
            (enable_xss, "Testing for Cross-Site Scripting (XSS)...", lambda: scan_xss(target_url, logger=log)),
            (enable_redirect, "Testing for Open Redirects...", lambda: scan_open_redirect(target_url, logger=log)),
            (enable_cmd, "Testing for Command Injection...", lambda: scan_cmd_injection(target_url, baseline_resp, logger=log)),
            (enable_dirtrav, "Testing for Directory Traversal...", lambda: scan_dir_traversal(target_url, logger=log)),
        ]

        active_checks = [c for c in checks if c[0]]
        progress = st.progress(0)

        for idx, (_, status_msg, fn) in enumerate(active_checks, 1):
            log(status_msg)
            vulnerabilities.extend(fn())
            progress.progress(idx / max(1, len(active_checks)))

        vulnerabilities = dedupe_findings(vulnerabilities)
        elapsed = time.time() - start_time
        log(f"Scan completed in {elapsed:.1f}s ({len(vulnerabilities)} findings)")

        st.markdown("---")
        if vulnerabilities:
            st.error(f"Detected {len(vulnerabilities)} Vulnerability/ies")
            for i, v in enumerate(vulnerabilities, 1):
                with st.expander(f"{i}. [{v['severity']}] {v['category']} — {v['detail']}", expanded=True):
                    st.markdown(f"**Remediation:** {v['remediation']}")
        else:
            st.success("No vulnerabilities detected by automated baseline checks.")

        st.session_state.last_vulns = vulnerabilities
        st.session_state.last_target = target_url
        st.session_state.last_scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        with st.spinner("Generating PDF report..."):
            pdf_path = generate_pdf_report(vulnerabilities, target_url)
            st.session_state.last_pdf = pdf_path
            with open(pdf_path, "rb") as f:
                st.download_button(
                    "Download PDF Security Report",
                    data=f.read(),
                    file_name=os.path.basename(pdf_path),
                    mime="application/pdf",
                    use_container_width=True,
                )
            log(f"PDF report saved: {pdf_path}")

st.markdown("---")
st.subheader("Email Security Report")

if st.session_state.get("last_pdf"):
    st.info(f"Latest report ready: `{os.path.basename(st.session_state.last_pdf)}`")
    col_e1, col_e2 = st.columns([1, 3])
    with col_e1:
        send_now = st.button("Send Email", use_container_width=True)
    with col_e2:
        manual_recipient = st.text_input("Recipient Email", placeholder="security-team@example.com")

    if send_now:
        recipient = (manual_recipient.strip() or recipient_email or "").strip()
        if not recipient:
            st.error("Please enter a recipient email address.")
        elif not smtp_from or not smtp_pass:
            st.warning("Please configure Sender Email and App Password in the sidebar.")
        else:
            with st.spinner("Sending email..."):
                ok, msg = send_pdf_report(st.session_state.last_pdf, smtp_from, smtp_pass, recipient)
                if ok:
                    st.success(msg)
                    log(msg)
                else:
                    st.error(msg)
                    log(msg)
else:
    st.info("Run a scan first to generate a PDF report.")

st.markdown("---")
col_log, col_stats = st.columns([2, 1])

with col_log:
    st.subheader("Execution Log")
    if st.session_state.logs:
        st.text_area(
            "Scan Logs",
            value="\n".join(st.session_state.logs[-50:]),
            height=280,
            disabled=True,
            label_visibility="collapsed",
        )
    else:
        st.info("No scan logs yet.")

with col_stats:
    st.subheader("Last Scan Summary")
    st.metric("Target", st.session_state.get("last_target") or "—")
    st.metric("Timestamp", st.session_state.get("last_scan_time") or "—")
    st.metric("Total Findings", len(st.session_state.get("last_vulns", [])))

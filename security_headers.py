"""
Security Headers Analyzer
-------------------------
Analyzes HTTP security headers against OWASP recommendations.

Install:  pip install -r requirements.txt
Run:      streamlit run security_headers.py
Access:   http://localhost:8501
"""

import streamlit as st
import requests
import urllib3
import json
from urllib.parse import urlparse
import datetime
from datetime import datetime as dt
import io
import sqlite3
import concurrent.futures
import pandas as pd

try:
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False

# Suppress insecure request warnings for verify=False
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DB_PATH = "scan_history.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            domain      TEXT NOT NULL,
            url         TEXT NOT NULL,
            score       INTEGER NOT NULL,
            grade       TEXT NOT NULL,
            present     INTEGER NOT NULL,
            missing     INTEGER NOT NULL,
            results_json TEXT NOT NULL,
            scanned_at  TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

# Initialize DB at the top level
init_db()

def save_scan(url: str, score: int, grade: str, present: int, missing: int, results: list):
    domain = urlparse(url).netloc or url
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """INSERT INTO scans
           (domain, url, score, grade, present, missing, results_json, scanned_at)
           VALUES (?,?,?,?,?,?,?,?)""",
        (domain, url, score, grade, present, missing, json.dumps(results), dt.utcnow().strftime("%Y-%m-%d %H:%M:%S"))
    )
    conn.commit()
    conn.close()

def get_scan_history(domain: str = None, limit: int = 50) -> list[dict]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    if domain:
        rows = conn.execute(
            """SELECT * FROM scans WHERE domain = ?
               ORDER BY scanned_at DESC LIMIT ?""",
            (domain, limit)
        ).fetchall()
    else:
        rows = conn.execute(
            """SELECT * FROM scans
               ORDER BY scanned_at DESC LIMIT ?""",
            (limit,)
        ).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def get_all_domains() -> list[str]:
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute("SELECT DISTINCT domain FROM scans ORDER BY domain").fetchall()
    conn.close()
    return [r[0] for r in rows]

def delete_domain_history(domain: str):
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DELETE FROM scans WHERE domain = ?", (domain,))
    conn.commit()
    conn.close()

HEADERS = {
    "Content-Security-Policy": {
        "description": "Prevents XSS and data injection attacks by controlling which resources the browser can load.",
        "weight": 25,
        "risk": "critical",
        "check": "present",
        "remediation": "Add CSP header: Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none';",
    },
    "Strict-Transport-Security": {
        "description": "Forces HTTPS connections and prevents SSL stripping.",
        "weight": 20,
        "risk": "high",
        "check": "present",
        "remediation": "Add HSTS: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    },
    "X-Frame-Options": {
        "description": "Prevents clickjacking by controlling iframe embedding.",
        "weight": 15,
        "risk": "medium",
        "check": "present",
        "remediation": "Add: X-Frame-Options: DENY or SAMEORIGIN",
    },
    "X-Content-Type-Options": {
        "description": "Prevents MIME-type sniffing attacks.",
        "weight": 10,
        "risk": "medium",
        "check": "value",
        "expected": "nosniff",
        "remediation": "Add: X-Content-Type-Options: nosniff",
    },
    "Referrer-Policy": {
        "description": "Controls how much referrer info is sent with requests.",
        "weight": 10,
        "risk": "low",
        "check": "present",
        "remediation": "Add: Referrer-Policy: strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "description": "Restricts access to browser APIs (camera, mic, GPS).",
        "weight": 10,
        "risk": "low",
        "check": "present",
        "remediation": "Add: Permissions-Policy: geolocation=(), microphone=(), camera=()",
    },
    "X-XSS-Protection": {
        "description": "Legacy XSS filter for older browsers.",
        "weight": 5,
        "risk": "low",
        "check": "value",
        "expected": "1; mode=block",
        "remediation": "Add: X-XSS-Protection: 1; mode=block",
    },
    "Cache-Control": {
        "description": "Prevents sensitive data from being cached.",
        "weight": 5,
        "risk": "low",
        "check": "present",
        "remediation": "Add: Cache-Control: no-store, no-cache, must-revalidate",
    },
}

OWASP_MAPPING = {
    "Content-Security-Policy": {
        "id": "A03:2021",
        "name": "Injection",
        "url": "https://owasp.org/Top10/A03_2021-Injection/",
        "reason": "Missing CSP allows attackers to inject malicious scripts (XSS), directly enabling injection attacks.",
    },
    "Strict-Transport-Security": {
        "id": "A02:2021",
        "name": "Cryptographic Failures",
        "url": "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
        "reason": "Without HSTS, connections can be downgraded to HTTP, exposing data in transit.",
    },
    "X-Frame-Options": {
        "id": "A04:2021",
        "name": "Insecure Design",
        "url": "https://owasp.org/Top10/A04_2021-Insecure_Design/",
        "reason": "Missing clickjacking protection allows attackers to trick users into unintended actions via iframes.",
    },
    "X-Content-Type-Options": {
        "id": "A05:2021",
        "name": "Security Misconfiguration",
        "url": "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
        "reason": "Without nosniff, browsers may execute files as a different MIME type, enabling attacks.",
    },
    "Referrer-Policy": {
        "id": "A01:2021",
        "name": "Broken Access Control",
        "url": "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
        "reason": "Leaking referrer URLs can expose sensitive paths, session tokens, or internal URLs to third parties.",
    },
    "Permissions-Policy": {
        "id": "A05:2021",
        "name": "Security Misconfiguration",
        "url": "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
        "reason": "Without Permissions-Policy, any script can access camera, microphone, and geolocation APIs.",
    },
    "X-XSS-Protection": {
        "id": "A03:2021",
        "name": "Injection",
        "url": "https://owasp.org/Top10/A03_2021-Injection/",
        "reason": "Provides legacy XSS protection for older browsers that do not support CSP.",
    },
    "Cache-Control": {
        "id": "A02:2021",
        "name": "Cryptographic Failures",
        "url": "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
        "reason": "Without cache control, sensitive data may be stored in browser or proxy caches.",
    },
}

INSECURE_HEADERS = {
    "Server": "Reveals server software and version to attackers.",
    "X-Powered-By": "Reveals backend technology stack.",
    "X-AspNet-Version": "Reveals ASP.NET version.",
    "X-AspNetMvc-Version": "Reveals ASP.NET MVC version.",
}

def fetch_headers(url: str, timeout: int = 10, allow_redirects: bool = True) -> dict:
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url
    
    result = {
        "url": url,
        "status_code": None,
        "headers": {},
        "redirect_chain": [],
        "response_time_ms": 0.0,
        "error": None
    }
    
    try:
        start_time = dt.now()
        response = requests.get(url, timeout=timeout, allow_redirects=allow_redirects, verify=False)
        end_time = dt.now()
        
        result["url"] = response.url
        result["status_code"] = response.status_code
        result["headers"] = {k.lower(): v for k, v in response.headers.items()}
        result["redirect_chain"] = [r.url for r in response.history]
        result["response_time_ms"] = (end_time - start_time).total_seconds() * 1000
    except requests.exceptions.RequestException as e:
        result["error"] = str(e)
    except Exception as e:
        result["error"] = f"An unexpected error occurred: {str(e)}"
        
    return result

def analyze_headers(headers: dict) -> dict:
    analysis = {
        "results": [],
        "insecure_found": [],
        "score": 0,
        "grade": "F",
        "total_weight": 0,
    }
    
    for header_name, config in HEADERS.items():
        analysis["total_weight"] += config["weight"]
        header_lower = header_name.lower()
        
        result_item = {
            "header": header_name,
            "status": "missing",
            "value": None,
            "description": config["description"],
            "risk": config["risk"],
            "weight": config["weight"],
            "remediation": config["remediation"],
            "points_earned": 0
        }
        
        if header_lower in headers:
            result_item["value"] = headers[header_lower]
            
            if config["check"] == "present":
                result_item["status"] = "present"
                result_item["points_earned"] = config["weight"]
            elif config["check"] == "value":
                if headers[header_lower].lower() == config["expected"].lower():
                    result_item["status"] = "present"
                    result_item["points_earned"] = config["weight"]
                else:
                    result_item["status"] = "misconfigured"
        
        analysis["results"].append(result_item)
        analysis["score"] += result_item["points_earned"]
        
    for insecure_name, reason in INSECURE_HEADERS.items():
        insecure_lower = insecure_name.lower()
        if insecure_lower in headers:
            analysis["insecure_found"].append({
                "header": insecure_name,
                "value": headers[insecure_lower],
                "reason": reason
            })
            
    if analysis["score"] >= 90:
        analysis["grade"] = "A+"
    elif analysis["score"] >= 80:
        analysis["grade"] = "A"
    elif analysis["score"] >= 70:
        analysis["grade"] = "B"
    elif analysis["score"] >= 60:
        analysis["grade"] = "C"
    elif analysis["score"] >= 50:
        analysis["grade"] = "D"
    else:
        analysis["grade"] = "F"
        
    return analysis

def generate_pdf_report(url: str, result: dict, fetch_info: dict) -> bytes:
    if not REPORTLAB_AVAILABLE:
        return None
        
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    elements = []
    styles = getSampleStyleSheet()
    
    elements.append(Paragraph("Security Headers Analysis Report", styles['Title']))
    elements.append(Paragraph(f"URL: {url}", styles['Normal']))
    elements.append(Paragraph(f"Scan Date: {dt.now().strftime('%Y-%m-%d %H:%M:%S')}", styles['Normal']))
    
    grade_colors = {
        "A+": colors.HexColor("#16a34a"),
        "A": colors.HexColor("#16a34a"),
        "B": colors.HexColor("#d97706"),
        "C": colors.HexColor("#d97706"),
        "D": colors.HexColor("#dc2626"),
        "F": colors.HexColor("#dc2626")
    }
    g_color = grade_colors.get(result['grade'], colors.black)
    elements.append(Paragraph(f"<font color='{g_color.hexval()}'><b>Grade: {result['grade']}</b></font>", styles['Normal']))
    elements.append(Paragraph(f"Score: {result['score']}/100", styles['Normal']))
    elements.append(Spacer(1, 20))
    
    present_count = sum(1 for r in result["results"] if r["status"] == "present")
    missing_count = sum(1 for r in result["results"] if r["status"] == "missing")
    misc_count = sum(1 for r in result["results"] if r["status"] == "misconfigured")
    
    summary_data = [
        ["Total Headers Checked", len(HEADERS)],
        ["Present", present_count],
        ["Missing", missing_count],
        ["Misconfigured", misc_count],
        ["Insecure Headers Found", len(result["insecure_found"])]
    ]
    
    t_summary = Table(summary_data, colWidths=[200, 100])
    t_summary.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.lightgrey),
        ('GRID', (0,0), (-1,-1), 1, colors.black),
    ]))
    elements.append(t_summary)
    elements.append(Spacer(1, 20))
    
    results_data = [["Header Name", "Status", "Risk", "Points"]]
    for r in result["results"]:
        results_data.append([
            r["header"],
            r["status"].upper(),
            r["risk"].upper(),
            f"{r['points_earned']}/{r['weight']}"
        ])
        
    t_results = Table(results_data, colWidths=[200, 100, 100, 50])
    
    style_cmds = [
        ('BACKGROUND', (0,0), (-1,0), colors.grey),
        ('TEXTCOLOR', (0,0), (-1,0), colors.whitesmoke),
        ('GRID', (0,0), (-1,-1), 1, colors.black),
    ]
    
    for i, r in enumerate(result["results"]):
        row_idx = i + 1
        if r["status"] == "present":
            style_cmds.append(('TEXTCOLOR', (1, row_idx), (1, row_idx), colors.HexColor("#16a34a")))
        elif r["status"] == "missing":
            style_cmds.append(('TEXTCOLOR', (1, row_idx), (1, row_idx), colors.HexColor("#dc2626")))
        elif r["status"] == "misconfigured":
            style_cmds.append(('TEXTCOLOR', (1, row_idx), (1, row_idx), colors.HexColor("#d97706")))
            
    t_results.setStyle(TableStyle(style_cmds))
    elements.append(t_results)
    elements.append(Spacer(1, 20))
    
    if result["insecure_found"]:
        elements.append(Paragraph("Insecure Headers Found", styles['Heading2']))
        insecure_data = [["Header Name", "Value", "Reason"]]
        for inc in result["insecure_found"]:
            p_val = Paragraph(inc["value"], styles['Normal'])
            p_reason = Paragraph(inc["reason"], styles['Normal'])
            insecure_data.append([inc["header"], p_val, p_reason])
            
        t_insecure = Table(insecure_data, colWidths=[120, 180, 200])
        t_insecure.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.grey),
            ('TEXTCOLOR', (0,0), (-1,0), colors.whitesmoke),
            ('GRID', (0,0), (-1,-1), 1, colors.black),
            ('VALIGN', (0,0), (-1,-1), 'TOP')
        ]))
        elements.append(t_insecure)
        elements.append(Spacer(1, 20))
        
    elements.append(Paragraph("Remediation Section", styles['Heading2']))
    for r in result["results"]:
        if r["status"] != "present":
            elements.append(Paragraph(f"<b>{r['header']}</b> ({r['status']})", styles['Heading3']))
            elements.append(Paragraph(f"Fix: {r['remediation']}", styles['Normal']))
            elements.append(Spacer(1, 10))
            
    elements.append(Spacer(1, 30))
    elements.append(Paragraph("Generated by Security Headers Analyzer", styles['Italic']))
    
    doc.build(elements)
    
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes


def render_results(results: dict, target_url: str, fetch_info: dict = None):
    # 4 Metric cards
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Score", f"{results['score']}/100")
    m2.metric("Grade", results['grade'])
    
    present_c = sum(1 for r in results["results"] if r["status"] == "present")
    missing_c = sum(1 for r in results["results"] if r["status"] == "missing")
    
    m3.metric("Headers Present", present_c)
    m4.metric("Headers Missing", missing_c)
    
    # Grade banner
    grade_color_map = {
        "A+": "#16a34a",
        "A": "#16a34a",
        "B": "#d97706",
        "C": "#d97706",
        "D": "#dc2626",
        "F": "#dc2626"
    }
    grade_color = grade_color_map.get(results['grade'], "black")
    
    banner_msg = "SECURE"
    if results['grade'] in ['B', 'C']:
        banner_msg = "NEEDS IMPROVEMENT"
    elif results['grade'] in ['D', 'F']:
        banner_msg = "INSECURE"
        
    st.markdown(f"""
    <div style="background-color: {grade_color}; color: white; padding: 15px; border-radius: 5px; text-align: center; font-weight: bold; font-size: 24px; margin-bottom: 20px;">
        {banner_msg}
    </div>
    """, unsafe_allow_html=True)
    
    rescan_col, _ = st.columns([1, 3])
    with rescan_col:
        rescan_btn = st.button(
            "Rescan & Compare with Previous",
            type="secondary",
            help="Rescan the same URL and show what changed",
            key=f"rescan_{target_url}"
        )
        
    if rescan_btn:
        domain = urlparse(target_url).netloc or target_url
        history = get_scan_history(domain, limit=1)
        
        with st.spinner(f"Refetching headers from {target_url}..."):
            new_fetch_info = fetch_headers(target_url, 10, True)
            if not new_fetch_info.get("error"):
                new_results = analyze_headers(new_fetch_info["headers"])
                new_present = sum(1 for r in new_results["results"] if r["status"] == "present")
                new_missing = sum(1 for r in new_results["results"] if r["status"] == "missing")
                
                save_scan(
                    url=new_fetch_info["url"],
                    score=new_results["score"],
                    grade=new_results["grade"],
                    present=new_present,
                    missing=new_missing,
                    results=new_results["results"]
                )
                
                if not history:
                    st.info("No previous scan found for this domain. This scan has been saved — rescan later to see changes.")
                else:
                    prev = history[0]
                    prev_results_data = json.loads(prev["results_json"])
                    
                    st.subheader("Changes Since Last Scan")
                    st.caption(f"Comparing: {prev['scanned_at']} → just now")
                    
                    c_imp, c_reg, c_unch = st.columns(3)
                    
                    improved = []
                    regressed = []
                    unchanged = 0
                    
                    prev_map = {r["header"]: r["status"] for r in prev_results_data}
                    for new_r in new_results["results"]:
                        old_status = prev_map.get(new_r["header"], "missing")
                        new_status = new_r["status"]
                        
                        if old_status != "present" and new_status == "present":
                            improved.append(new_r["header"])
                        elif old_status == "present" and new_status != "present":
                            regressed.append(new_r["header"])
                        else:
                            unchanged += 1
                            
                    with c_imp:
                        st.markdown("**IMPROVED**")
                        for h in improved:
                            st.success(f"{h} (Fixed ✅)")
                    with c_reg:
                        st.markdown("**REGRESSED**")
                        for h in regressed:
                            st.error(f"{h} (Broken ❌)")
                    with c_unch:
                        st.markdown("**UNCHANGED**")
                        st.caption(f"{unchanged} headers unchanged")
                        
                    score_diff = new_results["score"] - prev["score"]
                    if score_diff > 0:
                        st.success(f"Score improved by +{score_diff} points ({prev['score']} → {new_results['score']})")
                    elif score_diff < 0:
                        st.error(f"Score dropped by {abs(score_diff)} points ({prev['score']} → {new_results['score']})")
                    else:
                        st.info(f"Score unchanged at {new_results['score']}/100")
                
                results = new_results
                fetch_info = new_fetch_info

    col_left, col_right = st.columns([3, 2])
    
    with col_left:
        st.subheader("Header Analysis")
        
        risk_emojis = {
            "critical": "🔴",
            "high": "🟠",
            "medium": "🟡",
            "low": "🔵"
        }
        
        status_emojis = {
            "present": "✅",
            "missing": "❌",
            "misconfigured": "⚠️"
        }
        
        for res in results["results"]:
            s_emoji = status_emojis.get(res["status"], "❓")
            r_emoji = risk_emojis.get(res["risk"], "⚪")
            
            with st.expander(f"{s_emoji} **{res['header']}** | {r_emoji} {res['risk'].capitalize()} | {res['points_earned']}/{res['weight']} pts"):
                if res.get("value"):
                    st.write(f"**Current Value:** `{res['value']}`")
                st.write(f"**Description:** {res['description']}")
                st.code(res['remediation'], language="http")
                
                mapping = OWASP_MAPPING.get(res['header'])
                if mapping and res["status"] != "present":
                    st.markdown("**OWASP Top 10 Reference:**")
                    st.markdown(f"🔗 [{mapping['id']} — {mapping['name']}]({mapping['url']})")
                    st.caption(mapping["reason"])
                
    with col_right:
        st.markdown("### Insecure Headers Found")
        if not results.get("insecure_found"):
            st.success("No information-leaking headers found")
        else:
            for inc in results["insecure_found"]:
                st.warning(f"**{inc['header']}**: {inc['value']}\n\n*Reason*: {inc['reason']}")
                
        if fetch_info:
            st.markdown("### Response Info")
            st.write(f"**Final URL:** {fetch_info['url']}")
            st.write(f"**Status Code:** {fetch_info['status_code']}")
            st.write(f"**Response Time:** {fetch_info['response_time_ms']:.0f} ms")
            if fetch_info.get("redirect_chain"):
                st.write("**Redirects:**")
                for rd in fetch_info["redirect_chain"]:
                    st.write(f"- {rd}")
        
        st.markdown("### Score Breakdown")
        st.progress(results["score"] / 100)
        for res in results["results"]:
            st.write(f"{res['header']}: {res['points_earned']}/{res['weight']}")
            
    st.subheader("OWASP Top 10 Impact")
    st.caption("Missing headers expose your application to these OWASP Top 10 vulnerabilities:")
    missing_headers = [r["header"] for r in results["results"] if r["status"] != "present"]
    owasp_hits = {}
    for h in missing_headers:
        mapping = OWASP_MAPPING.get(h)
        if mapping:
            cat_id = mapping["id"]
            if cat_id not in owasp_hits:
                owasp_hits[cat_id] = {
                    "name": mapping["name"],
                    "url": mapping["url"],
                    "headers": []
                }
            owasp_hits[cat_id]["headers"].append(h)

    if not owasp_hits:
        st.success("No OWASP Top 10 categories exposed by header issues.")
    else:
        for cat_id, info in owasp_hits.items():
            with st.expander(f"⚠️ {cat_id} — {info['name']}"):
                st.markdown(f"[View OWASP Reference]({info['url']})")
                st.markdown("**Exposed by missing headers:**")
                for h in info["headers"]:
                    st.markdown(f"  - `{h}`")
                    
    st.subheader("Remediation Checklist")
    issues_found = [r for r in results["results"] if r["status"] != "present"]
    if issues_found:
        st.write("Copy and add to your web server config:")
        for issue in issues_found:
            st.code(issue["remediation"], language="http")
    else:
        st.success("All security headers are properly configured!")
        
    st.subheader("Export Reports")
    d_col1, d_col2 = st.columns(2)
    
    domain = urlparse(target_url).netloc
    date_str = dt.now().strftime('%Y%m%d_%H%M%S')
    
    with d_col1:
        json_report = {
            "url": target_url,
            "scan_date": dt.now().isoformat(),
            "score": results["score"],
            "grade": results["grade"],
            "results": results["results"],
            "insecure_headers": results.get("insecure_found", [])
        }
        if fetch_info:
            json_report["response_info"] = {
                "status_code": fetch_info.get("status_code"),
                "response_time_ms": fetch_info.get("response_time_ms"),
                "redirects": fetch_info.get("redirect_chain", [])
            }
        st.download_button(
            "Download JSON Report",
            data=json.dumps(json_report, indent=2),
            file_name=f"headers_{domain}_{date_str}.json",
            mime="application/json",
            key=f"dl_json_{target_url}_{date_str}"
        )
        
    with d_col2:
        if fetch_info:
            pdf_data = generate_pdf_report(target_url, results, fetch_info)
            if pdf_data:
                st.download_button(
                    "Download PDF Report",
                    data=pdf_data,
                    file_name=f"headers_{domain}_{date_str}.pdf",
                    mime="application/pdf",
                    key=f"dl_pdf_{target_url}_{date_str}"
                )
            else:
                st.info("Install reportlab for PDF export: pip install reportlab")

st.set_page_config(page_title="Security Headers Analyzer", page_icon="🔒", layout="wide")

st.title("🔒 Security Headers Analyzer")
st.caption("Analyze HTTP security headers against OWASP recommendations")

with st.sidebar:
    st.header("Scan History")

    domains = get_all_domains()
    if not domains:
        st.caption("No scans yet. Analyze a URL to start.")
    else:
        selected_domain = st.selectbox("View history for domain:", options=["All domains"] + domains)

        domain_filter = None if selected_domain == "All domains" else selected_domain
        history = get_scan_history(domain_filter, limit=20)

        if history:
            df = pd.DataFrame(history)
            df["scanned_at"] = pd.to_datetime(df["scanned_at"])
            df = df.sort_values("scanned_at")

            st.subheader("Score Trend")
            st.line_chart(df.set_index("scanned_at")["score"], use_container_width=True)

            st.subheader("Past Scans")
            for h in history[:10]:
                grade_emoji = "🟢" if h["grade"] in ("A+","A") else "🟡" if h["grade"] in ("B","C") else "🔴"
                cols = st.columns([3, 1])
                with cols[0]:
                    st.caption(f"{grade_emoji} {h['grade']} — {h['score']}/100 | {h['scanned_at'][:16]}")
                with cols[1]:
                    if st.button("Load", key=f"load_{h['id']}"):
                        st.session_state["loaded_scan"] = h
                        st.session_state["loaded_scan_url"] = h["url"]
                        st.rerun()

            if selected_domain != "All domains":
                if st.button(f"Clear history for {selected_domain}", type="secondary"):
                    delete_domain_history(selected_domain)
                    st.rerun()

mode = st.radio("Mode", options=["Single URL", "Compare Two URLs", "Bulk Scan"], horizontal=True, label_visibility="collapsed")

if mode == "Single URL":
    col_url, col_timeout, col_redirect, col_button = st.columns([4, 2, 2, 2])
    
    with col_url:
        target_url = st.text_input("Target URL", placeholder="https://example.com", label_visibility="collapsed")
    with col_timeout:
        timeout_val = st.number_input("Timeout (seconds)", min_value=3, max_value=30, value=10)
    with col_redirect:
        follow_redirects = st.checkbox("Follow redirects", value=True)
    with col_button:
        st.write("")
        analyze_btn = st.button("Analyze Headers", type="primary", use_container_width=True)
        
    if analyze_btn and target_url:
        st.session_state.pop("loaded_scan", None)
        with st.spinner(f"Fetching headers from {target_url}..."):
            fetch_info = fetch_headers(target_url, timeout_val, follow_redirects)
            
        if fetch_info.get("error"):
            st.error(f"Error fetching URL: {fetch_info['error']}")
        else:
            results = analyze_headers(fetch_info["headers"])
            present_c = sum(1 for r in results["results"] if r["status"] == "present")
            missing_c = sum(1 for r in results["results"] if r["status"] == "missing")
            
            save_scan(
                url=fetch_info["url"],
                score=results["score"],
                grade=results["grade"],
                present=present_c,
                missing=missing_c,
                results=results["results"]
            )
            st.toast("Scan saved to history", icon="💾")
            
            render_results(results, target_url, fetch_info)
            
    elif st.session_state.get("loaded_scan"):
        loaded = st.session_state["loaded_scan"]
        st.info(f"Showing historical scan from {loaded['scanned_at'][:16]} — Score: {loaded['score']}/100 ({loaded['grade']})")
        loaded_results_list = json.loads(loaded["results_json"])
        loaded_results = {
            "results": loaded_results_list,
            "score": loaded["score"],
            "grade": loaded["grade"],
            "insecure_found": []
        }
        render_results(loaded_results, loaded["url"])

elif mode == "Compare Two URLs":
    col_a, col_b = st.columns(2)
    with col_a:
        url_a = st.text_input("URL A", placeholder="https://site-a.com", key="url_a")
        st.caption("e.g. your production site")
    with col_b:
        url_b = st.text_input("URL B", placeholder="https://site-b.com", key="url_b")
        st.caption("e.g. your staging site")

    compare_btn = st.button("Compare Headers", type="primary", use_container_width=True)

    if compare_btn and url_a and url_b:
        with st.spinner("Scanning both URLs..."):
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
                f_a = executor.submit(fetch_headers, url_a, 10, True)
                f_b = executor.submit(fetch_headers, url_b, 10, True)
                fetch_a = f_a.result()
                fetch_b = f_b.result()

        if fetch_a.get("error"):
            st.error(f"Error fetching URL A: {fetch_a['error']}")
        elif fetch_b.get("error"):
            st.error(f"Error fetching URL B: {fetch_b['error']}")
        else:
            res_a = analyze_headers(fetch_a["headers"])
            res_b = analyze_headers(fetch_b["headers"])

            save_scan(fetch_a["url"], res_a["score"], res_a["grade"], sum(1 for r in res_a["results"] if r["status"] == "present"), sum(1 for r in res_a["results"] if r["status"] == "missing"), res_a["results"])
            save_scan(fetch_b["url"], res_b["score"], res_b["grade"], sum(1 for r in res_b["results"] if r["status"] == "present"), sum(1 for r in res_b["results"] if r["status"] == "missing"), res_b["results"])

            c_a, c_b = st.columns(2)
            with c_a:
                st.metric("Score A", f"{res_a['score']}/100", res_a['grade'])
                for r in res_a["results"]:
                    emoji = "✅" if r["status"] == "present" else "❌" if r["status"] == "missing" else "⚠️"
                    st.write(f"{emoji} {r['header']} ({r['points_earned']} pts)")
            with c_b:
                st.metric("Score B", f"{res_b['score']}/100", res_b['grade'])
                for r in res_b["results"]:
                    emoji = "✅" if r["status"] == "present" else "❌" if r["status"] == "missing" else "⚠️"
                    st.write(f"{emoji} {r['header']} ({r['points_earned']} pts)")

            st.subheader("Diff Summary")
            diff_data = []
            map_a = {r["header"]: r["status"] for r in res_a["results"]}
            map_b = {r["header"]: r["status"] for r in res_b["results"]}
            for h in HEADERS.keys():
                s_a = map_a.get(h, "missing")
                s_b = map_b.get(h, "missing")
                
                disp_a = "✅ Present" if s_a == "present" else "❌ Missing" if s_a == "missing" else "⚠️ Misc"
                disp_b = "✅ Present" if s_b == "present" else "❌ Missing" if s_b == "missing" else "⚠️ Misc"
                
                if s_a == "present" and s_b != "present":
                    winner = "A 🏆"
                elif s_b == "present" and s_a != "present":
                    winner = "B 🏆"
                elif s_a == "present" and s_b == "present":
                    winner = "Tie ✅"
                else:
                    winner = "Both missing ❌"
                    
                diff_data.append({"Header name": h, "URL A status": disp_a, "URL B status": disp_b, "Winner": winner})
                
            st.dataframe(pd.DataFrame(diff_data), use_container_width=True)

            if res_a["score"] > res_b["score"]:
                st.success(f"URL A wins: {res_a['score']} vs {res_b['score']}")
            elif res_b["score"] > res_a["score"]:
                st.success(f"URL B wins: {res_b['score']} vs {res_a['score']}")
            else:
                st.info("Tie! Both sites score equally.")

elif mode == "Bulk Scan":
    st.subheader("Bulk URL Scanner")
    st.caption("Upload a .txt or .csv file — one URL per line")

    uploaded = st.file_uploader("Upload URL list", type=["txt","csv"], help="One URL per line. CSV: first column used as URL.")
    manual_input = st.text_area("Or paste URLs here (one per line):", height=150, placeholder="https://google.com\nhttps://github.com\nhttps://example.com")
    timeout_bulk = st.slider("Timeout per URL (seconds)", 3, 15, 8)
    max_workers = st.slider("Parallel workers", 1, 10, 5)

    bulk_btn = st.button("Start Bulk Scan", type="primary")

    if bulk_btn:
        urls = []
        if uploaded:
            if uploaded.name.endswith(".csv"):
                df_up = pd.read_csv(uploaded)
                if not df_up.empty:
                    urls.extend(df_up.iloc[:,0].dropna().astype(str).tolist())
            else:
                content = uploaded.getvalue().decode("utf-8")
                urls.extend([line.strip() for line in content.splitlines() if line.strip() and not line.strip().startswith("#")])
                
        if manual_input:
            urls.extend([line.strip() for line in manual_input.splitlines() if line.strip() and not line.strip().startswith("#")])

        urls = list(dict.fromkeys(urls))[:50]
        if not urls:
            st.error("No valid URLs provided.")
        else:
            if len(urls) == 50:
                st.warning("URL list capped at 50 to prevent overload.")

            progress_bar = st.progress(0)
            status_text = st.empty()
            results_data = []

            def process_url(u):
                fetch = fetch_headers(u, timeout_bulk, True)
                if fetch.get("error"):
                    return {"url": u, "domain": urlparse(u).netloc, "score": 0, "grade": "F", "present": 0, "missing": 0, "Critical Missing": "", "error": fetch["error"], "OWASP Categories": ""}
                res = analyze_headers(fetch["headers"])
                save_scan(fetch["url"], res["score"], res["grade"], sum(1 for r in res["results"] if r["status"] == "present"), sum(1 for r in res["results"] if r["status"] == "missing"), res["results"])
                
                missing_headers = [r["header"] for r in res["results"] if r["status"] != "present"]
                critical = [r["header"] for r in res["results"] if r["status"] != "present" and r["risk"] == "critical"]
                owasp_ids = set()
                for h in missing_headers:
                    if h in OWASP_MAPPING:
                        owasp_ids.add(OWASP_MAPPING[h]["id"])
                
                return {
                    "Domain": urlparse(fetch["url"]).netloc,
                    "Score": res["score"],
                    "Grade": res["grade"],
                    "Present": sum(1 for r in res["results"] if r["status"] == "present"),
                    "Missing": sum(1 for r in res["results"] if r["status"] == "missing"),
                    "Critical Missing": ", ".join(critical),
                    "Status": "OK",
                    "OWASP Categories": ", ".join(sorted(owasp_ids))
                }

            completed = 0
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
                futures = {executor.submit(process_url, u): u for u in urls}
                for future in concurrent.futures.as_completed(futures):
                    completed += 1
                    progress_bar.progress(completed / len(urls))
                    status_text.text(f"Scanned {completed}/{len(urls)}")
                    results_data.append(future.result())

            df_res = pd.DataFrame(results_data)
            
            def highlight_score(val):
                if pd.isna(val) or not isinstance(val, (int, float)): return ''
                if val >= 80: return 'background-color: #dcfce7; color: #166534'
                if val >= 60: return 'background-color: #fef08a; color: #854d0e'
                return 'background-color: #fee2e2; color: #991b1b'

            if 'Score' in df_res.columns:
                styled = df_res.style.map(highlight_score, subset=['Score'])
                st.dataframe(styled, use_container_width=True)

                c1, c2, c3, c4 = st.columns(4)
                c1.metric("Average Score", f"{df_res['Score'].mean():.1f}")
                c2.metric("A/A+ Grades", len(df_res[df_res['Grade'].isin(['A', 'A+'])]))
                c3.metric("F Grades", len(df_res[df_res['Grade'] == 'F']))
                
                all_missing = df_res['Missing'].sum()
                c4.metric("Total Headers Missing", all_missing)

                st.download_button(
                    "Download Results CSV",
                    data=df_res.to_csv(index=False),
                    file_name=f"bulk_scan_{dt.now().strftime('%Y%m%d_%H%M')}.csv",
                    mime="text/csv"
                )
            else:
                st.dataframe(df_res, use_container_width=True)

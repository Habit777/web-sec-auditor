import requests
import ssl
import socket
import json
import argparse
from datetime import datetime, timezone
from urllib.parse import urlparse

def check_ssl_expiry(hostname):
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                expiry_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
                days_left = (expiry_date - datetime.now(timezone.utc)).days
                return {
                    "valid": True,
                    "days_left": days_left,
                    "expiry_date": expiry_date.strftime('%Y-%m-%d')
                }
    except Exception as e:
        return {"valid": False, "error": str(e)}

def audit_single_target(url):
    if not url.startswith("http"):
        url = "https://" + url

    hostname = urlparse(url).netloc
    print(f"[*] Auditing: {url}")

    ssl_info = check_ssl_expiry(hostname)
    security_headers = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy"
    ]

    try:
        response = requests.get(url, timeout=10, headers={"User-Agent": "WebSecAuditor/1.0"})
        headers = {k.lower(): v for k, v in response.headers.items()}

        passed = 0
        header_status = {}
        for h in security_headers:
            if h.lower() in headers:
                header_status[h] = "Present"
                passed += 1
            else:
                header_status[h] = "Missing"

        cookie_issues = []
        for cookie in response.cookies:
            flags = []
            if not cookie.secure:
                flags.append("Missing Secure")
            if not cookie.has_nonstandard_attr('HttpOnly'):
                flags.append("Missing HttpOnly")
            if flags:
                cookie_issues.append({"name": cookie.name, "issues": flags})

        score = int((passed / len(security_headers)) * 100)
        ssl_days = ssl_info.get("days_left", "N/A") if ssl_info["valid"] else "Error"
        print(f"    -> HTTP: {response.status_code} | Score: {score}/100 | SSL Days Left: {ssl_days}")

        return {
            "target": response.url,
            "http_status": response.status_code,
            "server": headers.get("server", "Hidden"),
            "ssl": ssl_info,
            "score": score,
            "headers": header_status,
            "cookie_warnings": cookie_issues
        }
    except requests.exceptions.RequestException as e:
        print(f"    -> [!] Error: {e}")
        return {"target": url, "error": str(e)}

def generate_html_dashboard(data, html_file):
    rows = ""
    for item in data["results"]:
        if "error" in item:
            rows += f"<tr><td>{item['target']}</td><td colspan='4' style='color:#ff5252;'>Error: {item['error']}</td></tr>"
            continue

        score = item["score"]
        color = "#00e676" if score >= 80 else ("#ffca28" if score >= 50 else "#ff5252")
        ssl_days = f"{item['ssl'].get('days_left')} days" if item["ssl"].get("valid") else "Invalid"
        
        missing = [h for h, status in item["headers"].items() if status == "Missing"]
        missing_str = ", ".join(missing) if missing else "None (All Present)"

        rows += f"""
        <tr>
            <td><strong>{item['target']}</strong></td>
            <td>{item['http_status']}</td>
            <td style="color:{color}; font-weight:bold;">{score}/100</td>
            <td>{ssl_days}</td>
            <td style="font-size:0.9em;">{missing_str}</td>
        </tr>"""

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Web Security Audit Report</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #121212; color: #e0e0e0; padding: 20px; }}
        h2 {{ color: #00e676; margin-bottom: 5px; }}
        p {{ color: #aaaaaa; font-size: 0.9em; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 20px; background: #1e1e1e; border-radius: 8px; overflow: hidden; }}
        th, td {{ padding: 12px 15px; border-bottom: 1px solid #2c2c2c; text-align: left; }}
        th {{ background: #252525; color: #ffffff; text-transform: uppercase; font-size: 0.85em; }}
        tr:hover {{ background: #262626; }}
    </style>
</head>
<body>
    <h2>Defensive Security Audit Report</h2>
    <p><strong>Scan Time (UTC):</strong> {data['scan_time_utc']} | <strong>Targets Scanned:</strong> {data['total_targets']}</p>
    <table>
        <tr>
            <th>Target URL</th>
            <th>Status</th>
            <th>Security Score</th>
            <th>SSL Validity</th>
            <th>Missing Headers</th>
        </tr>
        {rows}
    </table>
</body>
</html>"""

    with open(html_file, "w") as out:
        out.write(html_content)
    print(f"[+] HTML Dashboard saved: {html_file}")

def main():
    parser = argparse.ArgumentParser(description="Defensive HTTP Header & SSL Security Auditor")
    parser.add_argument("-u", "--url", help="Audit a single domain or URL")
    parser.add_argument("-f", "--file", help="Path to a .txt file containing target domains")
    parser.add_argument("-o", "--output", default="audit_report.json", help="Output JSON filename")
    parser.add_argument("--html", action="store_true", help="Generate an HTML dashboard report")
    args = parser.parse_args()

    targets = []
    if args.url:
        targets.append(args.url.strip())
    if args.file:
        try:
            with open(args.file, "r") as f:
                targets.extend([line.strip() for line in f if line.strip()])
        except FileNotFoundError:
            print(f"[!] File not found: {args.file}")
            return

    if not targets:
        parser.print_help()
        return

    results = [audit_single_target(t) for t in targets]
    report_data = {
        "scan_time_utc": datetime.now(timezone.utc).isoformat(),
        "total_targets": len(results),
        "results": results
    }

    with open(args.output, "w") as out_file:
        json.dump(report_data, out_file, indent=4)
    print(f"\n[+] JSON Report saved: {args.output}")

    if args.html:
        html_filename = args.output.rsplit(".", 1)[0] + ".html"
        generate_html_dashboard(report_data, html_filename)

if __name__ == "__main__":
    main()

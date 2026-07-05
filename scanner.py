from modules.port_scanner import scan_port
from modules.banner_grabber import grab_banner
from modules.vulnerability_checker import check_vulnerabilities
from modules.web_analyzer import analyze_headers
import threading
from modules.report_generator import generate_report

target = input("Enter Target IP or Website: ")

open_ports = []

def worker(port):

    result = scan_port(target, port)

    if result:
        open_ports.append(result)

threads = []

for port in range(1,1001):

    t = threading.Thread(
        target=worker,
        args=(port,)
    )

    threads.append(t)
    t.start()

for t in threads:
    t.join()

print("\nOpen Ports Found\n")

for port, service in sorted(open_ports):

    print(f"{port} --> {service}")

print("\nBanner Information\n")

for port, service in sorted(open_ports):

    banner = grab_banner(target, port)

    if banner:
        print(f"{port}: {banner}")
web_issues = []

choice = input(
    "\nAnalyze Website Headers? (yes/no): "
)

if choice.lower() == "yes":

    url = input(
        "Enter Website URL: "
    )

    web_issues = analyze_headers(url)

    print("\nWeb Security Findings\n")

    for issue in web_issues:
        print("-", issue)
    issues = check_vulnerabilities(open_ports)
report_file = generate_report(
    target,
    open_ports,
    issues,
    web_issues
)

print(
    f"\nReport Saved: {report_file}"
)
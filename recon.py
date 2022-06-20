#!/usr/bin/env python3
"""
Bug Bounty Recon Toolkit
Automated reconnaissance for bug bounty programs
Author: Alex Chen <alex@kry3n.dev>
"""

import argparse
import subprocess
import json
import os
import sys
from pathlib import Path
from datetime import datetime


class Recon:
    def __init__(self, target, output_dir="results"):
        self.target = target
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        self.results = {
            "target": target,
            "timestamp": datetime.now().isoformat(),
            "subdomains": [],
            "live_hosts": [],
            "ports": [],
            "technologies": [],
        }

    def subdomain_enum(self):
        """Passive subdomain enumeration"""
        print(f"[*] Enumerating subdomains for {self.target}")

        sources = [
            f"curl -s 'https://api.threatminer.org/v2/host.php?q={self.target}&rt=1'",
            f"curl -s 'https://dns.bufferover.run/dns?q=.{self.target}'",
        ]

        subdomains = set()
        for source in sources:
            try:
                result = subprocess.run(
                    source, shell=True, capture_output=True, text=True, timeout=30
                )
                if result.returncode == 0:
                    data = json.loads(result.stdout)
                    if "records" in data:
                        subdomains.update(data["records"])
            except (json.JSONDecodeError, subprocess.TimeoutExpired):
                continue

        self.results["subdomains"] = sorted(subdomains)
        print(f"[+] Found {len(subdomains)} subdomains")

    def http_probe(self):
        """Check which hosts are alive"""
        print("[*] Probing live hosts...")

        alive = []
        for sub in self.results["subdomains"]:
            for scheme in ["https", "http"]:
                url = f"{scheme}://{sub}"
                try:
                    result = subprocess.run(
                        ["curl", "-sI", "-o", "/dev/null", "-w", "%{http_code}", url],
                        capture_output=True, text=True, timeout=10
                    )
                    if result.stdout.strip() not in ["000", "404"]:
                        alive.append(url)
                        print(f"  [+] {url} ({result.stdout.strip()})")
                except subprocess.TimeoutExpired:
                    continue

        self.results["live_hosts"] = alive
        print(f"[+] Found {len(alive)} live hosts")

    def tech_detect(self):
        """Technology detection via headers"""
        print("[*] Detecting technologies...")

        techs = set()
        for host in self.results["live_hosts"]:
            try:
                result = subprocess.run(
                    ["curl", "-sI", host],
                    capture_output=True, text=True, timeout=10
                )
                headers = result.stdout.lower()
                if "x-powered-by" in headers:
                    for line in headers.split("\n"):
                        if "x-powered-by" in line:
                            techs.add(line.split(":", 1)[1].strip())
                if "server" in headers:
                    for line in headers.split("\n"):
                        if line.startswith("server:"):
                            techs.add(line.split(":", 1)[1].strip())
            except subprocess.TimeoutExpired:
                continue

        self.results["technologies"] = sorted(techs)
        print(f"[+] Technologies: {', '.join(techs)}")

    def save_results(self):
        output_file = self.output_dir / f"{self.target}_recon.json"
        with open(output_file, "w") as f:
            json.dump(self.results, f, indent=2)
        print(f"[+] Results saved to {output_file}")

    def run(self):
        self.subdomain_enum()
        self.http_probe()
        self.tech_detect()
        self.save_results()


def main():
    parser = argparse.ArgumentParser(description="Bug Bounty Recon Toolkit")
    parser.add_argument("-t", "--target", required=True, help="Target domain")
    parser.add_argument("-o", "--output", default="results", help="Output directory")
    args = parser.parse_args()

    recon = Recon(args.target, args.output)
    recon.run()


if __name__ == "__main__":
    main()

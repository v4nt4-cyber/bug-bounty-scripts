#!/usr/bin/env python3
import argparse, subprocess, json, os
from pathlib import Path
from datetime import datetime

class Recon:
    def __init__(self, target, output_dir="results"):
        self.target = target
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        self.results = {"target": target, "timestamp": datetime.now().isoformat(), "subdomains": [], "live_hosts": []}

    def subdomain_enum(self):
        print(f"[*] Enumerating subdomains for {self.target}")
        subdomains = set()
        for source in [f"curl -s 'https://api.threatminer.org/v2/host.php?q={self.target}&rt=1'"]:
            try:
                result = subprocess.run(source, shell=True, capture_output=True, text=True, timeout=30)
                if result.returncode == 0:
                    data = json.loads(result.stdout)
                    if "records" in data:
                        subdomains.update(data["records"])
            except:
                continue
        self.results["subdomains"] = sorted(subdomains)
        print(f"[+] Found {len(subdomains)} subdomains")

    def save_results(self):
        output_file = self.output_dir / f"{self.target}_recon.json"
        with open(output_file, "w") as f:
            json.dump(self.results, f, indent=2)
        print(f"[+] Results saved to {output_file}")

def main():
    parser = argparse.ArgumentParser(description="Bug Bounty Recon Toolkit")
    parser.add_argument("-t", "--target", required=True, help="Target domain")
    args = parser.parse_args()
    recon = Recon(args.target)
    recon.subdomain_enum()
    recon.save_results()

if __name__ == "__main__":
    main()

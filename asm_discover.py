#!/usr/bin/env python3
"""Passive-first external asset discovery orchestrator.

The default mode queries passive data sources only. DNS validation and HTTP
metadata collection require explicit validation mode. This tool does not
brute-force DNS, scan ports, crawl applications, or run vulnerability templates.
"""

from __future__ import annotations

import argparse
import csv
import fnmatch
import json
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable


VERSION = "1.1.0"
SUPPORTED_SOURCES = ("subfinder", "amass", "findomain", "assetfinder", "certspotter")
HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_domain(value: str) -> str | None:
    value = value.strip().lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    if "://" in value:
        try:
            value = urllib.parse.urlsplit(value).hostname or ""
        except ValueError:
            return None
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return value if HOST_RE.fullmatch(value) else None


def belongs_to_root(host: str, root: str) -> bool:
    return host == root or host.endswith("." + root)


def is_excluded(host: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatchcase(host, pattern) for pattern in patterns)


def load_lines(path: Path | None) -> list[str]:
    if not path:
        return []
    return [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip() and not line.lstrip().startswith("#")]


def tool_version(name: str) -> str | None:
    executable = shutil.which(name)
    if not executable:
        return None
    for flag in ("-version", "--version", "version"):
        try:
            result = subprocess.run(
                [executable, flag],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        text = (result.stdout or result.stderr).strip()
        if text:
            return text.splitlines()[0][:300]
    return "installed; version unavailable"


@dataclass
class CollectorResult:
    source: str
    domain: str
    hosts: list[str] = field(default_factory=list)
    command: list[str] | None = None
    duration_seconds: float = 0.0
    return_code: int | None = None
    error: str | None = None


def collect_command(source: str, domain: str, timeout: int) -> CollectorResult:
    commands = {
        "subfinder": ["subfinder", "-d", domain, "-all", "-recursive", "-silent"],
        "amass": ["amass", "enum", "-passive", "-d", domain],
        "findomain": ["findomain", "-t", domain, "-q"],
        "assetfinder": ["assetfinder", "--subs-only", domain],
    }
    command = commands[source]
    executable = shutil.which(command[0])
    if not executable:
        return CollectorResult(source=source, domain=domain, command=command, error="tool not installed")
    command[0] = executable
    started = time.monotonic()
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return CollectorResult(
            source=source,
            domain=domain,
            command=command,
            duration_seconds=round(time.monotonic() - started, 3),
            error=f"collector timed out after {timeout}s",
        )
    except OSError as exc:
        return CollectorResult(source=source, domain=domain, command=command, error=str(exc))
    hosts = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    error = None
    if result.returncode != 0:
        error = (result.stderr.strip() or f"exit code {result.returncode}")[:1000]
    return CollectorResult(
        source=source,
        domain=domain,
        hosts=hosts,
        command=command,
        duration_seconds=round(time.monotonic() - started, 3),
        return_code=result.returncode,
        error=error,
    )


def collect_certspotter(domain: str, timeout: int) -> CollectorResult:
    query = urllib.parse.urlencode(
        {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
    )
    url = "https://api.certspotter.com/v1/issuances?" + query
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": f"asm-discover/{VERSION}"},
    )
    started = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.load(response)
        hosts = []
        for item in payload:
            hosts.extend(item.get("dns_names") or [])
        return CollectorResult(
            source="certspotter",
            domain=domain,
            hosts=hosts,
            command=[url],
            duration_seconds=round(time.monotonic() - started, 3),
            return_code=0,
        )
    except Exception as exc:  # network and JSON errors are recorded in the manifest
        return CollectorResult(
            source="certspotter",
            domain=domain,
            command=[url],
            duration_seconds=round(time.monotonic() - started, 3),
            error=f"{type(exc).__name__}: {exc}"[:1000],
        )


def collect(source: str, domain: str, timeout: int) -> CollectorResult:
    if source == "certspotter":
        return collect_certspotter(domain, timeout)
    return collect_command(source, domain, timeout)


def run_stage(command: list[str], output_path: Path, timeout: int) -> dict:
    started = time.monotonic()
    executable = shutil.which(command[0])
    if not executable:
        raise RuntimeError(f"required tool is not installed: {command[0]}")
    command = [executable, *command[1:]]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{Path(executable).name} timed out after {timeout}s") from exc
    if result.returncode != 0:
        detail = (result.stderr.strip() or result.stdout.strip() or f"exit code {result.returncode}")[:1500]
        raise RuntimeError(f"{Path(executable).name} failed: {detail}")
    output_path.write_text(result.stdout, encoding="utf-8")
    return {
        "command": command,
        "return_code": result.returncode,
        "duration_seconds": round(time.monotonic() - started, 3),
        "output": str(output_path),
    }


def write_candidates_csv(path: Path, candidates: dict[str, dict]) -> None:
    fields = ["hostname", "root_domain", "sources", "discovered_utc", "scope_status", "validation_status"]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for hostname in sorted(candidates):
            item = candidates[hostname]
            writer.writerow(
                {
                    "hostname": hostname,
                    "root_domain": item["root_domain"],
                    "sources": ";".join(sorted(item["sources"])),
                    "discovered_utc": item["discovered_utc"],
                    "scope_status": "candidate-pending-ownership-validation",
                    "validation_status": "passive-only",
                }
            )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Passive-first external asset discovery with explicit DNS and HTTP validation modes.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("-d", "--domain", action="append", default=[], help="Seed root domain; repeatable")
    parser.add_argument("-l", "--domains-file", type=Path, help="File containing one seed root domain per line")
    parser.add_argument("-o", "--output", type=Path, default=Path("asm-recon-output"), help="Output root directory")
    parser.add_argument(
        "--sources",
        default="subfinder,certspotter",
        help="Comma-separated passive collectors: " + ",".join(SUPPORTED_SOURCES),
    )
    parser.add_argument("--exclude", action="append", default=[], help="Hostname glob to exclude; repeatable")
    parser.add_argument("--exclude-file", type=Path, help="File containing hostname glob exclusions")
    parser.add_argument("--workers", type=int, default=4, help="Concurrent passive collectors")
    parser.add_argument("--collector-timeout", type=int, default=300, help="Timeout per collector in seconds")
    parser.add_argument("--strict-tools", action="store_true", help="Fail if a requested CLI collector is missing")
    parser.add_argument("--validate", action="store_true", help="Resolve candidates with dnsx")
    parser.add_argument("--http", action="store_true", help="Collect low-rate HTTP metadata with httpx; requires --validate")
    parser.add_argument("--rate", type=int, default=5, help="Maximum HTTP requests per second")
    parser.add_argument("--threads", type=int, default=5, help="HTTP worker threads")
    parser.add_argument("--stage-timeout", type=int, default=1800, help="Timeout for DNS or HTTP stage in seconds")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args(argv)
    if args.http and not args.validate:
        parser.error("--http requires --validate")
    if args.workers < 1 or args.rate < 1 or args.threads < 1:
        parser.error("workers, rate, and threads must be positive integers")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    raw_domains = [*args.domain, *load_lines(args.domains_file)]
    domains = sorted({domain for value in raw_domains if (domain := normalize_domain(value))})
    if not domains:
        print("error: provide at least one valid --domain or --domains-file entry", file=sys.stderr)
        return 2

    sources = [item.strip().lower() for item in args.sources.split(",") if item.strip()]
    invalid_sources = sorted(set(sources) - set(SUPPORTED_SOURCES))
    if invalid_sources:
        print("error: unsupported sources: " + ", ".join(invalid_sources), file=sys.stderr)
        return 2
    sources = list(dict.fromkeys(sources))

    missing = [source for source in sources if source != "certspotter" and not shutil.which(source)]
    if missing and args.strict_tools:
        print("error: requested collectors not installed: " + ", ".join(missing), file=sys.stderr)
        return 2

    exclusions = [value.lower() for value in [*args.exclude, *load_lines(args.exclude_file)]]
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = args.output.resolve() / run_id
    run_dir.mkdir(parents=True, exist_ok=False)

    versions = {name: tool_version(name) for name in ("subfinder", "amass", "findomain", "assetfinder", "dnsx", "httpx")}
    manifest = {
        "tool": "asm-discover",
        "version": VERSION,
        "started_utc": utc_now(),
        "run_id": run_id,
        "mode": "validate" if args.validate else "passive",
        "seed_domains": domains,
        "sources_requested": sources,
        "missing_collectors": missing,
        "exclusions": exclusions,
        "tool_versions": versions,
        "collectors": [],
        "stages": {},
    }

    results: list[CollectorResult] = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {
            pool.submit(collect, source, domain, args.collector_timeout): (source, domain)
            for domain in domains
            for source in sources
        }
        for future in as_completed(futures):
            results.append(future.result())

    candidates: dict[str, dict] = {}
    for result in results:
        collector_record = asdict(result)
        collector_record["host_count"] = len(collector_record.pop("hosts"))
        manifest["collectors"].append(collector_record)
        for raw_host in result.hosts:
            host = normalize_domain(raw_host)
            if not host or not belongs_to_root(host, result.domain) or is_excluded(host, exclusions):
                continue
            item = candidates.setdefault(
                host,
                {"root_domain": result.domain, "sources": set(), "discovered_utc": manifest["started_utc"]},
            )
            item["sources"].add(result.source)

    candidates_txt = run_dir / "candidates.txt"
    candidates_txt.write_text("".join(f"{host}\n" for host in sorted(candidates)), encoding="utf-8")
    write_candidates_csv(run_dir / "candidates.csv", candidates)

    if args.validate and candidates:
        dns_command = ["dnsx", "-l", str(candidates_txt), "-a", "-aaaa", "-cname", "-resp", "-json", "-silent"]
        manifest["stages"]["dnsx"] = run_stage(dns_command, run_dir / "dns.jsonl", args.stage_timeout)
        if args.http:
            http_command = [
                "httpx", "-l", str(candidates_txt), "-silent", "-json", "-status-code", "-title",
                "-tech-detect", "-web-server", "-ip", "-cname", "-cdn", "-location", "-follow-redirects",
                "-timeout", "10", "-retries", "1", "-rate-limit", str(args.rate), "-threads", str(args.threads),
            ]
            manifest["stages"]["httpx"] = run_stage(http_command, run_dir / "http.jsonl", args.stage_timeout)

    manifest["candidate_count"] = len(candidates)
    manifest["completed_utc"] = utc_now()
    # Avoid serializing raw set objects contained in the internal candidate map.
    (run_dir / "run_manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")

    failures = [result for result in results if result.error]
    print(f"run directory: {run_dir}")
    print(f"seed domains: {len(domains)}")
    print(f"unique candidates: {len(candidates)}")
    print(f"collector warnings: {len(failures)}")
    if missing:
        print("skipped missing collectors: " + ", ".join(missing))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

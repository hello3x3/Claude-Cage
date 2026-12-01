"""Summarize the failed steps of one verified fork CI attempt using fixed labels."""

import json
import re
import subprocess
import sys


REPO = "repos/hello3x3/Claude-Cage"
JOBS = {
    "macos-intel / checks": "Intel Mac", "macos / checks": "Apple Silicon Mac",
    "linux / debian": "Linux", "windows / development (windows-2025)": "Windows",
    "windows / development (windows-2022)": "Windows", "linux-integration": "Linux integration",
}
STEPS = {
    "Build the macOS application without release credentials": "macOS application build",
    "Install Intel runtime build dependencies": "Intel runtime dependencies",
    "Go tests and vet": "Go tests", "Workbench checks": "workbench tests",
    "Verify the application bundle": "bundle verification",
    "Intel QEMU, guest architecture, networking and shared files": "Intel runtime tests",
}
# Match concrete error messages. The generic make failure hint also mentions
# proxy.golang.org and toolchain mirrors, even for an unrelated compiler error.
SYMPTOMS = {
    "DNS": r"could not resolve (?:host|proxy)|lookup \S+.*(?:i/o timeout|no such host|server misbehaving)|temporary failure in name resolution|EAI_AGAIN|ENOTFOUND",
    "connection failure": r"curl: \((?:7|18|28|35|52|56)\)|TLS handshake timeout|connection (?:timed out|reset by peer|refused)|dial tcp .*i/o timeout|urllib\.error\.URLError|IncompleteRead\(",
    "HTTP download error": r"curl: \(22\)|(?:could not download|unexpected status|reading https?://).*(?:HTTP [45]\d\d|[45]\d\d (?:Not Found|Forbidden|Bad Gateway|Service Unavailable|Internal Server Error))",
    "download failure": r"could not download .+\(curl exit|failed to fetch QEMU Python build wheel|the Mihomo license could not be obtained",
    "checksum mismatch": r"checksum mismatch|computed checksum did not match|shasum: .*did not match",
    "disk full": r"no space left on device|disk quota exceeded|ENOSPC",
    "toolchain": r"the macOS C toolchain cannot link|this SDK is not supported by the compiler|requires go >=|QEMU build needs Python|could not build Objective-C module",
    "compiler or linker": r"fatal error:|(?:\.swift|\.go|\.[ch](?:pp)?):\d+(?::\d+)?: (?:error: |undefined:|cannot |undeclared)|ld: (?:library not found|framework not found)|undefined symbols for architecture",
    "runtime compilation": r"ninja: build stopped: subcommand failed|meson\.build:\d+(?::\d+)?: ERROR:",
    "runtime dependency mismatch": r"RuntimeError: (?:Unresolved runtime dependency|Conflicting dynamic library names|Review corresponding source for patched dependency|Unknown dependency source archive format)",
    "minimum macOS version mismatch": r"Unsupported deployment target|RuntimeError: Runtime dependency requires a newer macOS",
    "signing": r"errSecInternalComponent|code object is not signed|invalid signature|a sealed resource is missing",
    "test failure": r"--- FAIL: Test\w+|AssertionError:|[1-9]\d* tests? failed",
    "runner interruption": r"the runner has received a shutdown signal|the operation was canceled|lost communication with the server",
}
BUILD_STAGES = {
    "Cage UI": r"Building the workbench UI failed|make(?:\[\d+\])?: \*\*\* \[(?:[^\]]+:)?cage-ui\] Error",
    "Go guest agent": r"make(?:\[\d+\])?: \*\*\* \[(?:[^\]]+:)?assets\] Error",
    "Go tailnet tool": r"make(?:\[\d+\])?: \*\*\* \[(?:[^\]]+:)?tailnet-assets\] Error",
    "Cage executable": r"make(?:\[\d+\])?: \*\*\* \[(?:[^\]]+:)?cage\] Error",
    "Intel runtime packaging": r'File ".*scripts/package-intel-macos-runtime\.py", line \d+',
}
COMPONENTS = {
    "Go module proxy": r"proxy\.golang\.org|sum\.golang\.org",
    "Go toolchain": r"golang\.org/toolchain",
    "Mihomo": r"mihomo|metacubex",
    "QEMU": r"qemu|download\.qemu\.org", "GLib": r"glib|download\.gnome\.org",
    "PCRE2": r"pcre2", "Python build wheels": r"files\.pythonhosted\.org|QEMU Python build wheel",
    "UI dependencies": r"registry\.npmjs\.org|\bnpm\b|rolldown",
}


def summarize(lines, step):
    start = step["started_at"][:19]
    end = step["completed_at"][:19]
    findings = set()
    for line in lines:
        # The API reports UTC seconds; job log lines have fractional seconds.
        if not (start <= line[:19] <= end and re.match(r"^\d{4}-\d\d-\d\dT", line)):
            continue
        if "##[group]" in line or "##[warning]" in line or "##[debug]" in line:
            continue
        findings.update(name for name, pattern in BUILD_STAGES.items() if re.search(pattern, line))
        matches = [label for label, pattern in SYMPTOMS.items() if re.search(pattern, line, re.I)]
        if matches:
            findings.update(matches)
            findings.update(name for name, pattern in COMPONENTS.items() if re.search(pattern, line, re.I))
    return ", ".join(sorted(findings)) or "no recognized error signature"


def main(run_id, attempt):
    if not re.fullmatch(r"[1-9]\d*", run_id) or not re.fullmatch(r"[1-9]\d*", attempt):
        raise ValueError()
    result = subprocess.check_output(
        ["gh", "api", f"{REPO}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100"],
        stderr=subprocess.DEVNULL, timeout=20)
    for job in json.loads(result)["jobs"]:
        if job["conclusion"] not in ("failure", "timed_out") or not isinstance(job["id"], int):
            continue
        step = next((s for s in job["steps"] if s["conclusion"] in ("failure", "timed_out")), None)
        if not step or not step.get("started_at") or not step.get("completed_at"):
            continue
        # gh follows the official job-log redirect. Keep the raw response in
        # the pipe and emit only labels defined above.
        with subprocess.Popen(["gh", "api", f"{REPO}/actions/jobs/{job['id']}/logs"],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              text=True, errors="replace") as download:
            summary = summarize(download.stdout, step)
            if download.wait():
                summary = "job log unavailable"
        name = JOBS.get(job["name"], "CI job")
        stage = STEPS.get(step["name"], "workflow step")
        print(f"::notice::{name}, {stage}: {summary}")


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print("::notice::Previous CI attempt diagnostics unavailable")

import json
import re
import time
from pathlib import Path
from typing import Any
import requests

PYPI_API_URL = "https://pypi.org/pypi/{package}/json"
OSV_API_URL = "https://api.osv.dev/v1/query"
SCORECARD_API_URL = "https://api.securityscorecards.dev/projects/github.com/{owner}/{repo}"
GITHUB_REPO_PATTERN = re.compile(r"https?://(?:www\.)?github\.com/([^/\s]+)/([^/\s#?]+)")


def extract_pypi_components(sbom_path: Path) -> list[dict[str, str]]:
    sbom_data = json.loads(sbom_path.read_text(encoding="utf-8"))
    components = []
    seen = set()

    for component in sbom_data.get("components", []):
        purl = component.get("purl", "")
        if not purl.startswith("pkg:pypi/"):
            continue
        name = component.get("name", "").lower()
        version = component.get("version", "")
        key = (name, version)
        if name and key not in seen:
            seen.add(key)
            components.append({"name": name, "version": version, "purl": purl})

    return components


def resolve_github_repo(package_name: str, session: requests.Session) -> str | None:
    response = session.get(PYPI_API_URL.format(package=package_name), timeout=10)
    if response.status_code != 200:
        return None

    info = response.json().get("info", {})
    candidate_urls = list((info.get("project_urls") or {}).values())
    if info.get("home_page"):
        candidate_urls.append(info["home_page"])

    for url in candidate_urls:
        if not isinstance(url, str):
            continue
        match = GITHUB_REPO_PATTERN.search(url)
        if match:
            owner, repo = match.group(1), match.group(2).removesuffix(".git")
            return f"{owner}/{repo}"

    return None


def fetch_osv_vulnerabilities(
    package_name: str, version: str, session: requests.Session
) -> list[str]:
    payload: dict[str, Any] = {"package": {"name": package_name, "ecosystem": "PyPI"}}
    if version:
        payload["version"] = version

    response = session.post(OSV_API_URL, json=payload, timeout=10)
    if response.status_code != 200:
        return []

    vulns = response.json().get("vulns", [])
    return [vuln["id"] for vuln in vulns if "id" in vuln]


def fetch_scorecard_summary(
    github_repo: str, session: requests.Session
) -> dict[str, Any]:
    owner, repo = github_repo.split("/", 1)
    response = session.get(
        SCORECARD_API_URL.format(owner=owner, repo=repo), timeout=10
    )
    if response.status_code != 200:
        return {"status": f"http_{response.status_code}", "score": None, "failing_checks": []}

    data = response.json()
    failing_checks = [
        {"name": check["name"], "score": check["score"]}
        for check in data.get("checks", [])
        if isinstance(check.get("score"), (int, float)) and 0 <= check["score"] < 5
    ]
    return {
        "status": "ok",
        "score": data.get("score"),
        "failing_checks": failing_checks,
    }


def analyze_sbom(
    project_name: str, sbom_path: Path, session: requests.Session, limit: int = 25
) -> dict[str, Any]:
    components = extract_pypi_components(sbom_path)[:limit]
    dependency_records = []

    for comp in components:
        github_repo = resolve_github_repo(comp["name"], session)
        osv_ids = fetch_osv_vulnerabilities(comp["name"], comp["version"], session)
        scorecard = (
            fetch_scorecard_summary(github_repo, session)
            if github_repo
            else {"status": "unmapped_repo", "score": None, "failing_checks": []}
        )

        dependency_records.append(
            {
                "name": comp["name"],
                "version": comp["version"],
                "purl": comp["purl"],
                "github_repo": github_repo,
                "osv_vulns": osv_ids,
                "scorecard": scorecard,
            }
        )
        time.sleep(0.2)

    return {
        "project": project_name,
        "total_dependencies_scanned": len(dependency_records),
        "dependencies": dependency_records,
    }


def main() -> None:
    sbom_dir = Path("sboms")
    output_path = Path("data/supply_chain_dataset.json")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    results = []
    with requests.Session() as session:
        session.headers.update({"User-Agent": "bear-supply-chain-poc/0.1"})
        for sbom_file in sorted(sbom_dir.glob("*.cdx.json")):
            project_name = sbom_file.name.replace(".cdx.json", "")
            print(f"Processing {project_name}...")
            results.append(analyze_sbom(project_name, sbom_file, session))

    output_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"Saved dataset to {output_path}")


if __name__ == "__main__":
    main()
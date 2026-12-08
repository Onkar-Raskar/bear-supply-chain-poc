import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


def load_dataset(path: Path) -> list[dict[str, Any]]:
    return json.loads(path.read_text(encoding="utf-8"))


def summarize_projects(dataset: list[dict[str, Any]]) -> list[dict[str, Any]]:
    summaries = []
    for entry in dataset:
        deps = entry["dependencies"]
        scored = [d for d in deps if d["scorecard"]["status"] == "ok"]
        not_found = [d for d in deps if d["scorecard"]["status"] == "http_404"]
        unmapped = [d for d in deps if d["scorecard"]["status"] == "unmapped_repo"]
        vuln_deps = [d for d in deps if d["osv_vulns"]]
        scores = [d["scorecard"]["score"] for d in scored if d["scorecard"]["score"] is not None]

        summaries.append(
            {
                "project": entry["project"],
                "total": len(deps),
                "scored": len(scored),
                "http_404": len(not_found),
                "unmapped": len(unmapped),
                "vuln_deps": len(vuln_deps),
                "min_score": min(scores) if scores else None,
                "avg_score": round(sum(scores) / len(scores), 2) if scores else None,
            }
        )
    return summaries


def aggregate_findings(dataset: list[dict[str, Any]]) -> dict[str, Any]:
    failing_check_counts: Counter[str] = Counter()
    package_projects: dict[str, set[str]] = defaultdict(set)
    weak_dependencies = []
    vulnerable_dependencies = []
    status_counts: Counter[str] = Counter()

    for entry in dataset:
        project = entry["project"]
        for dep in entry["dependencies"]:
            name = dep["name"]
            version = dep["version"]
            status = dep["scorecard"]["status"]
            score = dep["scorecard"]["score"]

            status_counts[status] += 1
            package_projects[name].add(project)

            if status == "ok":
                for check in dep["scorecard"]["failing_checks"]:
                    failing_check_counts[check["name"]] += 1
                if score is not None and score < 5.0:
                    weak_dependencies.append(
                        {
                            "project": project,
                            "name": name,
                            "version": version,
                            "score": score,
                            "repo": dep["github_repo"],
                        }
                    )

            if dep["osv_vulns"]:
                vulnerable_dependencies.append(
                    {
                        "project": project,
                        "name": name,
                        "version": version,
                        "vuln_count": len(dep["osv_vulns"]),
                        "score": score,
                        "status": status,
                    }
                )

    shared_packages = {
        pkg: sorted(projects)
        for pkg, projects in package_projects.items()
        if len(projects) > 1
    }

    weak_dependencies.sort(key=lambda item: item["score"])
    vulnerable_dependencies.sort(key=lambda item: item["vuln_count"], reverse=True)

    return {
        "status_counts": status_counts,
        "failing_checks": failing_check_counts.most_common(10),
        "weak_dependencies": weak_dependencies,
        "vulnerable_dependencies": vulnerable_dependencies,
        "shared_packages": shared_packages,
    }


def print_report(summaries: list[dict[str, Any]], findings: dict[str, Any]) -> None:
    total_scanned = sum(s["total"] for s in summaries)
    status_counts = findings["status_counts"]

    print("=== Per-Project Summary ===")
    for s in summaries:
        print(
            f"- {s['project']}: {s['total']} scanned | "
            f"{s['scored']} scored | {s['http_404']} http_404 | "
            f"{s['unmapped']} unmapped | {s['vuln_deps']} with OSV vulns | "
            f"min={s['min_score']}, avg={s['avg_score']}"
        )

    print(f"\n=== Overall Scorecard Coverage (n={total_scanned}) ===")
    for status, count in status_counts.items():
        pct = (count / total_scanned) * 100 if total_scanned else 0
        print(f"- {status}: {count} ({pct:.1f}%)")

    print("\n=== Top Failing Scorecard Checks (score < 5) ===")
    for check_name, count in findings["failing_checks"]:
        print(f"- {check_name}: {count}")

    print("\n=== Weakest Dependencies (Scorecard < 5.0) ===")
    for item in findings["weak_dependencies"]:
        print(
            f"- {item['name']}@{item['version']} ({item['project']}) -> "
            f"score {item['score']} ({item['repo']})"
        )

    print("\n=== Dependencies With OSV Advisories ===")
    for item in findings["vulnerable_dependencies"]:
        score_label = item["score"] if item["score"] is not None else item["status"]
        print(
            f"- {item['name']}@{item['version']} ({item['project']}) -> "
            f"{item['vuln_count']} advisories | Scorecard: {score_label}"
        )

    print("\n=== Shared Dependencies Across Projects ===")
    if findings["shared_packages"]:
        for pkg, projects in findings["shared_packages"].items():
            print(f"- {pkg}: {', '.join(projects)}")
    else:
        print("- None found in scanned slice.")


def main() -> None:
    dataset_path = Path("data/supply_chain_dataset.json")
    dataset = load_dataset(dataset_path)
    summaries = summarize_projects(dataset)
    findings = aggregate_findings(dataset)
    print_report(summaries, findings)


if __name__ == "__main__":
    main()
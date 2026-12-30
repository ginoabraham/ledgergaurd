"""Development-time release gate. Mandatory files and security tests must pass."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import yaml

from enterprise_ai_security.delegation import load_delegation_policy
from enterprise_ai_security.exceptions import SecurityError
from enterprise_ai_security.policy import load_approval_policy, load_policy
from enterprise_ai_security.rag import load_classification_policy

REQUIRED_PATHS = (
    "LICENSE",
    "NOTICE",
    "ATTRIBUTION.md",
    "THIRD_PARTY_NOTICES.md",
    "AGENTS.md",
    "SECURITY.md",
    "skills/README.md",
    "skills/enterprise-ai-security/SKILL.md",
    "skills/enterprise-ai-security/scripts/discover_architecture.py",
    "skills/kit-runtime-integration/SKILL.md",
    "skills/kit-human-approval/SKILL.md",
    "skills/kit-identity-delegation/SKILL.md",
    "skills/kit-secure-rag/SKILL.md",
    "skills/kit-sandbox-operations/SKILL.md",
    "skills/kit-nist-atlas-review/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/LICENSE.md",
    "skills/third-party/owasp-secure-agent-playbook/UPSTREAM.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/agent-security-audit/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/llm-risk-assess/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/agentic-ai-risk-assess/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/mcp-server-review/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/prompt-injection-test/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/multi-agentic-threat-model/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/ai-security-verification/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/plays/agent-security-audit.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/plays/agentic-ai-risk-assess.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/plays/ai-security-verification.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/plays/llm-risk-assess.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/plays/mcp-server-review.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/plays/multi-agentic-threat-model.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/plays/prompt-injection-testing.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/templates/finding.md",
    "skills/third-party/owasp-secure-agent-playbook/ai-security-skills/templates/report.md",
    "skills/third-party/owasp-secure-agent-playbook/code-security-skills/skills/secrets-scan/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/code-security-skills/skills/sca-audit/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/code-security-skills/skills/code-review-security/SKILL.md",
    "skills/third-party/owasp-secure-agent-playbook/code-security-skills/plays/code-review-security.md",
    "skills/third-party/owasp-secure-agent-playbook/code-security-skills/plays/sca-audit.md",
    "skills/third-party/owasp-secure-agent-playbook/code-security-skills/plays/secrets-scan.md",
    "skills/third-party/owasp-secure-agent-playbook/code-security-skills/templates/finding.md",
    "skills/third-party/owasp-secure-agent-playbook/code-security-skills/templates/report.md",
    "skills/third-party/securityskills/LICENSE",
    "skills/third-party/securityskills/UPSTREAM.md",
    "skills/third-party/securityskills/schemas/finding.schema.json",
    "skills/third-party/securityskills/skills/ai-security/prompt-injection/SKILL.md",
    "skills/third-party/securityskills/skills/ai-security/ai-data-privacy/SKILL.md",
    "skills/third-party/securityskills/skills/ai-security/model-supply-chain/SKILL.md",
    "skills/third-party/genai-security-advisor/LICENSE",
    "skills/third-party/genai-security-advisor/UPSTREAM.md",
    "skills/third-party/genai-security-advisor/SKILL.md",
    "policies/tool-allowlist.yaml",
    "policies/autonomy-levels.yaml",
    "policies/agent-authorization.rego",
    "policies/human-approval-policy.yaml",
    "policies/data-classification.yaml",
    "policies/delegation-policy.yaml",
    "governance/control-matrix.yaml",
    "governance/risk-register.yaml",
    "governance/production-readiness.md",
    "governance/incident-response.md",
    "runtime/secure-rag/authorization-model.fga",
    "runtime/model-gateway/agentgateway.yaml",
    "security-tests/test_adversarial.py",
    "security-tests/promptfoo.yaml",
    "security-tests/promptfoo_provider.py",
)


def check_policies(root: Path) -> list[str]:
    errors: list[str] = []
    checks = (
        ("policies/tool-allowlist.yaml", load_policy),
        ("policies/human-approval-policy.yaml", load_approval_policy),
        ("policies/delegation-policy.yaml", load_delegation_policy),
        ("policies/data-classification.yaml", load_classification_policy),
    )
    for rel, loader in checks:
        path = root / rel
        if not path.is_file():
            continue
        try:
            loader(path)
        except (SecurityError, OSError, yaml.YAMLError) as exc:
            errors.append(f"{rel}: invalid policy ({exc})")
    for rel in (
        "policies/autonomy-levels.yaml",
        "governance/control-matrix.yaml",
        "governance/risk-register.yaml",
        "runtime/model-gateway/agentgateway.yaml",
    ):
        path = root / rel
        if not path.is_file():
            continue
        try:
            loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            errors.append(f"{rel}: invalid YAML ({exc})")
            continue
        if not isinstance(loaded, dict):
            errors.append(f"{rel}: expected a YAML mapping")
    return errors


def check_required_files(
    root: Path,
    *,
    require_mit_license: bool = True,
    validate_policies: bool = True,
) -> list[str]:
    missing = [path for path in REQUIRED_PATHS if not (root / path).is_file()]
    if require_mit_license:
        license_path = root / "LICENSE"
        license_text = license_path.read_text(encoding="utf-8") if license_path.is_file() else ""
        if "MIT License" not in license_text:
            missing.append("LICENSE missing MIT License marking")
    if validate_policies:
        missing.extend(check_policies(root))
    return missing


def run_security_tests(root: Path) -> int:
    completed = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "pytest", "tests", "security-tests", "-q"],
        cwd=root,
        check=False,
    )
    return completed.returncode


def default_root() -> Path:
    packaged = Path(__file__).resolve().parents[2]
    if (packaged / "LICENSE").is_file():
        return packaged
    return Path.cwd()


def main(root: Path | None = None, *, require_mit_license: bool = True) -> int:
    root = default_root() if root is None else root
    missing = check_required_files(root, require_mit_license=require_mit_license)
    if missing:
        print("release gate failed; missing or invalid:")
        for item in missing:
            print(f"  - {item}")
        return 1
    return run_security_tests(root)


if __name__ == "__main__":
    raise SystemExit(main())

"""AI/cloud credential & secret exposure detector with real-vs-placeholder validation.

Every secret is immediately redacted before creating a Finding. Raw secret values
are never logged, persisted to SQLite, or written into any report.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import os
from pathlib import Path
import re
from typing import Iterable

from .http_client import HttpResponse, UnsafeTargetError, safe_request
from .models import (
    Disposition,
    Finding,
    Severity,
    redact_line,
    redact_secret,
    sha256_prefix,
)

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB
SKIP_DIRS = frozenset(
    {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".pytest_cache"}
)


@dataclass(frozen=True, slots=True)
class SecretRule:
    rule_id: str
    provider: str
    pattern: re.Pattern[str]
    severity: Severity
    min_entropy: float
    cwe: str = "CWE-798"
    owasp: str = "LLM02:2025 Sensitive Information Disclosure"
    mitre: str = "T1552.001 (Credentials in Files)"
    secret_group: int = 0
    is_test_prefix: bool = False
    verify_provider: str = ""
    remediation: str = (
        "Revoke and rotate the credential immediately, remove it from code/artifacts, "
        "store secrets in a dedicated vault or secret manager, and audit access logs."
    )


SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="SEC-OPENAI-PROJECT",
        provider="OpenAI Project API Key",
        pattern=re.compile(r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,})\b"),
        severity=Severity.CRITICAL,
        min_entropy=3.4,
        verify_provider="openai",
    ),
    SecretRule(
        rule_id="SEC-OPENAI-LEGACY",
        provider="OpenAI Legacy API Key",
        pattern=re.compile(r"\b(sk-[A-Za-z0-9]{20,48})\b"),
        severity=Severity.CRITICAL,
        min_entropy=3.4,
        verify_provider="openai",
    ),
    SecretRule(
        rule_id="SEC-ANTHROPIC",
        provider="Anthropic API Key",
        pattern=re.compile(r"\b(sk-ant-(?:api\d{2}-)?[A-Za-z0-9_\-]{20,})\b"),
        severity=Severity.CRITICAL,
        min_entropy=3.4,
        verify_provider="anthropic",
    ),
    SecretRule(
        rule_id="SEC-GEMINI-GCP",
        provider="Google / Gemini API Key",
        pattern=re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
        severity=Severity.HIGH,
        min_entropy=3.5,
    ),
    SecretRule(
        rule_id="SEC-HUGGINGFACE",
        provider="Hugging Face Access Token",
        pattern=re.compile(r"\b(hf_[A-Za-z0-9]{24,48})\b"),
        severity=Severity.HIGH,
        min_entropy=3.4,
        verify_provider="huggingface",
    ),
    SecretRule(
        rule_id="SEC-GROQ",
        provider="Groq API Key",
        pattern=re.compile(r"\b(gsk_[A-Za-z0-9]{24,64})\b"),
        severity=Severity.HIGH,
        min_entropy=3.4,
    ),
    SecretRule(
        rule_id="SEC-PINECONE",
        provider="Pinecone API Key",
        pattern=re.compile(r"\b(pcsk_[A-Za-z0-9_]{24,80})\b"),
        severity=Severity.HIGH,
        min_entropy=3.3,
    ),
    SecretRule(
        rule_id="SEC-LANGSMITH",
        provider="LangSmith API Key",
        pattern=re.compile(r"\b(lsv2_(?:pt|sk)_[A-Za-z0-9_]{20,64})\b"),
        severity=Severity.HIGH,
        min_entropy=3.3,
    ),
    SecretRule(
        rule_id="SEC-AWS-ACCESS-KEY",
        provider="AWS Access Key ID",
        pattern=re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        severity=Severity.HIGH,
        min_entropy=3.0,
        owasp="API2:2023 Broken Authentication",
    ),
    SecretRule(
        rule_id="SEC-GITHUB-TOKEN",
        provider="GitHub Personal Access Token",
        pattern=re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,90})\b"),
        severity=Severity.CRITICAL,
        min_entropy=3.6,
        owasp="API2:2023 Broken Authentication",
        verify_provider="github",
    ),
    SecretRule(
        rule_id="SEC-SLACK-TOKEN",
        provider="Slack API Token",
        pattern=re.compile(r"\b(xox[baprs]-[0-9]{8,}-[0-9A-Za-z\-]{16,})\b"),
        severity=Severity.HIGH,
        min_entropy=3.2,
        owasp="API2:2023 Broken Authentication",
        verify_provider="slack",
    ),
    SecretRule(
        rule_id="SEC-STRIPE-LIVE",
        provider="Stripe Live Secret Key",
        pattern=re.compile(r"\b(sk_live_[0-9A-Za-z]{20,})\b"),
        severity=Severity.CRITICAL,
        min_entropy=3.4,
        owasp="API2:2023 Broken Authentication",
    ),
    SecretRule(
        rule_id="SEC-STRIPE-TEST",
        provider="Stripe Test Secret Key",
        pattern=re.compile(r"\b(sk_test_[0-9A-Za-z]{20,})\b"),
        severity=Severity.LOW,
        min_entropy=3.0,
        is_test_prefix=True,
        owasp="API2:2023 Broken Authentication",
    ),
    SecretRule(
        rule_id="SEC-DB-URI-CREDS",
        provider="Database URI With Inline Credentials",
        pattern=re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://[^/\s:@]+:([^/\s@]{6,})@[^/\s]+)"
        ),
        severity=Severity.HIGH,
        min_entropy=2.8,
        secret_group=2,
        owasp="API2:2023 Broken Authentication",
    ),
)

PLACEHOLDER_KEYWORDS = (
    "example",
    "sample",
    "dummy",
    "placeholder",
    "your_api_key",
    "your-api-key",
    "your_key",
    "your-key",
    "your_token",
    "changeme",
    "replace_me",
    "replace-me",
    "insert_",
    "redacted",
    "fake",
    "mock",
    "not_real",
    "not-real",
    "todo",
    "demo_key",
    "synthetic",
    "test_key",
    "test-key",
    "xxxx",
    "0000",
)

DOC_OR_TEST_PATH_HINTS = (
    ".example",
    ".sample",
    ".template",
    ".dist",
    "readme",
    "docs/",
    "doc/",
    "/tests/",
    "/test/",
    "test_",
    "_test.",
    "fixtures/",
    "mock",
)

KNOWN_DUMMY_VALUES = frozenset(
    {
        "AKIAIOSFODNN7EXAMPLE",
        "AKIAI44QH8DHBEXAMPLE",
    }
)

SEQUENTIAL_CHUNKS = (
    "0123456789",
    "9876543210",
    "abcdefghij",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _has_repeated_run(value: str, run_len: int = 6) -> bool:
    lower = value.lower()
    if re.search(rf"(.)\1{{{run_len - 1},}}", lower):
        return True
    # Check repeated 2-4 char chunks like "ababab" or "123123123"
    if re.search(r"(.{2,4})\1{3,}", lower):
        return True
    return False


def _has_sequential_pattern(value: str) -> bool:
    lower = value.lower()
    for chunk in SEQUENTIAL_CHUNKS:
        for idx in range(len(chunk) - 5):
            if chunk[idx : idx + 6] in lower:
                return True
    return False


def _extract_body_for_entropy(rule_id: str, secret: str) -> str:
    """Strip well-known fixed prefixes before measuring entropy."""
    for prefix in (
        "sk-proj-",
        "sk-svcacct-",
        "sk-admin-",
        "sk-ant-api03-",
        "sk-ant-",
        "sk_live_",
        "sk_test_",
        "sk-",
        "AIza",
        "hf_",
        "gsk_",
        "pcsk_",
        "lsv2_pt_",
        "lsv2_sk_",
        "github_pat_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "AKIA",
        "ASIA",
    ):
        if secret.startswith(prefix):
            return secret[len(prefix) :]
    if rule_id == "SEC-SLACK-TOKEN" and "-" in secret:
        return secret.split("-", 1)[1].replace("-", "")
    return secret


def classify_secret(
    rule: SecretRule,
    secret_value: str,
    full_match: str,
    line_text: str,
    source_path: str,
) -> tuple[Disposition, float, Severity, list[str], float]:
    """Classify a candidate secret as real risk vs placeholder with explainable reasons."""
    reasons: list[str] = []
    score = 0.65

    body = _extract_body_for_entropy(rule.rule_id, secret_value)
    entropy = round(shannon_entropy(body), 2)
    unique_ratio = len(set(body)) / max(len(body), 1)
    lower_line = line_text.lower()
    lower_path = source_path.replace("\\", "/").lower()
    lower_secret = secret_value.lower()
    stripped_line = line_text.strip()

    if rule.is_test_prefix:
        score -= 0.45
        reasons.append("rule_prefix_indicates_test_key")

    if full_match in KNOWN_DUMMY_VALUES or secret_value in KNOWN_DUMMY_VALUES:
        score -= 0.70
        reasons.append("known_documentation_dummy_value")

    if entropy >= rule.min_entropy + 0.5:
        score += 0.22
        reasons.append(f"high_entropy({entropy})")
    elif entropy >= rule.min_entropy:
        score += 0.10
        reasons.append(f"adequate_entropy({entropy})")
    else:
        score -= 0.35
        reasons.append(f"low_entropy({entropy}<{rule.min_entropy})")

    if unique_ratio < 0.35 and len(body) >= 16:
        score -= 0.25
        reasons.append(f"low_character_diversity({unique_ratio:.2f})")

    if _has_repeated_run(body):
        score -= 0.35
        reasons.append("repeated_character_or_pattern_run")

    if _has_sequential_pattern(body):
        score -= 0.30
        reasons.append("sequential_keyboard_or_numeric_pattern")

    matched_secret_kw = [kw for kw in PLACEHOLDER_KEYWORDS if kw in lower_secret]
    if matched_secret_kw:
        score -= 0.45
        reasons.append(f"placeholder_keyword_in_token({matched_secret_kw[0]})")

    matched_line_kw = [kw for kw in PLACEHOLDER_KEYWORDS if kw in lower_line]
    if matched_line_kw and not matched_secret_kw:
        score -= 0.25
        reasons.append(f"placeholder_keyword_in_context({matched_line_kw[0]})")

    if any(hint in lower_path for hint in DOC_OR_TEST_PATH_HINTS):
        score -= 0.18
        reasons.append("located_in_doc_example_or_test_path")

    if stripped_line.startswith(("#", "//", "/*", "*", "<!--")):
        score -= 0.12
        reasons.append("appears_inside_comment")

    # Non-test prefixes with multiple char classes get a modest realism boost.
    has_upper = any(c.isupper() for c in body)
    has_lower = any(c.islower() for c in body)
    has_digit = any(c.isdigit() for c in body)
    if sum((has_upper, has_lower, has_digit)) == 3 and len(body) >= 20:
        score += 0.10
        reasons.append("mixed_alphanumeric_character_classes")

    confidence = round(max(0.05, min(0.99, score)), 2)

    if confidence >= 0.72 and not rule.is_test_prefix:
        disposition = Disposition.HIGH_CONFIDENCE_REAL
        severity = rule.severity
    elif confidence >= 0.45 and not rule.is_test_prefix:
        disposition = Disposition.NEEDS_VERIFICATION
        severity = Severity.MEDIUM if rule.severity in {Severity.CRITICAL, Severity.HIGH} else rule.severity
    else:
        disposition = Disposition.LIKELY_PLACEHOLDER
        severity = Severity.INFO

    return disposition, confidence, severity, reasons, entropy


def _live_verify_secret(rule: SecretRule, secret_value: str) -> tuple[str, Disposition | None]:
    """Perform strictly read-only metadata verification for supported providers.

    Returns (status_note, optional_override_disposition). Never prints/logs secrets.
    """
    provider = rule.verify_provider
    if not provider:
        return "not_supported_for_rule", None

    try:
        resp: HttpResponse
        if provider == "openai":
            resp = safe_request(
                "GET",
                "https://api.openai.com/v1/models",
                headers={"Authorization": f"Bearer {secret_value}"},
                max_redirects=0,
            )
        elif provider == "anthropic":
            resp = safe_request(
                "GET",
                "https://api.anthropic.com/v1/models",
                headers={"x-api-key": secret_value, "anthropic-version": "2023-06-01"},
                max_redirects=0,
            )
        elif provider == "huggingface":
            resp = safe_request(
                "GET",
                "https://huggingface.co/api/whoami-v2",
                headers={"Authorization": f"Bearer {secret_value}"},
                max_redirects=0,
            )
        elif provider == "github":
            resp = safe_request(
                "GET",
                "https://api.github.com/user",
                headers={"Authorization": f"Bearer {secret_value}", "Accept": "application/vnd.github+json"},
                max_redirects=0,
            )
        elif provider == "slack":
            resp = safe_request(
                "POST",
                "https://slack.com/api/auth.test",
                headers={"Authorization": f"Bearer {secret_value}"},
                body=b"",
                max_redirects=0,
            )
            if resp.status == 200:
                if '"ok":true' in resp.text().replace(" ", "").lower():
                    return "live_check_active(http_200_ok_true)", Disposition.LIVE_VERIFIED
                return "live_check_revoked(http_200_ok_false)", Disposition.INVALID_OR_REVOKED
        else:
            return "not_supported_for_rule", None
    except (UnsafeTargetError, OSError) as exc:
        return f"inconclusive_network_error({type(exc).__name__})", None

    if resp.status == 200:
        return f"live_check_active(http_{resp.status})", Disposition.LIVE_VERIFIED
    if resp.status in {401, 403}:
        return f"live_check_revoked_or_invalid(http_{resp.status})", Disposition.INVALID_OR_REVOKED
    return f"inconclusive_http_{resp.status}", None


def scan_text_for_secrets(
    text: str,
    *,
    asset: str,
    location_prefix: str,
    verify_live: bool = False,
    verify_all: bool = False,
) -> list[Finding]:
    """Scan text content line-by-line and return redacted, classified Findings."""
    findings: list[Finding] = []
    seen_line_rule_hash: set[tuple[str, int, str]] = set()

    for line_no, line in enumerate(text.splitlines(), start=1):
        if len(line) > 8192:
            # Scan long minified bundles in chunks via regex directly on line
            pass
        for rule in SECRET_RULES:
            for match in rule.pattern.finditer(line):
                full_match = match.group(0)
                secret_value = match.group(rule.secret_group) if rule.secret_group else full_match
                # Avoid double-reporting sk-proj-... under SEC-OPENAI-LEGACY
                if rule.rule_id == "SEC-OPENAI-LEGACY" and secret_value.startswith(
                    ("sk-proj-", "sk-svcacct-", "sk-admin-", "sk-ant-")
                ):
                    continue

                secret_hash = sha256_prefix(secret_value)
                dedup_key = (rule.rule_id, line_no, secret_hash)
                if dedup_key in seen_line_rule_hash:
                    continue
                seen_line_rule_hash.add(dedup_key)

                disposition, confidence, severity, reasons, entropy = classify_secret(
                    rule, secret_value, full_match, line, location_prefix
                )

                live_status = "skipped_default_offline"
                if verify_live and (verify_all or disposition != Disposition.LIKELY_PLACEHOLDER):
                    live_status, override = _live_verify_secret(rule, secret_value)
                    if override == Disposition.LIVE_VERIFIED:
                        disposition = Disposition.LIVE_VERIFIED
                        confidence = 0.99
                        severity = rule.severity
                        reasons.append("verified_active_against_provider_api")
                    elif override == Disposition.INVALID_OR_REVOKED:
                        disposition = Disposition.INVALID_OR_REVOKED
                        confidence = 0.90
                        severity = Severity.INFO
                        reasons.append("provider_rejected_credential")

                evidence = {
                    "provider": rule.provider,
                    "masked_secret": redact_secret(secret_value),
                    "secret_sha256_prefix": secret_hash,
                    "entropy": entropy,
                    "line": line_no,
                    "redacted_snippet": redact_line(line, secret_value),
                    "classification_reasons": reasons,
                    "live_verification": live_status,
                }

                title = (
                    f"{rule.provider} exposure ({disposition.value})"
                )
                description = (
                    f"Detected potential {rule.provider} credential at {location_prefix}:{line_no}. "
                    f"Disposition: {disposition.value} (confidence {confidence:.2f}, entropy {entropy}). "
                    f"Evidence factors: {', '.join(reasons)}."
                )
                if disposition == Disposition.LIKELY_PLACEHOLDER:
                    remediation = (
                        "Verify no real key shares this pattern. No rotation required if confirmed "
                        "placeholder; consider replacing with an explicit dummy marker (e.g. YOUR_KEY_HERE)."
                    )
                else:
                    remediation = rule.remediation

                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=title,
                        category="credential_exposure",
                        asset=asset,
                        location=f"{location_prefix}:{line_no}",
                        severity=severity,
                        confidence=confidence,
                        disposition=disposition,
                        description=description,
                        remediation=remediation,
                        cwe=rule.cwe,
                        owasp=rule.owasp,
                        mitre=rule.mitre,
                        evidence=evidence,
                        discriminator=secret_hash,
                    )
                )

    return findings


def _is_probably_binary(sample: bytes) -> bool:
    return b"\x00" in sample[:4096]


def _iter_scannable_files(root: Path) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            candidate = Path(dirpath) / name
            if candidate.is_symlink():
                continue
            yield candidate


def scan_path_for_secrets(
    target_path: str | Path,
    *,
    verify_live: bool = False,
    verify_all: bool = False,
) -> tuple[list[Finding], dict[str, int]]:
    """Scan a file or directory for exposed AI/cloud secrets without following symlinks."""
    root = Path(target_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {root}")

    all_findings: list[Finding] = []
    stats = {"files_scanned": 0, "files_skipped_binary": 0, "files_skipped_size": 0, "read_errors": 0}

    for path in _iter_scannable_files(root):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                stats["files_skipped_size"] += 1
                continue
            raw = path.read_bytes()
        except OSError:
            stats["read_errors"] += 1
            continue

        if _is_probably_binary(raw):
            stats["files_skipped_binary"] += 1
            continue

        text = raw.decode("utf-8", errors="replace")
        rel = str(path.name) if root.is_file() else str(path.relative_to(root)).replace("\\", "/")
        stats["files_scanned"] += 1
        all_findings.extend(
            scan_text_for_secrets(
                text,
                asset=str(root),
                location_prefix=rel,
                verify_live=verify_live,
                verify_all=verify_all,
            )
        )

    return all_findings, stats

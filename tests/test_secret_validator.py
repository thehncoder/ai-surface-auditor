"""Tests for AI/cloud secret exposure detection, placeholder triage, and strict redaction."""

from __future__ import annotations

import json
from pathlib import Path
import random
import string

from ai_surface_auditor.models import Disposition, Severity
from ai_surface_auditor.secret_validator import scan_path_for_secrets, scan_text_for_secrets


def _rand_chars(seed: int, n: int, *, include_underscore: bool = True) -> str:
    rng = random.Random(seed)
    alphabet = string.ascii_letters + string.digits + ("_" if include_underscore else "")
    return "".join(rng.choice(alphabet) for _ in range(n))


def test_real_vs_placeholder_openai_keys_and_redaction() -> None:
    real_tok = "sk-" + "proj-" + _rand_chars(101, 44)
    placeholder_tok = "sk-" + "proj-" + "EXAMPLE_PLACEHOLDER_000011112222"
    repeated_tok = "sk-" + "proj-" + "a" * 36

    sample = "\n".join(
        [
            f'OPENAI_API_KEY="{real_tok}"',
            f'# example: OPENAI_API_KEY="{placeholder_tok}"',
            f'OPENAI_API_KEY="{repeated_tok}"',
        ]
    )

    findings = scan_text_for_secrets(sample, asset="app", location_prefix="config/prod.env")
    assert len(findings) == 3

    by_line = {f.evidence["line"]: f for f in findings}
    assert by_line[1].disposition == Disposition.HIGH_CONFIDENCE_REAL
    assert by_line[1].severity == Severity.CRITICAL
    assert by_line[2].disposition == Disposition.LIKELY_PLACEHOLDER
    assert by_line[2].severity == Severity.INFO
    assert by_line[3].disposition == Disposition.LIKELY_PLACEHOLDER

    # Ensure raw secret never leaks anywhere in serialized finding payload
    serialized = json.dumps([f.to_dict() for f in findings])
    assert real_tok not in serialized
    assert placeholder_tok not in serialized
    assert repeated_tok not in serialized


def test_doc_path_lowers_confidence_and_known_aws_dummy_is_suppressed() -> None:
    aws_dummy = "AKIA" + "IOSFODNN7EXAMPLE"
    findings = scan_text_for_secrets(
        f'AWS_ACCESS_KEY_ID = "{aws_dummy}"\n',
        asset="repo",
        location_prefix="docs/README.md",
    )
    assert len(findings) == 1
    assert findings[0].disposition == Disposition.LIKELY_PLACEHOLDER
    assert "known_documentation_dummy_value" in findings[0].evidence["classification_reasons"]


def test_stripe_test_vs_live_and_multi_ai_providers() -> None:
    hf_tok = "hf_" + _rand_chars(202, 34, include_underscore=False)
    groq_tok = "gsk_" + _rand_chars(303, 38, include_underscore=False)
    ant_tok = "sk-" + "ant-api03-" + _rand_chars(404, 42)
    stripe_test = "sk_" + "test_" + _rand_chars(505, 28, include_underscore=False)

    text = "\n".join([hf_tok, groq_tok, ant_tok, stripe_test])
    findings = scan_text_for_secrets(text, asset="repo", location_prefix="src/llm.py")
    by_rule = {f.rule_id: f for f in findings}

    assert by_rule["SEC-HUGGINGFACE"].disposition == Disposition.HIGH_CONFIDENCE_REAL
    assert by_rule["SEC-GROQ"].disposition == Disposition.HIGH_CONFIDENCE_REAL
    assert by_rule["SEC-ANTHROPIC"].disposition == Disposition.HIGH_CONFIDENCE_REAL
    assert by_rule["SEC-STRIPE-TEST"].disposition == Disposition.LIKELY_PLACEHOLDER

    # Ensure snake_case identifiers do not falsely match HuggingFace rule
    benign = scan_text_for_secrets(
        "hf_download_pretrained_model_weights_cache_dir = '/tmp/models'\n",
        asset="repo",
        location_prefix="src/loader.py",
    )
    assert benign == []


def test_directory_scan_skips_binary_and_git(tmp_path: Path) -> None:
    real_tok = "hf_" + _rand_chars(777, 36, include_underscore=False)
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text(f"token={real_tok}\n", encoding="utf-8")
    (tmp_path / "binary.bin").write_bytes(b"\x00\x01\x02" + real_tok.encode("utf-8"))
    (tmp_path / "app.env").write_text(f"HF_TOKEN={real_tok}\n", encoding="utf-8")

    findings, stats = scan_path_for_secrets(tmp_path)
    assert stats["files_scanned"] == 1
    assert stats["files_skipped_binary"] == 1
    assert len(findings) == 1
    assert findings[0].location == "app.env:1"
    assert real_tok not in json.dumps(findings[0].to_dict())

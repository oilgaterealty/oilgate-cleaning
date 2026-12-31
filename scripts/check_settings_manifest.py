#!/usr/bin/env python3
"""Offline pre-release settings manifest, Coolify template, and ASGI ProxyPolicy check."""

from email.message import Message
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

SECRET_PATTERNS = [
    re.compile(r"eyJhbGciOi[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    re.compile(r"sb_secret_[A-Za-z0-9_-]+"),
    re.compile(r"sbp_[A-Za-z0-9_-]{10,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]

RAW_EMAIL_PATTERN = re.compile(
    r"[A-Za-z0-9._%+-]+@(?!example\.(?:com|test|invalid)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
)

REQUIRED_CANDIDATE_FIELDS = (
    "application",
    "status",
    "deployment_platform",
    "repository",
    "approved_branch",
    "application_uuid",
    "server",
    "candidate_hostname",
    "immutable_python_image",
    "container_user",
    "listen",
    "health_routes",
    "tls",
    "reverse_proxy_headers",
    "resource_limits",
    "backup_restore_evidence",
    "rollback_image",
)


def _find_null_paths(obj, prefix=""):
    nulls = []
    if obj is None:
        nulls.append(prefix or "<root>")
    elif isinstance(obj, dict):
        for key, value in obj.items():
            child = f"{prefix}.{key}" if prefix else key
            nulls.extend(_find_null_paths(value, child))
    elif isinstance(obj, list):
        for idx, value in enumerate(obj):
            nulls.extend(_find_null_paths(value, f"{prefix}[{idx}]"))
    return nulls


def _get_tracked_files(root_dir: Path, override_tracked_files=None):
    if override_tracked_files is not None:
        return list(override_tracked_files)
    try:
        out = subprocess.check_output(
            ["git", "ls-files"], cwd=str(root_dir), text=True, stderr=subprocess.DEVNULL
        )
        return [line.strip() for line in out.splitlines() if line.strip()]
    except Exception:
        return []


def _parse_example_env_keys(text: str):
    keys = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("#"):
            line = line[1:].strip()
        match = re.match(r"^([A-Z][A-Z0-9_]*)=", line)
        if match:
            keys.add(match.group(1))
    return keys


def _extract_server_env_keys(server_py: Path):
    if not server_py.exists():
        return set()
    text = server_py.read_text(encoding="utf-8")
    return set(re.findall(r"os\.environ\.get\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]", text))


def _load_proxy_policy_class(root_dir: Path):
    asgi_path = root_dir / "backend" / "asgi.py"
    if not asgi_path.exists():
        return None
    root_str = str(root_dir)
    added = False
    if root_str not in sys.path:
        sys.path.insert(0, root_str)
        added = True
    try:
        spec = importlib.util.spec_from_file_location("_oilgate_cleaning_asgi_check", asgi_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return getattr(module, "ProxyPolicy", None)
    finally:
        if added and sys.path and sys.path[0] == root_str:
            sys.path.pop(0)


def validate_settings_manifest(root_dir: Path, tracked_files=None):
    root_dir = Path(root_dir)
    errors = []

    # 1. Tracked .env hygiene
    for rel in _get_tracked_files(root_dir, tracked_files):
        base = Path(rel).name
        if rel == "backend/config.example.env":
            continue
        if base == ".env" or (base.startswith(".env.") and not base.endswith(".example")):
            errors.append(f"Tracked secret-bearing env file is forbidden in git: {rel}")

    # 2. Validate settings.manifest.json
    manifest_path = root_dir / "settings.manifest.json"
    if not manifest_path.exists():
        errors.append("Missing settings.manifest.json at repository root.")
        return {"ok": False, "errors": errors}

    manifest_raw = manifest_path.read_text(encoding="utf-8")
    for pat in SECRET_PATTERNS:
        if pat.search(manifest_raw):
            errors.append("settings.manifest.json appears to contain a secret value.")
    if RAW_EMAIL_PATTERN.search(manifest_raw):
        errors.append("settings.manifest.json must not contain raw email addresses.")

    try:
        manifest = json.loads(manifest_raw)
    except json.JSONDecodeError as exc:
        errors.append(f"settings.manifest.json is invalid JSON: {exc}")
        return {"ok": False, "errors": errors}

    manifest_vars = {}
    for entry in manifest.get("variables", []):
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            errors.append("Each entry in settings.manifest.json variables must have a string name.")
            continue
        if "value" in entry:
            errors.append(f"settings.manifest.json must be key-only; remove value on {entry['name']}.")
        manifest_vars[entry["name"]] = entry

    # 3. Validate backend/config.example.env vs backend/server.py and manifest
    example_env_path = root_dir / "backend" / "config.example.env"
    if not example_env_path.exists():
        errors.append("Missing backend/config.example.env.")
    else:
        example_raw = example_env_path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            if pat.search(example_raw):
                errors.append("backend/config.example.env appears to contain a secret value.")
        example_keys = _parse_example_env_keys(example_raw)
        for name in manifest_vars:
            if name not in example_keys:
                errors.append(f'Variable "{name}" in settings.manifest.json is missing from backend/config.example.env.')
        for code_key in sorted(_extract_server_env_keys(root_dir / "backend" / "server.py")):
            if code_key not in manifest_vars:
                errors.append(f'backend/server.py reads "{code_key}" which is missing from settings.manifest.json.')
            if code_key not in example_keys:
                errors.append(f'backend/server.py reads "{code_key}" which is missing from backend/config.example.env.')

    # 4. Validate deploy/coolify-candidate.json has zero null fields and valid schema entries
    candidate_path = root_dir / "deploy" / "coolify-candidate.json"
    if not candidate_path.exists():
        errors.append("Missing deploy/coolify-candidate.json.")
        return {"ok": False, "errors": errors}

    candidate_raw = candidate_path.read_text(encoding="utf-8")
    for pat in SECRET_PATTERNS:
        if pat.search(candidate_raw):
            errors.append("deploy/coolify-candidate.json appears to contain a secret value.")
    if RAW_EMAIL_PATTERN.search(candidate_raw):
        errors.append("deploy/coolify-candidate.json must not contain raw email addresses.")

    try:
        candidate = json.loads(candidate_raw)
    except json.JSONDecodeError as exc:
        errors.append(f"deploy/coolify-candidate.json is invalid JSON: {exc}")
        return {"ok": False, "errors": errors}

    null_paths = _find_null_paths(candidate)
    if null_paths:
        errors.append(
            "deploy/coolify-candidate.json contains null binding fields: " + ", ".join(null_paths)
        )

    for req_field in REQUIRED_CANDIDATE_FIELDS:
        if req_field not in candidate:
            errors.append(f'deploy/coolify-candidate.json is missing required field "{req_field}".')

    # 5. Verify reverse-proxy X-Forwarded-* header compatibility with backend/asgi.py
    proxy_cfg = candidate.get("reverse_proxy_headers")
    if not isinstance(proxy_cfg, dict):
        errors.append("deploy/coolify-candidate.json must define reverse_proxy_headers object.")
    else:
        allowed = proxy_cfg.get("allowed_forwarded_headers")
        required_proto = proxy_cfg.get("required_forwarded_proto")
        strip_others = proxy_cfg.get("strip_other_forwarded_headers")

        if proxy_cfg.get("trusted_proxy_ip_env") != "CLEANING_TRUSTED_PROXY_IP":
            errors.append(
                'reverse_proxy_headers.trusted_proxy_ip_env must be "CLEANING_TRUSTED_PROXY_IP".'
            )
        if proxy_cfg.get("public_origin_env") != "CLEANING_PUBLIC_ORIGIN":
            errors.append(
                'reverse_proxy_headers.public_origin_env must be "CLEANING_PUBLIC_ORIGIN".'
            )

        ProxyPolicy = _load_proxy_policy_class(root_dir)
        if ProxyPolicy is None:
            errors.append("Unable to load ProxyPolicy from backend/asgi.py.")
        else:
            policy = ProxyPolicy("https://cleaning.example.invalid", "127.0.0.2")
            scope = {"client": ("127.0.0.2", 443)}

            # Verify allowed header passes ProxyPolicy
            ok_headers = Message()
            ok_headers["X-Forwarded-Proto"] = str(required_proto or "")
            if not policy.check(scope, ok_headers):
                errors.append(
                    "reverse_proxy_headers.required_forwarded_proto is rejected by backend/asgi.py ProxyPolicy."
                )

            # Verify whether backend/asgi.py rejects extra X-Forwarded-* headers (like X-Forwarded-For)
            extra_headers = Message()
            extra_headers["X-Forwarded-Proto"] = "https"
            extra_headers["X-Forwarded-For"] = "203.0.113.10"
            asgi_rejects_extra_forwarded = not policy.check(scope, extra_headers)

            if asgi_rejects_extra_forwarded:
                if strip_others is not True:
                    errors.append(
                        "backend/asgi.py ProxyPolicy rejects extra X-Forwarded-* headers with HTTP 403; "
                        "deploy/coolify-candidate.json must set reverse_proxy_headers.strip_other_forwarded_headers=true."
                    )
                normalized_allowed = [h.lower() for h in (allowed if isinstance(allowed, list) else [])]
                if normalized_allowed != ["x-forwarded-proto"]:
                    errors.append(
                        'backend/asgi.py ProxyPolicy only permits ["X-Forwarded-Proto"]; '
                        f"deploy/coolify-candidate.json declares {allowed!r}."
                    )

    return {"ok": len(errors) == 0, "errors": errors}


def main():
    root_dir = Path(__file__).resolve().parent.parent
    result = validate_settings_manifest(root_dir)
    if not result["ok"]:
        print("FAIL: oilgate-cleaning pre-release settings check failed:", file=sys.stderr)
        for err in result["errors"]:
            print(f"  - {err}", file=sys.stderr)
        sys.exit(1)
    print(
        "PASS: oilgate-cleaning settings manifest, Coolify template schema, and backend/asgi.py ProxyPolicy compatibility verified."
    )


if __name__ == "__main__":
    main()

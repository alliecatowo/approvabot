"""Regression tests for ApprovaBot GitHub App identity manifests, scope, icon, and docs."""

from __future__ import annotations

import copy
import datetime
import json
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
IDENTITY_DIR = REPO_ROOT / "examples" / "approvabot-identity"
CHECKS_MANIFEST_PATH = IDENTITY_DIR / "approvabot-checks-manifest.v1.json"
COMMENT_MANIFEST_PATH = IDENTITY_DIR / "approvabot-comment-manifest.v1.json"
INSTALL_SCOPE_PATH = IDENTITY_DIR / "approvabot-install-scope.v1.json"
ICON_SVG_PATH = IDENTITY_DIR / "approvabot-icon.svg"
DOCS_PATH = REPO_ROOT / "docs" / "approvabot-identity.md"

SVG_NS = "http://www.w3.org/2000/svg"
SHA_40_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_64_RE = re.compile(r"^[0-9a-f]{64}$")
PLACEHOLDER_HTTPS_RE = re.compile(
    r"^https://(example\.invalid|approvabot\.example)/[A-Za-z0-9._/-]+$"
)

FORBIDDEN_BASE_PERMISSIONS = frozenset(
    {
        "actions",
        "administration",
        "contents",
        "deployments",
        "environments",
        "issues",
        "members",
        "organization_administration",
        "organization_hooks",
        "organization_projects",
        "organization_secrets",
        "organization_self_hosted_runners",
        "packages",
        "pages",
        "repository_hooks",
        "secrets",
        "security_events",
        "statuses",
        "workflows",
        "write-all",
    }
)

REQUIRED_AUDIT_RECEIPT_FIELDS = (
    "installation_id",
    "repository",
    "pr_number",
    "base_sha",
    "head_sha",
    "workflow_ref",
    "engine_digest",
    "token_minted_at",
    "token_revoked_at",
    "action",
    "non_approval_attestation",
)

EXPECTED_PUBLIC_ACTION_REPO = "alliecatowo/claude-review-gate-action"
EXPECTED_PUBLIC_ACTION_SHA = "cdd3ad0c77daaccedebdb80bbeb66bf4d2e53cd8"
EXPECTED_PUBLIC_WORKFLOW_PIN = "5aadac657a127a41cc94c33ef5ff40f4465d9868"
EXPECTED_PUBLIC_ENGINE_PIN = "d280bad81a0fa60154e3cde9f8689a9b49fc830e"

FORBIDDEN_SVG_TAGS = frozenset(
    {
        "script",
        "foreignobject",
        "iframe",
        "object",
        "embed",
        "image",
        "animate",
        "animatetransform",
        "set",
        "style",
    }
)


def parse_json_strict(raw_text: str) -> dict[str, Any]:
    """Parse JSON strictly, rejecting duplicate object keys and non-standard constants."""

    def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Duplicate JSON key detected: {key!r}")
            result[key] = value
        return result

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"Invalid JSON constant detected: {token!r}")

    parsed = json.loads(
        raw_text,
        object_pairs_hook=_no_duplicate_keys,
        parse_constant=_reject_constant,
    )
    if not isinstance(parsed, dict):
        raise ValueError("JSON root must be an object")
    return parsed


def load_json_strict(path: Path) -> dict[str, Any]:
    """Load and strictly parse a UTF-8 JSON file."""
    return parse_json_strict(path.read_text(encoding="utf-8"))


def validate_github_app_manifest(
    data: dict[str, Any], *, expected_role: str
) -> list[str]:
    """Validate least-privilege invariants for an ApprovaBot GitHub App manifest."""
    violations: list[str] = []

    if expected_role not in {"checks", "comment"}:
        violations.append(f"Unsupported expected_role: {expected_role!r}")
        return violations

    if data.get("public") is not False:
        violations.append("Manifest must keep public=false during sandbox phase")
    if data.get("request_oauth_on_install") is not False:
        violations.append("Manifest must set request_oauth_on_install=false")
    if data.get("setup_on_update") is not False:
        violations.append("Manifest must set setup_on_update=false")

    default_events = data.get("default_events")
    if default_events != []:
        violations.append(
            f"Manifest must keep default_events empty ([]), got {default_events!r}"
        )

    hook = data.get("hook_attributes")
    if not isinstance(hook, dict) or hook.get("active") is not False:
        violations.append("Manifest must keep hook_attributes.active=false")
    else:
        hook_url = hook.get("url")
        if not isinstance(hook_url, str) or not PLACEHOLDER_HTTPS_RE.match(hook_url):
            violations.append(
                f"hook_attributes.url must use a placeholder HTTPS URL, got {hook_url!r}"
            )

    for url_key in ("url", "setup_url", "redirect_url"):
        url_value = data.get(url_key)
        if not isinstance(url_value, str) or not PLACEHOLDER_HTTPS_RE.match(url_value):
            violations.append(
                f"Manifest {url_key} must use a placeholder HTTPS URL, got {url_value!r}"
            )

    permissions = data.get("default_permissions")
    if not isinstance(permissions, dict):
        violations.append("Manifest default_permissions must be a JSON object")
        return violations

    for perm_name in permissions:
        if perm_name in FORBIDDEN_BASE_PERMISSIONS:
            violations.append(f"Forbidden permission present: {perm_name!r}")

    if expected_role == "checks":
        if "pull_requests" in permissions:
            violations.append(
                "Checks manifest must NOT request pull_requests permission"
            )
        expected_perms = {"checks": "write", "metadata": "read"}
        if permissions != expected_perms:
            violations.append(
                f"Checks manifest permissions must equal {expected_perms!r}, got {permissions!r}"
            )
        if data.get("name") != "approvabot-sandbox":
            violations.append(
                f"Checks manifest name must be 'approvabot-sandbox', got {data.get('name')!r}"
            )
    elif expected_role == "comment":
        if "checks" in permissions:
            violations.append("Comment manifest must NOT request checks permission")
        expected_perms = {"metadata": "read", "pull_requests": "write"}
        if permissions != expected_perms:
            violations.append(
                f"Comment manifest permissions must equal {expected_perms!r}, got {permissions!r}"
            )

    return violations


def validate_install_scope(data: dict[str, Any]) -> list[str]:
    """Validate two-zone separation, selected scope, token policy, and audit schema."""
    violations: list[str] = []

    if data.get("schema_version") != "1.0":
        violations.append(f"Expected schema_version '1.0', got {data.get('schema_version')!r}")
    if data.get("live_app_registered") is not False:
        violations.append("live_app_registered must be false for unregistered design artifact")

    identity = data.get("publisher_identity")
    if not isinstance(identity, dict):
        violations.append("Missing publisher_identity object")
    else:
        if identity.get("expected_app_id") is not None:
            violations.append("expected_app_id must be null before live registration")
        if identity.get("require_performed_via_github_app") is not True:
            violations.append("require_performed_via_github_app must be true")

    zones = data.get("two_zone_separation")
    if not isinstance(zones, dict):
        violations.append("Missing two_zone_separation object")
    else:
        z1 = zones.get("zone1_review_runtime")
        z2 = zones.get("zone2_optional_publisher")
        if not isinstance(z1, dict):
            violations.append("Missing zone1_review_runtime object")
        else:
            if z1.get("workflow_permissions") != {
                "contents": "read",
                "pull-requests": "read",
            }:
                violations.append("Zone 1 workflow_permissions must be read-only")
            for flag in (
                "forbid_github_app_signing_keys",
                "forbid_write_installation_tokens",
                "forbid_pr_code_checkout",
                "require_exact_head_and_base_binding",
                "require_changed_line_evidence",
            ):
                if z1.get(flag) is not True:
                    violations.append(f"Zone 1 {flag} must be true")

        if not isinstance(z2, dict):
            violations.append("Missing zone2_optional_publisher object")
        else:
            for flag in (
                "forbid_ai_provider_credentials",
                "forbid_model_inference",
                "require_live_pr_head_and_base_match",
                "forbid_forks_and_cross_repo",
                "require_pinned_engine_sha_and_digest",
                "require_oidc_broker_before_public_marketplace",
            ):
                if z2.get(flag) is not True:
                    violations.append(f"Zone 2 {flag} must be true")
            if z2.get("allowed_events") != ["pull_request"]:
                violations.append("Zone 2 allowed_events must be ['pull_request']")

    scope = data.get("installation_scope")
    if not isinstance(scope, dict):
        violations.append("Missing installation_scope object")
    else:
        if scope.get("repository_selection") != "selected":
            violations.append("installation_scope.repository_selection must be 'selected'")
        preserved = scope.get("preserve_report_only_defaults_for")
        if not isinstance(preserved, list) or not {
            "alliecatowo/lumen",
            "alliecatowo/ticket-master",
        }.issubset(set(preserved)):
            violations.append(
                "installation_scope must preserve alliecatowo/lumen and alliecatowo/ticket-master on report-only defaults"
            )
        if scope.get("repo_by_repo_graduation_required") is not True:
            violations.append("repo_by_repo_graduation_required must be true")
        if scope.get("independent_evidence_review_required") is not True:
            violations.append("independent_evidence_review_required must be true")

    surface = data.get("publication_surface")
    if not isinstance(surface, dict):
        violations.append("Missing publication_surface object")
    else:
        for false_flag in (
            "allow_summary_comment",
            "allow_issue_filing",
            "allow_pr_reviews_or_approvals",
            "allow_merge_or_auto_merge",
            "allow_bypass_roles",
        ):
            if surface.get(false_flag) is not False:
                violations.append(f"publication_surface.{false_flag} must be false")

    token_policy = data.get("token_policy")
    if not isinstance(token_policy, dict):
        violations.append("Missing token_policy object")
    else:
        ttl = token_policy.get("jwt_max_ttl_seconds")
        if not isinstance(ttl, int) or isinstance(ttl, bool) or not (1 <= ttl <= 300):
            violations.append(
                f"token_policy.jwt_max_ttl_seconds must be an integer in [1, 300], got {ttl!r}"
            )
        if token_policy.get("single_repository_scoping_required") is not True:
            violations.append("single_repository_scoping_required must be true")
        if token_policy.get("scope_field") != "repository_ids":
            violations.append("token_policy.scope_field must be 'repository_ids'")
        if token_policy.get("permissions_intersection") != {"checks": "write"}:
            violations.append(
                "token_policy.permissions_intersection must equal {'checks': 'write'}"
            )
        if token_policy.get("verify_granted_permissions_before_use") is not True:
            violations.append("verify_granted_permissions_before_use must be true")
        if token_policy.get("revoke_via_delete_installation_token_always") is not True:
            violations.append("revoke_via_delete_installation_token_always must be true")
        if token_policy.get("expose_token_to_provider_prompts") is not False:
            violations.append("expose_token_to_provider_prompts must be false")
        if token_policy.get("expose_token_to_pr_code_jobs") is not False:
            violations.append("expose_token_to_pr_code_jobs must be false")

    dist = data.get("distribution_separation")
    if not isinstance(dist, dict):
        violations.append("Missing distribution_separation object")
    else:
        if dist.get("public_action_repository") != EXPECTED_PUBLIC_ACTION_REPO:
            violations.append("Unexpected public_action_repository")
        if dist.get("public_action_release_tag") != "v0.1.0":
            violations.append("Unexpected public_action_release_tag")
        if dist.get("public_action_release_sha") != EXPECTED_PUBLIC_ACTION_SHA:
            violations.append("Unexpected public_action_release_sha")
        if dist.get("public_workflow_pin_sha") != EXPECTED_PUBLIC_WORKFLOW_PIN:
            violations.append("Unexpected public_workflow_pin_sha")
        if dist.get("public_engine_pin_sha") != EXPECTED_PUBLIC_ENGINE_PIN:
            violations.append("Unexpected public_engine_pin_sha")
        if dist.get("modifies_existing_public_v0_1_0_release") is not False:
            violations.append("modifies_existing_public_v0_1_0_release must be false")

    audit = data.get("audit_receipt_schema")
    if not isinstance(audit, dict):
        violations.append("Missing audit_receipt_schema object")
    else:
        req_fields = audit.get("required_fields")
        if not isinstance(req_fields, list):
            violations.append("audit_receipt_schema.required_fields must be a list")
        else:
            missing = [f for f in REQUIRED_AUDIT_RECEIPT_FIELDS if f not in req_fields]
            if missing:
                violations.append(f"Missing required audit receipt fields: {missing!r}")

        example = audit.get("example_receipt")
        if not isinstance(example, dict):
            violations.append("audit_receipt_schema.example_receipt must be an object")
        else:
            for field in REQUIRED_AUDIT_RECEIPT_FIELDS:
                if field not in example:
                    violations.append(f"example_receipt missing field: {field!r}")
            for sha_field in ("base_sha", "head_sha"):
                val = example.get(sha_field)
                if not isinstance(val, str) or not SHA_40_RE.match(val):
                    violations.append(f"example_receipt.{sha_field} must be 40-char lowercase hex")
            digest = example.get("engine_digest")
            if not isinstance(digest, str) or not DIGEST_64_RE.match(digest):
                violations.append("example_receipt.engine_digest must be 64-char lowercase hex")
            minted = example.get("token_minted_at")
            revoked = example.get("token_revoked_at")
            if isinstance(minted, str) and isinstance(revoked, str):
                try:
                    t_minted = datetime.datetime.fromisoformat(minted.replace("Z", "+00:00"))
                    t_revoked = datetime.datetime.fromisoformat(revoked.replace("Z", "+00:00"))
                    if t_revoked < t_minted:
                        violations.append("example_receipt token_revoked_at precedes token_minted_at")
                except ValueError as exc:
                    violations.append(f"Invalid ISO-8601 timestamp in example_receipt: {exc}")
            else:
                violations.append("example_receipt timestamps must be ISO-8601 strings")
            attestation = example.get("non_approval_attestation")
            if not isinstance(attestation, str) or not attestation.strip():
                violations.append("example_receipt.non_approval_attestation must be non-empty")

    return violations


def _strip_svg_namespace(tag: str) -> str:
    if tag.startswith("{") and "}" in tag:
        return tag.split("}", 1)[1].lower()
    return tag.lower()


def validate_svg_icon(svg_text: str) -> list[str]:
    """Validate deterministic, accessible, script-free, external-URL-free SVG icon."""
    violations: list[str] = []

    lower_raw = svg_text.lower()
    if "<!doctype" in lower_raw or "<!entity" in lower_raw:
        violations.append("SVG must not contain DOCTYPE or ENTITY declarations")

    # Strip the exact W3C SVG namespace declaration before checking for raw URLs.
    raw_without_xmlns = svg_text.replace(f'xmlns="{SVG_NS}"', "", 1)
    lower_stripped = raw_without_xmlns.lower()
    for forbidden_uri in ("http://", "https://", "javascript:", "data:", "file://"):
        if forbidden_uri in lower_stripped:
            violations.append(f"SVG contains forbidden external/script URI scheme: {forbidden_uri!r}")

    try:
        root = ET.fromstring(svg_text)
    except ET.ParseError as exc:
        violations.append(f"Invalid SVG XML: {exc}")
        return violations

    if _strip_svg_namespace(root.tag) != "svg":
        violations.append(f"SVG root tag must be <svg>, got {root.tag!r}")
    if root.attrib.get("viewBox") != "0 0 128 128":
        violations.append(f"SVG viewBox must be '0 0 128 128', got {root.attrib.get('viewBox')!r}")
    if root.attrib.get("role") != "img":
        violations.append(f"SVG root must set role='img', got {root.attrib.get('role')!r}")

    title_texts: list[str] = []
    desc_texts: list[str] = []

    for elem in root.iter():
        local_tag = _strip_svg_namespace(elem.tag)
        if local_tag in FORBIDDEN_SVG_TAGS:
            violations.append(f"SVG contains forbidden element <{local_tag}>")
        if local_tag == "title" and elem.text and elem.text.strip():
            title_texts.append(elem.text.strip())
        if local_tag == "desc" and elem.text and elem.text.strip():
            desc_texts.append(elem.text.strip())

        for attr_name, attr_value in elem.attrib.items():
            attr_local = _strip_svg_namespace(attr_name)
            if attr_local.startswith("on"):
                violations.append(f"SVG contains forbidden event handler attribute {attr_name!r}")
            if attr_local in {"href", "src"}:
                violations.append(f"SVG contains forbidden reference attribute {attr_name!r}")
            lower_val = attr_value.lower()
            for forbidden_uri in ("http://", "https://", "javascript:", "data:"):
                if forbidden_uri in lower_val:
                    violations.append(
                        f"SVG attribute {attr_name!r} contains forbidden URI {forbidden_uri!r}"
                    )

    if "ApprovaBot Icon" not in title_texts:
        violations.append("SVG must include <title>ApprovaBot Icon</title>")
    if not desc_texts:
        violations.append("SVG must include a non-empty <desc> element")

    return violations


def validate_no_secrets_or_host_paths(text: str) -> list[str]:
    """Ensure artifacts contain zero host paths and zero real credential patterns."""
    violations: list[str] = []

    host_path_patterns = (
        re.compile(r"/" + "Users" + r"/"),
        re.compile(r"/" + "home" + r"/[A-Za-z0-9_.-]+/"),
        re.compile(r"C:\\\\" + "Users" + r"\\\\", re.IGNORECASE),
    )
    for pattern in host_path_patterns:
        if pattern.search(text):
            violations.append(f"Detected host-specific path matching {pattern.pattern!r}")

    secret_patterns = (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        re.compile(r"\b(?:ghp|ghs|gho|ghu)_[A-Za-z0-9]{20,}\b"),
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        re.compile(r"\bsk-(?:ant|proj|live)-[A-Za-z0-9_-]{16,}\b"),
    )
    for pattern in secret_patterns:
        if pattern.search(text):
            violations.append(f"Detected secret-like material matching {pattern.pattern!r}")

    return violations


class TestApprovaBotIdentity(unittest.TestCase):
    def test_strict_json_parsing_and_duplicate_key_rejection(self) -> None:
        for path in (CHECKS_MANIFEST_PATH, COMMENT_MANIFEST_PATH, INSTALL_SCOPE_PATH):
            parsed = load_json_strict(path)
            self.assertIsInstance(parsed, dict, f"{path.name} must parse to a JSON object")

        with self.assertRaises(ValueError):
            parse_json_strict('{"public": false, "public": true}')

        with self.assertRaises(ValueError):
            parse_json_strict('{"jwt_max_ttl_seconds": NaN}')

    def test_checks_manifest_least_privilege_invariants(self) -> None:
        manifest = load_json_strict(CHECKS_MANIFEST_PATH)
        self.assertEqual(
            validate_github_app_manifest(manifest, expected_role="checks"),
            [],
        )
        self.assertEqual(manifest["name"], "approvabot-sandbox")
        self.assertIs(manifest["public"], False)
        self.assertIs(manifest["request_oauth_on_install"], False)
        self.assertIs(manifest["hook_attributes"]["active"], False)
        self.assertEqual(manifest["default_events"], [])
        self.assertEqual(
            manifest["default_permissions"],
            {"checks": "write", "metadata": "read"},
        )
        self.assertNotIn("pull_requests", manifest["default_permissions"])
        for forbidden in FORBIDDEN_BASE_PERMISSIONS:
            self.assertNotIn(forbidden, manifest["default_permissions"])

    def test_comment_manifest_separate_and_least_privilege(self) -> None:
        manifest = load_json_strict(COMMENT_MANIFEST_PATH)
        self.assertEqual(
            validate_github_app_manifest(manifest, expected_role="comment"),
            [],
        )
        self.assertIs(manifest["public"], False)
        self.assertIs(manifest["request_oauth_on_install"], False)
        self.assertIs(manifest["hook_attributes"]["active"], False)
        self.assertEqual(manifest["default_events"], [])
        self.assertEqual(
            manifest["default_permissions"],
            {"metadata": "read", "pull_requests": "write"},
        )
        self.assertNotIn("checks", manifest["default_permissions"])
        for forbidden in FORBIDDEN_BASE_PERMISSIONS:
            self.assertNotIn(forbidden, manifest["default_permissions"])

    def test_install_scope_schema_two_zone_token_and_audit_invariants(self) -> None:
        scope = load_json_strict(INSTALL_SCOPE_PATH)
        self.assertEqual(validate_install_scope(scope), [])
        self.assertEqual(scope["schema_version"], "1.0")
        self.assertIs(scope["live_app_registered"], False)
        self.assertEqual(scope["installation_scope"]["repository_selection"], "selected")
        self.assertIn(
            "alliecatowo/lumen",
            scope["installation_scope"]["preserve_report_only_defaults_for"],
        )
        self.assertIn(
            "alliecatowo/ticket-master",
            scope["installation_scope"]["preserve_report_only_defaults_for"],
        )
        surface = scope["publication_surface"]
        self.assertIs(surface["allow_summary_comment"], False)
        self.assertIs(surface["allow_issue_filing"], False)
        self.assertIs(surface["allow_pr_reviews_or_approvals"], False)
        self.assertIs(surface["allow_merge_or_auto_merge"], False)
        self.assertIs(surface["allow_bypass_roles"], False)
        token_policy = scope["token_policy"]
        self.assertEqual(token_policy["jwt_max_ttl_seconds"], 300)
        self.assertIs(token_policy["single_repository_scoping_required"], True)
        self.assertEqual(token_policy["scope_field"], "repository_ids")
        self.assertIs(token_policy["verify_granted_permissions_before_use"], True)
        self.assertIs(token_policy["revoke_via_delete_installation_token_always"], True)

    def test_svg_icon_valid_accessible_and_sanitized(self) -> None:
        svg_text = ICON_SVG_PATH.read_text(encoding="utf-8")
        self.assertEqual(validate_svg_icon(svg_text), [])

        root = ET.fromstring(svg_text)
        self.assertEqual(root.attrib["viewBox"], "0 0 128 128")
        self.assertEqual(root.attrib["role"], "img")
        paths = [
            elem for elem in root.iter() if _strip_svg_namespace(elem.tag) == "path"
        ]
        self.assertGreaterEqual(len(paths), 2, "Icon should include shield and check paths")

    def test_negative_overprivileged_and_unsafe_artifacts_rejected_then_recovered(
        self,
    ) -> None:
        checks_baseline = load_json_strict(CHECKS_MANIFEST_PATH)
        comment_baseline = load_json_strict(COMMENT_MANIFEST_PATH)
        scope_baseline = load_json_strict(INSTALL_SCOPE_PATH)
        svg_baseline = ICON_SVG_PATH.read_text(encoding="utf-8")

        # 1. Over-privileged checks manifests must be rejected.
        overpriv_contents = copy.deepcopy(checks_baseline)
        overpriv_contents["default_permissions"]["contents"] = "write"
        self.assertTrue(
            validate_github_app_manifest(overpriv_contents, expected_role="checks")
        )

        overpriv_pr_write = copy.deepcopy(checks_baseline)
        overpriv_pr_write["default_permissions"]["pull_requests"] = "write"
        self.assertTrue(
            validate_github_app_manifest(overpriv_pr_write, expected_role="checks")
        )

        public_manifest = copy.deepcopy(checks_baseline)
        public_manifest["public"] = True
        self.assertTrue(
            validate_github_app_manifest(public_manifest, expected_role="checks")
        )

        for forbidden_perm in (
            "administration",
            "workflows",
            "deployments",
            "issues",
            "organization_administration",
        ):
            mutated = copy.deepcopy(checks_baseline)
            mutated["default_permissions"][forbidden_perm] = "write"
            self.assertTrue(
                validate_github_app_manifest(mutated, expected_role="checks"),
                f"Expected {forbidden_perm} to be rejected",
            )

        active_webhook = copy.deepcopy(checks_baseline)
        active_webhook["hook_attributes"]["active"] = True
        active_webhook["default_events"] = ["pull_request"]
        self.assertTrue(
            validate_github_app_manifest(active_webhook, expected_role="checks")
        )

        # 2. Comment manifest adding checks:write or issues:write must be rejected.
        comment_with_checks = copy.deepcopy(comment_baseline)
        comment_with_checks["default_permissions"]["checks"] = "write"
        self.assertTrue(
            validate_github_app_manifest(comment_with_checks, expected_role="comment")
        )

        # 3. Weakened install-scope policies must be rejected.
        all_repos_scope = copy.deepcopy(scope_baseline)
        all_repos_scope["installation_scope"]["repository_selection"] = "all"
        self.assertTrue(validate_install_scope(all_repos_scope))

        approval_enabled = copy.deepcopy(scope_baseline)
        approval_enabled["publication_surface"]["allow_pr_reviews_or_approvals"] = True
        self.assertTrue(validate_install_scope(approval_enabled))

        merge_enabled = copy.deepcopy(scope_baseline)
        merge_enabled["publication_surface"]["allow_merge_or_auto_merge"] = True
        self.assertTrue(validate_install_scope(merge_enabled))

        issue_filing_enabled = copy.deepcopy(scope_baseline)
        issue_filing_enabled["publication_surface"]["allow_issue_filing"] = True
        self.assertTrue(validate_install_scope(issue_filing_enabled))

        no_revoke = copy.deepcopy(scope_baseline)
        no_revoke["token_policy"]["revoke_via_delete_installation_token_always"] = False
        self.assertTrue(validate_install_scope(no_revoke))

        excessive_ttl = copy.deepcopy(scope_baseline)
        excessive_ttl["token_policy"]["jwt_max_ttl_seconds"] = 601
        self.assertTrue(validate_install_scope(excessive_ttl))

        missing_receipt_field = copy.deepcopy(scope_baseline)
        missing_receipt_field["audit_receipt_schema"]["required_fields"].remove(
            "non_approval_attestation"
        )
        self.assertTrue(validate_install_scope(missing_receipt_field))

        reversed_timestamps = copy.deepcopy(scope_baseline)
        reversed_timestamps["audit_receipt_schema"]["example_receipt"][
            "token_revoked_at"
        ] = "2025-12-31T23:59:59Z"
        self.assertTrue(validate_install_scope(reversed_timestamps))

        # 4. Unsafe SVG payloads must be rejected.
        svg_with_script = svg_baseline.replace(
            "</svg>", "<script>alert(1)</script></svg>"
        )
        self.assertTrue(validate_svg_icon(svg_with_script))

        svg_with_onload = svg_baseline.replace('role="img"', 'role="img" onload="x()"')
        self.assertTrue(validate_svg_icon(svg_with_onload))

        svg_with_foreign = svg_baseline.replace(
            "</svg>", "<foreignObject width='10' height='10'/></svg>"
        )
        self.assertTrue(validate_svg_icon(svg_with_foreign))

        svg_with_external_https = svg_baseline.replace(
            "</svg>", '<a href="https://evil.invalid/track">x</a></svg>'
        )
        self.assertTrue(validate_svg_icon(svg_with_external_https))

        svg_with_external_http = svg_baseline.replace(
            "</svg>", '<rect data-src="http://evil.invalid/pixel" width="1" height="1"/></svg>'
        )
        self.assertTrue(validate_svg_icon(svg_with_external_http))

        svg_with_javascript = svg_baseline.replace(
            "</svg>", '<a href="javascript:alert(1)">x</a></svg>'
        )
        self.assertTrue(validate_svg_icon(svg_with_javascript))

        svg_with_doctype = '<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "x">\n' + svg_baseline
        self.assertTrue(validate_svg_icon(svg_with_doctype))

        # 5. Recovery: removing the unsafe mutations restores clean zero-violation state.
        del overpriv_contents["default_permissions"]["contents"]
        self.assertEqual(
            validate_github_app_manifest(overpriv_contents, expected_role="checks"),
            [],
        )
        all_repos_scope["installation_scope"]["repository_selection"] = "selected"
        self.assertEqual(validate_install_scope(all_repos_scope), [])
        self.assertEqual(validate_svg_icon(svg_baseline), [])

    def test_docs_references_sections_and_hygiene(self) -> None:
        docs_text = DOCS_PATH.read_text(encoding="utf-8")

        # Every file in examples/approvabot-identity/ must be referenced in docs.
        identity_files = sorted(p for p in IDENTITY_DIR.iterdir() if p.is_file())
        self.assertEqual(
            [p.name for p in identity_files],
            [
                "approvabot-checks-manifest.v1.json",
                "approvabot-comment-manifest.v1.json",
                "approvabot-icon.svg",
                "approvabot-install-scope.v1.json",
            ],
        )
        for asset in identity_files:
            rel_path = f"examples/approvabot-identity/{asset.name}"
            self.assertIn(rel_path, docs_text, f"Docs must reference {rel_path}")

        required_phrases = (
            "NO live GitHub App has been registered",
            "Zone 1",
            "Zone 2",
            "checks: write",
            "metadata: read",
            "pull_requests: write",
            "alliecatowo/lumen",
            "alliecatowo/ticket-master",
            "Uninstall & Rollback Runbook",
            "Signing-Key & Token Rotation Runbook",
            "KMS/HSM",
            "OIDC",
            "Rate Limits",
            "Audit Receipt Format",
            "DELETE /installation/token",
            EXPECTED_PUBLIC_ACTION_REPO,
            EXPECTED_PUBLIC_ACTION_SHA,
            EXPECTED_PUBLIC_WORKFLOW_PIN,
            EXPECTED_PUBLIC_ENGINE_PIN,
        )
        for phrase in required_phrases:
            self.assertIn(phrase, docs_text, f"Docs missing required phrase: {phrase!r}")

        for receipt_field in REQUIRED_AUDIT_RECEIPT_FIELDS:
            self.assertIn(
                receipt_field,
                docs_text,
                f"Docs must document audit receipt field {receipt_field!r}",
            )

        # Hygiene check: zero host paths or secrets in docs, tests, or identity artifacts.
        for path in (DOCS_PATH, Path(__file__), *identity_files):
            content = path.read_text(encoding="utf-8")
            self.assertEqual(
                validate_no_secrets_or_host_paths(content),
                [],
                f"Hygiene failure in {path}",
            )

        # Negative hygiene proof: synthetic host path & secret patterns are caught.
        fake_host_path = "/" + "Users" + "/alice/secret-repo"
        fake_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
        self.assertTrue(validate_no_secrets_or_host_paths(fake_host_path))
        self.assertTrue(validate_no_secrets_or_host_paths(fake_token))


if __name__ == "__main__":
    unittest.main()

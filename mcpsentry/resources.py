"""Declared MCP file/environment access checks, never OS-level interception."""

import fnmatch
import posixpath
import re
import unicodedata
from urllib.parse import unquote

FILE_PATTERNS = (
    ".env",
    ".env.*",
    ".ssh",
    ".ssh/*",
    ".aws/credentials",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "secrets.json",
    "credentials.json",
    "*.tfstate",
    "*.tfstate.*",
    "terraform.tfstate*",
    "*production*.json",
    "*production*.yaml",
    "*production*.yml",
    "*production*.toml",
    "*production*.env",
    "*secret*.yaml",
    "*secret*.yml",
)
ENV_PATTERNS = (
    "*API_KEY*",
    "*APIKEY*",
    "*SECRET*",
    "*TOKEN*",
    "*PASSWORD*",
    "*PRIVATE_KEY*",
    "DATABASE_URL",
)


def validate(config):
    if not isinstance(config, dict) or set(config) - {"rules"}:
        raise ValueError("Invalid resource policy")
    rules = config.get("rules", [])
    if not isinstance(rules, list) or len(rules) > 128:
        raise ValueError("Resource rules must be a bounded list")
    ids = set()
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) - {
            "id",
            "description",
            "tool",
            "path",
            "kind",
            "deny",
            "allow",
        }:
            raise ValueError("Invalid resource rule")
        if (
            not isinstance(rule.get("id"), str)
            or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", rule["id"])
            or rule["id"] in ids
        ):
            raise ValueError("Resource rules require unique bounded ids")
        ids.add(rule["id"])
        if (
            not isinstance(rule.get("description", ""), str)
            or len(rule.get("description", "")) > 2048
        ):
            raise ValueError("Invalid resource description")
        if not isinstance(rule.get("tool"), str) or not 1 <= len(rule["tool"]) <= 128:
            raise ValueError("Resource rule requires tool pattern")
        if (
            not isinstance(rule.get("path"), str)
            or not rule["path"].startswith("/")
            or len(rule["path"]) > 2048
            or re.search(r"~(?![01])", rule["path"])
        ):
            raise ValueError("Resource rule requires exact JSON pointer")
        if rule.get("kind") not in {"file", "environment"}:
            raise ValueError("Invalid resource kind")
        for key in ("allow", "deny"):
            if key in rule and (
                not isinstance(rule[key], list)
                or len(rule[key]) > 128
                or any(
                    not isinstance(p, str) or not 1 <= len(p) <= 512 for p in rule[key]
                )
            ):
                raise ValueError("Resource patterns must be bounded strings")


def normalize_path(value):
    if not isinstance(value, str) or not value or len(value) > 8192:
        raise ValueError("Invalid resource")
    for _ in range(4):
        decoded = unquote(value, errors="strict")
        if decoded == value:
            break
        value = decoded
    else:
        raise ValueError("Path decoding limit")
    value = unicodedata.normalize("NFKC", value).replace("\\", "/").casefold()
    if (
        any(ord(c) < 32 or ord(c) == 127 for c in value)
        or value.startswith("file:")
        or "://" in value
        or ".." in value.split("/")
    ):
        raise ValueError("Ambiguous resource path")
    # Reject interpolation/ADS rather than guessing a server's expansion rules.
    if any(c in value for c in ("$", "`")) or ":" in value[2:] or ":" in value[:1]:
        raise ValueError("Ambiguous resource path")
    return posixpath.normpath(value)


def path_match(path, patterns):
    parts = path.split("/")
    suffixes = ["/".join(parts[i:]) for i in range(len(parts))]
    return any(
        fnmatch.fnmatchcase(s, pattern.casefold())
        for s in suffixes
        for pattern in patterns
    )


def reasons(name, arguments, config):
    from .security import at_pointer

    found = []
    for rule in config.get("rules", []):
        if not fnmatch.fnmatchcase(name, rule["tool"]):
            continue
        value = at_pointer(arguments, rule["path"])
        values = value if isinstance(value, list) else [value]
        if not values or len(values) > 256:
            found.append("resource_invalid")
            continue
        for item in values:
            try:
                if rule["kind"] == "file":
                    path = normalize_path(item)
                    blocked = path_match(
                        path, FILE_PATTERNS + tuple(rule.get("deny", []))
                    )
                    allowed = "allow" not in rule or path_match(path, rule["allow"])
                    reason = "sensitive_file_access"
                else:
                    if not isinstance(item, str) or not re.fullmatch(
                        r"[A-Za-z_][A-Za-z0-9_]{0,255}", item
                    ):
                        raise ValueError("Invalid environment name")
                    name_value = item.upper()
                    blocked = any(
                        fnmatch.fnmatchcase(name_value, p.upper())
                        for p in ENV_PATTERNS + tuple(rule.get("deny", []))
                    )
                    allowed = "allow" not in rule or any(
                        fnmatch.fnmatchcase(name_value, p.upper())
                        for p in rule["allow"]
                    )
                    reason = "sensitive_environment_access"
                if blocked:
                    found.append(reason)
                elif not allowed:
                    found.append("resource_not_allowed")
            except (ValueError, UnicodeError):
                found.append("resource_invalid")
    return list(dict.fromkeys(found))

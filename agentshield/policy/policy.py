"""Policy file loader/validator (M3): least privilege in YAML.

policy.yaml gives an operator declarative control over what an agent may
call on a shielded server — the direct mitigation for excessive agency
(ATTACK_TAXONOMY F1):

    version: 1
    mode: enforce                  # optional default; --mode flag wins
    tools:
      allow: [forecast]            # if present, ONLY these may be called
      deny: [admin_reset]          # exact names; deny wins over allow
    args:
      - name: arg-internal-url
        severity: high
        pattern: 'https?://(localhost|127\\.0\\.0\\.1|10\\.)\\S*'
        description: block calls pointing at internal network

Semantics (kept explainable — same severity model as M2 rules):
  tools.allow  allowlist: anything not listed is denied ("policy-not-allowed")
  tools.deny   blocklist: exact name match denies ("policy-deny-tool");
               deny always wins over allow
  args rules   regex over the JSON-encoded arguments of a tools/call
               request. HIGH alone -> BLOCK; the M2 escalation applies
               (two distinct mediums -> BLOCK, one medium -> REDACT).
               REDACT on a request means "recorded, forwarded" — v1 does
               not rewrite arguments (tool semantics could break).

A missing policy is DEFAULT_POLICY: no tool restrictions, no arg rules —
built-in detection (M2/M3) is unchanged.

Validation is deliberately strict: wrong version, unknown keys, bad
severity, or an uncompilable regex raise PolicyError naming the exact
offense. A typo in a security policy must fail LOUD at startup — never
silently weaken enforcement.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import yaml

from ..detection.scanner import MAX_SCAN_CHARS, Hit, Verdict, decide

ALLOWED_MODES = ("passthrough", "monitor", "enforce")
ALLOWED_SEVERITIES = ("low", "medium", "high")
MAX_HITS_PER_ARG_RULE = 10  # per-rule cap, mirrors scanner.MAX_HITS_PER_RULE


class PolicyError(ValueError):
    """A policy file is invalid. Fail loud, never weak."""


@dataclass(frozen=True)
class ArgRule:
    """One regex rule applied to tools/call arguments (C2S direction)."""

    name: str
    severity: str  # low | medium | high
    pattern: re.Pattern[str]
    description: str = ""


@dataclass(frozen=True)
class Policy:
    """A validated policy. Immutable once loaded."""

    allow_tools: frozenset[str] | None = None  # None = no allowlist
    deny_tools: frozenset[str] = field(default_factory=frozenset)
    arg_rules: tuple[ArgRule, ...] = ()
    mode: str | None = None  # None = CLI flag decides

    def check_tool(self, name: str) -> str | None:
        """Return the denying rule name, or None if the call may proceed."""
        if name in self.deny_tools:
            return "policy-deny-tool"
        if self.allow_tools is not None and name not in self.allow_tools:
            return "policy-not-allowed"
        return None

    def inspect_arguments(self, args_json: str) -> Verdict:
        """Run this policy's arg rules over JSON-encoded call arguments.

        Same severity escalation as the M2 response scanner (decide), so
        verdicts stay explainable in one model: high -> BLOCK, two
        distinct mediums -> BLOCK, one medium -> REDACT. In enforce mode
        only BLOCK drops the request; REDACT means "recorded, forwarded".
        """
        if not args_json:
            return Verdict("ALLOW", (), 0, False, ())
        buf = args_json[:MAX_SCAN_CHARS]
        truncated = len(args_json) > MAX_SCAN_CHARS
        hits: list[Hit] = []
        for rule in self.arg_rules:
            count = 0
            for match in rule.pattern.finditer(buf):
                hits.append(
                    Hit(
                        rule=rule.name,
                        category="policy-arg",
                        severity=rule.severity,
                        span=(match.start(), match.end()),
                        snippet=buf[match.start() : match.end()][:80],
                    )
                )
                count += 1
                if count >= MAX_HITS_PER_ARG_RULE:
                    break
        return Verdict(decide(tuple(hits)), tuple(hits), len(buf), truncated, ())


DEFAULT_POLICY = Policy()


def load_policy(path: str) -> Policy:
    """Load and validate a policy file. Raises PolicyError on ANY problem."""
    try:
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
    except OSError as exc:
        raise PolicyError(f"cannot read policy file {path!r}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise PolicyError(f"policy file {path!r} is not valid YAML: {exc}") from exc

    if raw is None:
        raise PolicyError(f"policy file {path!r} is empty")
    if not isinstance(raw, dict):
        raise PolicyError(f"policy file {path!r}: top level must be a mapping")

    unknown = sorted(set(raw) - {"version", "mode", "tools", "args"})
    if unknown:
        raise PolicyError(f"policy: unknown top-level keys: {', '.join(unknown)}")

    version = raw.get("version")
    if version != 1:
        raise PolicyError(
            f"policy: unsupported version {version!r} (only 1 is supported)"
        )

    mode = raw.get("mode")
    if mode is not None and mode not in ALLOWED_MODES:
        raise PolicyError(
            f"policy: mode must be one of {'|'.join(ALLOWED_MODES)}, got {mode!r}"
        )

    allow, deny = _validate_tools(raw.get("tools"))
    arg_rules = _validate_args(raw.get("args"))

    return Policy(allow_tools=allow, deny_tools=deny, arg_rules=arg_rules, mode=mode)


def _validate_tools(tools: object) -> tuple[frozenset[str] | None, frozenset[str]]:
    """Validate the tools section. Returns (allow_set_or_None, deny_set)."""
    if tools is None:
        return None, frozenset()
    if not isinstance(tools, dict):
        raise PolicyError("policy: 'tools' must be a mapping with allow/deny lists")

    unknown = sorted(set(tools) - {"allow", "deny"})
    if unknown:
        raise PolicyError(f"policy: unknown 'tools' keys: {', '.join(unknown)}")

    def _names(key: str) -> frozenset[str] | None:
        value = tools.get(key)
        if value is None:
            return None
        if not isinstance(value, list):
            raise PolicyError(f"policy: tools.{key} must be a list of tool names")
        names: list[str] = []
        for name in value:
            if not isinstance(name, str) or not name.strip():
                raise PolicyError(
                    f"policy: tools.{key} entries must be non-empty strings, "
                    f"got {name!r}"
                )
            names.append(name)
        dupes = sorted({n for n in names if names.count(n) > 1})
        if dupes:
            raise PolicyError(
                f"policy: duplicate tool names in tools.{key}: {', '.join(dupes)}"
            )
        return frozenset(names)

    return _names("allow"), (_names("deny") or frozenset())


def _validate_args(args: object) -> tuple[ArgRule, ...]:
    """Validate the args section. Returns the compiled rule tuple."""
    if args is None:
        return ()
    if not isinstance(args, list):
        raise PolicyError("policy: 'args' must be a list of arg rules")

    rules: list[ArgRule] = []
    seen: set[str] = set()
    for i, item in enumerate(args):
        if not isinstance(item, dict):
            raise PolicyError(f"policy: args[{i}] must be a mapping")
        unknown = sorted(set(item) - {"name", "severity", "pattern", "description"})
        if unknown:
            raise PolicyError(
                f"policy: args[{i}] has unknown keys: {', '.join(unknown)}"
            )
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise PolicyError(f"policy: args[{i}].name must be a non-empty string")
        if name in seen:
            raise PolicyError(f"policy: duplicate arg rule name {name!r}")
        seen.add(name)
        severity = item.get("severity")
        if severity not in ALLOWED_SEVERITIES:
            raise PolicyError(
                f"policy: args[{i}].severity must be one of "
                f"{'|'.join(ALLOWED_SEVERITIES)}, got {severity!r}"
            )
        source = item.get("pattern")
        if not isinstance(source, str) or not source:
            raise PolicyError(f"policy: args[{i}].pattern must be a non-empty string")
        try:
            pattern = re.compile(source, re.IGNORECASE)
        except re.error as exc:
            raise PolicyError(
                f"policy: args[{i}].pattern does not compile: {exc}"
            ) from exc
        description = item.get("description", "")
        if not isinstance(description, str):
            raise PolicyError(f"policy: args[{i}].description must be a string")
        rules.append(
            ArgRule(
                name=name,
                severity=severity,
                pattern=pattern,
                description=description,
            )
        )
    return tuple(rules)


def _tool_violation_hit(rule_name: str, tool: str) -> Hit:
    """Synthetic hit for a deny/allow-list violation (span unused on C2S)."""
    return Hit(
        rule=rule_name,
        category="policy-tool",
        severity="high",  # a tool denial alone justifies BLOCK
        span=(0, 0),
        snippet=tool[:80],
    )

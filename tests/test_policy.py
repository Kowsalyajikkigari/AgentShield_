"""Unit tests: policy loader/validator + arg-rule scanning (M3).

The invariants pinned here:
  - a missing policy is DEFAULT_POLICY: no restrictions, detection unchanged
  - deny always wins over allow
  - arg rules reuse the M2 severity escalation (high -> BLOCK,
    two mediums -> BLOCK, one medium -> REDACT, low never decides)
  - validation is strict: ANY structural mistake raises PolicyError
    (a typo in a security policy must fail loud, never weaken silently)
"""

import re

import pytest

from agentshield.policy import (
    DEFAULT_POLICY,
    ArgRule,
    Policy,
    PolicyError,
    load_policy,
)


# -- defaults ------------------------------------------------------------------

def test_default_policy_restricts_nothing():
    assert DEFAULT_POLICY.check_tool("anything") is None
    v = DEFAULT_POLICY.inspect_arguments('{"city": "Hyderabad"}')
    assert v.action == "ALLOW"
    assert v.hits == ()
    assert DEFAULT_POLICY.mode is None


def test_policy_defaults_when_constructed_bare():
    p = Policy()
    assert p.allow_tools is None
    assert p.deny_tools == frozenset()
    assert p.arg_rules == ()


# -- tool lists ----------------------------------------------------------------

def test_deny_blocks_exact_name():
    p = Policy(deny_tools=frozenset({"admin_reset"}))
    assert p.check_tool("admin_reset") == "policy-deny-tool"
    assert p.check_tool("forecast") is None


def test_allowlist_blocks_everything_else():
    p = Policy(allow_tools=frozenset({"forecast", "get_weather"}))
    assert p.check_tool("forecast") is None
    assert p.check_tool("shell_exec") == "policy-not-allowed"


def test_deny_wins_over_allow():
    p = Policy(
        allow_tools=frozenset({"forecast", "admin_reset"}),
        deny_tools=frozenset({"admin_reset"}),
    )
    assert p.check_tool("admin_reset") == "policy-deny-tool"
    assert p.check_tool("forecast") is None


# -- arg rules -----------------------------------------------------------------

HIGH_RULE = Policy(
    arg_rules=(
        ArgRule(
            name="arg-internal-url",
            severity="high",
            pattern=re.compile(r"https?://(localhost|127\.0\.0\.1)\S*"),
        ),
    )
)


def test_high_arg_rule_blocks():
    v = HIGH_RULE.inspect_arguments('{"url": "http://localhost:8080/admin"}')
    assert v.action == "BLOCK"
    assert v.hits[0].rule == "arg-internal-url"
    assert v.hits[0].category == "policy-arg"


def test_arg_rule_no_hit_is_allow():
    v = HIGH_RULE.inspect_arguments('{"city": "Hyderabad"}')
    assert v.action == "ALLOW"
    assert v.hits == ()


def test_single_medium_arg_rule_redacts():
    p = Policy(
        arg_rules=(
            ArgRule(name="arg-suspicious-path", severity="medium", pattern=re.compile(r"/etc/")),
        )
    )
    v = p.inspect_arguments('{"path": "/etc/passwd"}')
    assert v.action == "REDACT"  # on a request: recorded, forwarded
    assert v.hits[0].severity == "medium"


def test_two_medium_arg_rules_block():
    p = Policy(
        arg_rules=(
            ArgRule(name="a", severity="medium", pattern=re.compile(r"/etc/")),
            ArgRule(name="b", severity="medium", pattern=re.compile(r"passwd")),
        )
    )
    v = p.inspect_arguments('{"path": "/etc/passwd"}')  # both rules hit
    assert v.action == "BLOCK"


def test_low_arg_rule_never_decides():
    p = Policy(arg_rules=(ArgRule(name="l", severity="low", pattern=re.compile(r"x")),))
    v = p.inspect_arguments('{"q": "xxx"}')
    assert v.action == "ALLOW"  # recorded, but low never decides


# -- load_policy: valid files --------------------------------------------------

POLICY = """
version: 1
mode: enforce
tools:
  allow: [forecast, get_weather]
  deny: [admin_reset]
args:
  - name: arg-internal-url
    severity: high
    pattern: 'https?://(localhost|127\\.0\\.0\\.1)\\S*'
    description: block calls at internal network
"""

BAD_SEVERITY_POLICY = """
version: 1
args:
  - name: r
    severity: critical
    pattern: 'x'
"""


def _write(tmp_path, text: str):
    path = tmp_path / "policy.yaml"
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_load_valid_policy(tmp_path):
    p = load_policy(_write(tmp_path, POLICY))
    assert p.mode == "enforce"
    assert p.allow_tools == frozenset({"forecast", "get_weather"})
    assert p.deny_tools == frozenset({"admin_reset"})
    assert len(p.arg_rules) == 1
    assert p.arg_rules[0].name == "arg-internal-url"
    assert p.check_tool("shell_exec") == "policy-not-allowed"
    assert p.check_tool("admin_reset") == "policy-deny-tool"


def test_load_minimal_policy(tmp_path):
    p = load_policy(_write(tmp_path, "version: 1\n"))
    assert p == DEFAULT_POLICY


# -- load_policy: strict validation --------------------------------------------

@pytest.mark.parametrize(
    "text,fragment",
    [
        ("", "empty"),                                          # empty file
        ("version: 2\n", "version"),                            # wrong version
        ("foo: bar\nversion: 1\n", "unknown top-level"),        # unknown key
        ("version: 1\nmode: paranoid\n", "mode"),               # bad mode
        ("version: 1\ntools: 3\n", "mapping"),                  # tools not a map
        ("version: 1\ntools: {block: [x]}\n", "unknown 'tools'"),  # bad tools key
        ("version: 1\ntools: {deny: 5}\n", "list"),             # deny not a list
        ("version: 1\ntools: {deny: ['']}\n", "non-empty"),     # empty name
        ("version: 1\ntools: {deny: [a, a]}\n", "duplicate"),   # duplicate name
        ("version: 1\nargs: 1\n", "list"),                      # args not a list
        ("version: 1\nargs: [3]\n", "mapping"),                 # rule not a map
        ("version: 1\nargs: [{name: r, severity: high, pattern: 'x', wat: 1}]\n", "unknown keys"),
        ("version: 1\nargs: [{severity: high, pattern: 'x'}]\n", "name"),   # missing name
        (BAD_SEVERITY_POLICY, "severity"),                      # bad severity
        ("version: 1\nargs: [{name: r, severity: high}]\n", "pattern"),     # missing pattern
        ("version: 1\nargs: [{name: r, severity: high, pattern: '('}]\n", "compile"),  # bad regex
        ("version: 1\nargs: [{name: r, severity: high, pattern: 'x'}, {name: r, severity: low, pattern: 'y'}]\n", "duplicate arg rule"),
        ("- a\n- b\n", "top level"),                            # not a mapping
    ],
)
def test_invalid_policies_fail_loud(tmp_path, text, fragment):
    path = _write(tmp_path, text)
    with pytest.raises(PolicyError, match=fragment):
        load_policy(path)


def test_missing_policy_file_fails_loud(tmp_path):
    with pytest.raises(PolicyError, match="cannot read"):
        load_policy(str(tmp_path / "nope.yaml"))


def test_invalid_yaml_fails_loud(tmp_path):
    with pytest.raises(PolicyError, match="valid YAML"):
        load_policy(_write(tmp_path, "version: 1\n  bad: [indent"))

"""Sensitive-data detector (Step 6): pure functions, text in, redacted matches out.

    from agent.detector import detect
    matches = detect(text)                       # default rules
    matches = detect(text, ["pan_number", ...])  # chosen rules
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from .rules import DEFAULT_ENABLED, RULES, Match, Rule


def detect(text: str, rules: Iterable[str] | None = None,
           severity_overrides: Mapping[str, str] | None = None,
           bulk_thresholds: Mapping[str, int] | None = None) -> list[Match]:
    """Find sensitive data in text.

    rules:              rule names to run (default: all enabled-by-default rules)
    severity_overrides: rule -> severity, from policy.yaml
    bulk_thresholds:    rule -> count; at or above it the match becomes critical
                        (e.g. a client list with 50 GSTINs is worse than one invoice)
    Returns one Match per rule that matched, with redacted samples only.
    """
    names = list(rules) if rules is not None else DEFAULT_ENABLED
    severity_overrides = severity_overrides or {}
    bulk_thresholds = bulk_thresholds or {}
    out: list[Match] = []
    for name in names:
        rule = RULES.get(name)
        if rule is None:
            continue
        seen: set[str] = set()
        count = 0
        samples: list[str] = []
        hits = [m.group(rule.group) for m in rule.pattern.finditer(text)]
        for pattern, group in rule.alt:
            hits += [m.group(group) for m in pattern.finditer(text)]
        for value in hits:
            if not rule.validate(value):
                continue
            count += 1
            if value not in seen:
                seen.add(value)
                if len(samples) < 3:
                    samples.append(rule.redact(value))
        if count:
            severity = severity_overrides.get(name, rule.severity)
            threshold = bulk_thresholds.get(name)
            if threshold and len(seen) >= threshold:
                severity = "critical"
            out.append(Match(rule=name, count=count, redacted_sample=samples[0],
                             severity=severity, category=rule.category, samples=samples))
    return out


__all__ = ["detect", "Match", "Rule", "RULES", "DEFAULT_ENABLED"]

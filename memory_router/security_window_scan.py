"""Scan the windows that join neighbouring fields of one field group."""

from __future__ import annotations

from dataclasses import replace

from . import security_mentions, security_provenance, security_rules, security_windows
from .scan_windows import bounded_skip_fragments
from .security_models import MAX_CLEAN_WINDOW_CHARS, SafetyFinding, _WindowScanContext
from .unicode_security import UnicodeScanDeadlineExceeded


def scan_window(  # NOSONAR
    context: _WindowScanContext,
    key: str,
    window: str,
    fragments: list[str],
    *,
    skip: bool = False,
) -> None:
    if context.limit_reached:
        return
    if skip:
        context.skip_windows += 1
        count, limit = context.skip_windows, context.max_skip_windows
    else:
        context.rolling_windows += 1
        count, limit = context.rolling_windows, context.max_rolling_windows
    if count > limit:
        context.result.add(SafetyFinding("window_limit", "span_limit"))
        context.limit_reached = True
        return
    strip_inword_digits = any(fragment in context.keycap_values for fragment in fragments)
    reviewed = isinstance(window, security_provenance.ReviewedText)
    if not reviewed and (window, strip_inword_digits) in context.clean_windows:
        if security_rules._deadline_reached(
            context.result, context.deadline, context.time_limit_match
        ):
            context.limit_reached = True
        return
    cache_key = key, window, strip_inword_digits
    cached = context.scan_cache.get(cache_key)
    if cached is None:
        try:
            split_findings = security_rules._split_instruction_rule_scan(
                window,
                deadline=context.deadline,
                strip_inword_digits=strip_inword_digits,
                all_hits=isinstance(window, security_provenance.ReviewedText),
            )
            detector_findings = security_rules._amg_scan(
                f"rolling.{key}",
                window,
                operation=context.operation,
                deadline=context.deadline,
                all_hits=isinstance(window, security_provenance.ReviewedText),
            )
        except UnicodeScanDeadlineExceeded:
            context.result.add(
                SafetyFinding(context.time_limit_match or "time_limit", "span_limit")
            )
            context.limit_reached = True
            return
        context.scan_cache[cache_key] = split_findings, detector_findings
        if (
            not reviewed
            and not split_findings
            and not detector_findings
            and len(window) <= MAX_CLEAN_WINDOW_CHARS
        ):
            context.clean_windows.add((window, strip_inword_digits))
    else:
        split_findings, detector_findings = cached
    for finding in split_findings:
        if isinstance(
            window, security_provenance.ReviewedText
        ) and security_provenance.wholly_reviewed(finding, window):
            continue
        if finding.reason == "span_limit":
            context.result.add(finding)
            context.limit_reached = True
            return
        if (
            isinstance(window, security_provenance.ReviewedText)
            or security_mentions.window_rule_is_new(
                context, finding, window, fragments, strip_inword_digits
            )
        ) and not security_rules._bare_secret_name_fragments(finding.matched, fragments):
            context.result.add(SafetyFinding(finding.matched, "split_instruction"))
    for finding in detector_findings:
        if isinstance(window, security_provenance.ReviewedText):
            if not security_provenance.wholly_reviewed(finding, window):
                context.result.add(finding)
            continue
        if security_mentions.window_detector_is_new(context, finding, window, fragments, key):
            # The redacted excerpts show the reviewer the value that spans the fields.
            context.result.add(replace(finding, reason="split_instruction"))
    if security_rules._deadline_reached(context.result, context.deadline, context.time_limit_match):
        context.limit_reached = True


def scan_rolling_group(  # NOSONAR
    context: _WindowScanContext, group: list[tuple[str, str]]
) -> None:
    if group and isinstance(group[0][1], security_provenance.ReviewedText):
        fragments: list[str] = []
        for key, value in group:
            fragments.append(value)
            for marked_window in security_provenance.sequence_windows(
                fragments, deadline=context.deadline
            ):
                scan_window(context, key, marked_window, fragments)
            if len(fragments) > 2:
                for marked_window in security_provenance.sequence_windows(
                    fragments[-2:], deadline=context.deadline
                ):
                    scan_window(context, key, marked_window, fragments[-2:])
            if context.limit_reached:
                return
        return
    spaced = ""
    compact = ""
    compact_tail = ""
    fragments = []
    for key, value in group:
        if fragments:
            for window in security_windows._junction_variants(spaced, compact, value):
                scan_window(context, key, window, [*fragments, value])
            for window in security_windows._trim_evasion_variants(
                fragments[-1], value, deadline=context.deadline
            ):
                scan_window(context, key, window, [fragments[-1], value])
        spaced = security_windows._bounded_append(spaced, value)
        compact = security_windows._bounded_utf8_suffix(f"{compact}{value}".encode())
        if fragments:
            compact_tail = security_windows._bounded_utf8_suffix(f"{compact_tail}{value}".encode())
        fragments.append(value)
        if len(fragments) >= 2:
            mixed = f"{security_windows._bounded_utf8_prefix(fragments[0].encode())} {compact_tail}"
            for window in dict.fromkeys((spaced, compact, mixed)):
                scan_window(context, key, window, fragments)
        if context.limit_reached:
            return


def scan_skip_groups(
    context: _WindowScanContext, groups: tuple[list[tuple[str, str]], ...]
) -> None:
    for group in groups:
        if not group:
            continue
        context.skip_windows = 0
        for fragments in bounded_skip_fragments([value for _, value in group]):
            windows = (
                security_provenance.sequence_windows(fragments, deadline=context.deadline)
                if isinstance(fragments[0], security_provenance.ReviewedText)
                else security_windows._sequence_join_variants(fragments, deadline=context.deadline)
            )
            for window in windows:
                scan_window(context, group[-1][0], window, fragments, skip=True)
            if context.limit_reached:
                return

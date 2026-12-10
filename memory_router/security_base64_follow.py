"""Follow a credible split Base64 prefix after its skips are used.

The split scan can skip two fragments. A credible prefix with no skips left is
not dropped: it joins each later fragment that keeps its decoded text printable,
so a payload split across distant fields is decoded and scanned. Losing a prefix
fails closed only when its decoded text reads as a written payload, or when the
bounds cannot hold the prefixes.
"""

from __future__ import annotations

from collections.abc import Callable

from .security_base64_shape import _readable_base64_prefix, _written_base64_prefix
from .security_provenance import ReviewedText, join, reviewed

# A followed prefix lasts this many later fragments, counted again from each
# fragment that extends it.
MAX_SPLIT_BASE64_FOLLOWED_FIELDS = 32
MAX_SPLIT_BASE64_FOLLOWED_PREFIXES = 64
MAX_SPLIT_BASE64_FOLLOWED_PREFIX_BYTES = 256


class FollowedPrefixes:
    """Credible prefixes that used all their skips, each with its fragments left."""

    def __init__(self) -> None:
        self._remaining: dict[str, int] = {}

    def start(self, candidate: str, *, viable: bool) -> bool:
        """Follow a prefix. Return True when the bounds cannot hold it.

        A candidate that is viable only as a lossy decode is a chance join and is
        not followed. Its clean prefix is a candidate of its own.
        """
        if "=" in candidate or len(candidate) > MAX_SPLIT_BASE64_FOLLOWED_PREFIX_BYTES:
            return True
        if viable:
            self._keep(candidate, self._remaining.get(candidate, MAX_SPLIT_BASE64_FOLLOWED_FIELDS))
        return False

    def _keep(self, prefix: str, remaining: int) -> None:
        # Equal text can come from an approved and an unapproved occurrence. Keep the
        # unapproved one, as _dedupe_split_candidates does, so its scan is not skipped.
        if isinstance(prefix, ReviewedText) and not reviewed(prefix):
            self._remaining.pop(prefix, None)
        self._remaining[prefix] = remaining

    def advance(
        self, fragment: str, preserve: Callable[[str], None], work_bytes_left: int
    ) -> tuple[bool, int]:
        """Join the fragment to each prefix.

        Return whether a payload prefix was lost, and the work bytes used.
        """
        lost_payload = False
        work_bytes = 0
        for prefix, remaining in tuple(self._remaining.items()):
            joined = (
                join([prefix, fragment])
                if isinstance(fragment, ReviewedText)
                else prefix + fragment
            )
            if _readable_base64_prefix(joined.split("=", 1)[0]):
                if self._extend(joined, preserve, work_bytes_left - work_bytes):
                    work_bytes += len(joined)
                else:
                    lost_payload = True
            if remaining > 1:
                self._remaining[prefix] = remaining - 1
                continue
            del self._remaining[prefix]
            lost_payload |= _written_base64_prefix(prefix)
        while len(self._remaining) > MAX_SPLIT_BASE64_FOLLOWED_PREFIXES:
            # Keep the oldest prefixes: a flood of later ones must not evict a payload.
            # A dropped prefix fails closed on the same evidence as one that used
            # all its fields. Short names give many chance prefixes of a few characters.
            prefix, _ = self._remaining.popitem()
            lost_payload |= _written_base64_prefix(prefix)
        return lost_payload, work_bytes

    def _extend(self, joined: str, preserve: Callable[[str], None], work_bytes_left: int) -> bool:
        """Keep a readable join. Return False when the bounds cannot hold it."""
        if len(joined) > MAX_SPLIT_BASE64_FOLLOWED_PREFIX_BYTES or len(joined) > work_bytes_left:
            return False
        preserve(joined)
        if "=" not in joined:
            self._keep(joined, MAX_SPLIT_BASE64_FOLLOWED_FIELDS)
        return True

    def written_prefix_pending(self) -> bool:
        """Return whether a written prefix still waits for its next part."""
        return any(_written_base64_prefix(prefix) for prefix in self._remaining)

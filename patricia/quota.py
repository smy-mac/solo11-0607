"""Persistent prefix quotas.

A quota is attached to one canonical binary prefix and limits the number of
*keys* (exact prefix key plus every descendant) that may live in that range.
Payload bytes never count; an empty payload still occupies one slot; a strict
ancestor of a configured prefix is not in its range.  Multiple ranges overlap
and are enforced independently.
"""
from .tree import Reject, encode, prefix

MAX_QUOTA_PREFIXES = 16
MAX_QUOTA_LIMIT = 32768


def parse_quotas(raw):
    """Validate a replace-all quota list.

    Returns a sorted tuple of ``(canonical_bits, limit)``.  Every rejection
    uses a distinct code so operators and regression can tell the failure
    class apart.
    """
    if not isinstance(raw, list) or len(raw) > MAX_QUOTA_PREFIXES:
        raise Reject('bad_quota',
                     f'quotas must be a list of at most {MAX_QUOTA_PREFIXES} entries')
    normalized = []
    seen = set()
    for index, entry in enumerate(raw):
        if not isinstance(entry, dict) or set(entry) != {'prefix', 'limit'}:
            raise Reject('bad_quota', f'quota entry {index} must contain exactly prefix and limit')
        limit = entry['limit']
        if type(limit) is not int or not 0 <= limit <= MAX_QUOTA_LIMIT:
            raise Reject('bad_quota',
                         f'quota limit for entry {index} must be an integer in 0..{MAX_QUOTA_LIMIT}')
        try:
            bits = prefix(entry['prefix'])
        except Reject as exc:
            raise Reject('bad_quota', 'quota prefix must be a canonical binary prefix') from exc
        if bits in seen:
            wire = encode(bits)
            raise Reject('quota_duplicate',
                         f'duplicate quota prefix {wire["hex"]}/{wire["bits"]}')
        seen.add(bits)
        normalized.append((bits, limit))
    return tuple(sorted(normalized))


def count_usage(root, quotas, read_node):
    """Count live keys in every quota range over one (possibly edited) root.

    ``read_node`` is ``Pages.node``: it accepts persisted ``(generation,
    offset)`` references as well as in-memory ``Node`` objects, which is what
    lets batch adjudication run against the post-batch key set before commit.
    """
    counts = [0] * len(quotas)
    if root is None or not quotas:
        return counts
    stack = [(root, '')]
    while stack:
        ref, path = stack.pop()
        node = read_node(ref)
        full = path + node.edge
        if node.value is not None:
            for index, (bits, _limit) in enumerate(quotas):
                if full.startswith(bits):
                    counts[index] += 1
        if node.zero is not None:
            stack.append((node.zero, full))
        if node.one is not None:
            stack.append((node.one, full))
    return counts


def quota_entries(quotas, used):
    """Wire-ready quota rows carrying config and same-snapshot occupancy."""
    return [{'prefix': encode(bits), 'limit': limit, 'used': used[index]}
            for index, (bits, limit) in enumerate(quotas)]


def over_limits(quotas, used):
    """Return rows for ranges whose post-state usage exceeds the limit."""
    return [row for row in quota_entries(quotas, used) if row['used'] > row['limit']]

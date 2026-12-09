"""Shared fixed-input window scenario for regression tests and the offline verifier.

The whole window switch is deterministic: no random input. Two thousand forty-eight
11-bit prefixes are written in ascending number order, 32 keys per batch. The payload
is the low 8 bits of the number repeated 512 times. Numbers divisible by 8 get expiry
point 10, numbers congruent to 1 mod 8 get expiry point 20; every other rule is
permanent. A separate permanent empty prefix carries an empty payload and serves as
the fallback ancestor.
"""
import base64

from support import key

N_RECORDS = 2048
WIDTH = 11
BATCH_KEYS = 32
PAYLOAD_REPEAT = 512
EXPIRY_FIRST_MOD = 0
EXPIRY_FIRST_TICK = 10
EXPIRY_SECOND_MOD = 1
EXPIRY_SECOND_TICK = 20
BUDGET_BYTES = 3_400_000
PEAK_QUOTA_BYTES = BUDGET_BYTES
CHECKPOINT_LOGICAL_LIMIT = 1_350_000
ADVANCE10_VERSION = 66
ADVANCE10_TICK = 10
ADVANCE10_EXPIRED = 256
REINSERT_VERSION = 67
COMPACT_VERSION = 67
ADVANCE20_VERSION = 68
ADVANCE20_TICK = 20
ADVANCE20_EXPIRED = 256
READER_OPEN_VERSION = 65


def bits_for(number):
    return f'{number:0{WIDTH}b}'


def payload_bytes(number):
    return bytes([number & 0xFF]) * PAYLOAD_REPEAT


def payload_b64(number):
    return base64.b64encode(payload_bytes(number)).decode()


def ff_payload_b64():
    return base64.b64encode(b'\xff').decode()


def expiry_for(number):
    if number % 8 == EXPIRY_FIRST_MOD:
        return EXPIRY_FIRST_TICK
    if number % 8 == EXPIRY_SECOND_MOD:
        return EXPIRY_SECOND_TICK
    return None


def write_op(number, with_expiry=True):
    op = {'op': 'insert', 'prefix': key(bits_for(number)), 'payload': payload_b64(number)}
    if with_expiry:
        expires = expiry_for(number)
        if expires is not None:
            op['expires_at'] = expires
    return op


def setup_batches():
    """Yield the 64 request op lists (ascending order, 32 keys each)."""
    for start in range(0, N_RECORDS, BATCH_KEYS):
        yield [write_op(n) for n in range(start, start + BATCH_KEYS)]


def empty_prefix_op():
    return {'op': 'insert', 'prefix': key(''), 'payload': ''}


def expected_sequence(tick, n0_payload=None):
    """Independent oracle for the scan of prefix '' at a window position.

    ``n0_payload`` is the base64 payload of the permanent re-insertion of key 0
    (version 67) or None while key 0 is still the expired original rule.
    """
    expected = [{'prefix': key(''), 'payload': ''}]
    for n in range(N_RECORDS):
        if n == 0 and n0_payload is not None:
            expected.append({'prefix': key(bits_for(0)), 'payload': n0_payload})
            continue
        expires = expiry_for(n)
        if expires is not None and expires <= tick:
            continue
        expected.append({'prefix': key(bits_for(n)), 'payload': payload_b64(n)})
    return expected


def scan_all(call, view, bits='', limit=64):
    """Paginate a full scan through ``call`` (returns decoded reply dicts)."""
    cursor = None
    items = []
    version = tick = None
    pages = 0
    while True:
        page = call('scan', view=view, prefix=key(bits), cursor=cursor, limit=limit)
        assert page.get('ok', True), page
        version = page['version']
        tick = page.get('tick')
        pages += 1
        items.extend(page['items'])
        cursor = page['cursor']
        if cursor is None:
            break
    return items, version, tick, pages


# Compact deterministic dataset used by the kill-recovery branches and unit tests.
RECOVERY_SEED = [
    ('', '', None),
    ('0000', 'EA==', 5),     # byte 0x10, expires at 5
    ('0001', 'YQ==', 10),    # 'a', expires at 10
    ('0010', 'Yg==', None),   # 'b', permanent
    ('0011', 'Yw==', 10),    # 'c', expires at 10
    ('0100', 'ZA==', None),  # 'd', permanent
]


def recovery_seed_ops():
    ops = []
    for bits, raw, expires in RECOVERY_SEED:
        op = {'op': 'insert', 'prefix': key(bits), 'payload': raw}
        if expires is not None:
            op['expires_at'] = expires
        ops.append(op)
    return ops


def recovery_model(tick):
    """Expected scan('') sequence for the recovery seed at ``tick``."""
    result = []
    for bits, raw, expires in RECOVERY_SEED:
        if expires is not None and expires <= tick:
            continue
        result.append({'prefix': key(bits), 'payload': raw})
    return result

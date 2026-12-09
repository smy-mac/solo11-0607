"""Compressed binary trie over immutable node and payload references."""
from dataclasses import dataclass, replace
import base64
import binascii
import re


class Reject(Exception):
    def __init__(self, code, detail=None):
        self.code = code
        self.detail = detail
        super().__init__(code)


def prefix(obj):
    if not isinstance(obj, dict) or set(obj) != {'bits', 'hex'}:
        raise Reject('bad_prefix')
    n, text = obj['bits'], obj['hex']
    if (type(n) is not int or not 0 <= n <= 128 or not isinstance(text, str)
            or len(text) != 2 * ((n + 7) // 8) or not re.fullmatch('[0-9a-f]*', text)):
        raise Reject('bad_prefix')
    bits = ''.join(f'{b:08b}' for b in bytes.fromhex(text))
    if '1' in bits[n:]:
        raise Reject('bad_prefix')
    return bits[:n]


def encode(bits):
    padded = bits + '0' * (-len(bits) % 8)
    return {'bits': len(bits), 'hex': bytes(int(padded[i:i+8], 2)
                                             for i in range(0, len(padded), 8)).hex()}


def payload(text):
    if not isinstance(text, str) or len(text) > 684:
        raise Reject('bad_payload')
    try:
        raw = base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error):
        raise Reject('bad_payload') from None
    if len(raw) > 512 or base64.b64encode(raw).decode() != text:
        raise Reject('bad_payload')
    return raw


@dataclass(frozen=True, slots=True)
class Node:
    edge: str
    value: object = None
    zero: object = None
    one: object = None

    def child(self, bit):
        return self.zero if bit == '0' else self.one

    def attach(self, bit, child):
        return replace(self, **{'zero' if bit == '0' else 'one': child})


def common(a, b):
    for i, (left, right) in enumerate(zip(a, b)):
        if left != right:
            return i
    return min(len(a), len(b))


def edit(ref, key, action, value, read, root=False):
    if ref is None:
        if action != 'insert':
            raise Reject('missing_key')
        return Node(key, value)
    node = read(ref)
    shared = common(key, node.edge)
    if shared < len(node.edge):
        if action != 'insert':
            raise Reject('missing_key')
        old = replace(node, edge=node.edge[shared:])
        parent = Node(key[:shared], value if shared == len(key) else None)
        parent = parent.attach(old.edge[0], old)
        if shared < len(key):
            parent = parent.attach(key[shared], Node(key[shared:], value))
        return parent
    rest = key[shared:]
    if rest:
        node = node.attach(rest[0], edit(node.child(rest[0]), rest, action, value, read))
    else:
        if (node.value is not None) == (action == 'insert'):
            raise Reject('exists' if action == 'insert' else 'missing_key')
        node = replace(node, value=value)
    if not root and node.value is None:
        children = [c for c in (node.zero, node.one) if c is not None]
        if not children:
            return None
        if len(children) == 1:
            child = read(children[0])
            return replace(child, edge=node.edge + child.edge)
    return node


def ancestors(root, query, read, item, longest=False):
    key = ''
    hits = []
    while root is not None:
        node = read(root)
        key += node.edge
        if not query.startswith(key):
            break
        if node.value is not None:
            hits.append((key, node.value))
        root = node.child(query[len(key)]) if len(query) > len(key) else None
    return [item(*hit) for hit in (hits[-1:] if longest else hits)]


def scan(root, query, after, read):
    """Seek by subtree intervals, visiting only the suffix after the cursor."""
    def visit(ref, parent):
        node = read(ref)
        key = parent + node.edge
        if not (key.startswith(query) or query.startswith(key)):
            return
        if after is not None and key <= after and not after.startswith(key):
            return
        if key.startswith(query) and (after is None or key > after) and node.value is not None:
            yield key, node.value
        branches = ('0', '1') if key.startswith(query) else (query[len(key)],)
        for bit in branches:
            child = node.child(bit)
            lower = key + bit
            if child is not None and (after is None or lower > after or after.startswith(lower)):
                yield from visit(child, key)
    return visit(root, '')

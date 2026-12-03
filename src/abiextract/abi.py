'''Parse ABI JSON and derive canonical signatures, selectors, and topics.'''

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .keccak import keccak256

ABIEntry = dict[str, Any]


def load_abi(path: str | Path) -> list[ABIEntry]:
    '''Load a top-level ABI array from a JSON file.'''
    payload = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(payload, list):
        raise ValueError('ABI JSON must be a top-level array')
    return [item for item in payload if isinstance(item, dict)]


def _canonical_type(param: ABIEntry) -> str:
    type_name = str(param.get('type', ''))
    if not type_name.startswith('tuple'):
        return type_name
    components = param.get('components') or []
    inner = ','.join(
        _canonical_type(component)
        for component in components
        if isinstance(component, dict)
    )
    return f'({inner}){type_name[5:]}'


def signature(entry: ABIEntry) -> str:
    '''Return the canonical signature used by Keccak hashing.'''
    name = str(entry.get('name', ''))
    inputs = entry.get('inputs') or []
    params = ','.join(
        _canonical_type(param)
        for param in inputs
        if isinstance(param, dict)
    )
    return f'{name}({params})'


def function_selector(entry: ABIEntry) -> str:
    '''Return the 4-byte function selector as a 0x-prefixed hex string.'''
    return '0x' + keccak256(signature(entry).encode('utf-8'))[:4].hex()


def event_topic(entry: ABIEntry) -> str:
    '''Return the 32-byte event signature topic as a 0x-prefixed hex string.'''
    return '0x' + keccak256(signature(entry).encode('utf-8')).hex()


def extract_functions(abi: list[ABIEntry]) -> list[dict[str, Any]]:
    '''Return selector rows for every function entry.'''
    rows = []
    for entry in abi:
        if entry.get('type') != 'function':
            continue
        sig = signature(entry)
        rows.append({
            'name': entry.get('name', ''),
            'signature': sig,
            'selector': function_selector(entry),
            'state_mutability': entry.get('stateMutability', ''),
        })
    return rows


def extract_events(abi: list[ABIEntry]) -> list[dict[str, Any]]:
    '''Return topic rows for every event entry.'''
    rows = []
    for entry in abi:
        if entry.get('type') != 'event':
            continue
        sig = signature(entry)
        rows.append({
            'name': entry.get('name', ''),
            'signature': sig,
            'topic': event_topic(entry),
            'anonymous': bool(entry.get('anonymous', False)),
        })
    return rows

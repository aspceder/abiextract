'''Command line entry point for abiextract.'''

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .abi import extract_events, extract_functions, load_abi


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='abiextract',
        description='Extract ABI selectors and event topics.',
    )
    parser.add_argument('abi', type=Path, help='Path to an ABI JSON array.')
    parser.add_argument('--selectors', action='store_true', help='Print function selectors.')
    parser.add_argument('--topics', action='store_true', help='Print event topics.')
    parser.add_argument('--json', action='store_true', help='Emit structured JSON.')
    return parser


def _selected(args: argparse.Namespace) -> tuple[bool, bool]:
    both = not (args.selectors or args.topics)
    return args.selectors or both, args.topics or both


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        abi = load_abi(args.abi)
    except (OSError, ValueError) as exc:
        print(f'abiextract: {exc}', file=sys.stderr)
        return 2
    functions = extract_functions(abi)
    events = extract_events(abi)
    show_functions, show_events = _selected(args)
    if args.json:
        payload: dict[str, object] = {}
        if show_functions:
            payload['functions'] = functions
        if show_events:
            payload['events'] = events
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    if show_functions:
        for row in functions:
            print(f"{row['selector']}  {row['signature']}")
    if show_events:
        for row in events:
            suffix = '  [anonymous]' if row['anonymous'] else ''
            print(f"{row['topic']}  {row['signature']}{suffix}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from abiextract.abi import event_topic, extract_events, extract_functions, function_selector, signature
from abiextract.keccak import keccak256

TRANSFER_ABI = [
    {
        'type': 'function',
        'name': 'transfer',
        'stateMutability': 'nonpayable',
        'inputs': [
            {'name': 'to', 'type': 'address'},
            {'name': 'amount', 'type': 'uint256'},
        ],
        'outputs': [{'name': '', 'type': 'bool'}],
    },
    {
        'type': 'event',
        'name': 'Transfer',
        'anonymous': False,
        'inputs': [
            {'name': 'from', 'type': 'address', 'indexed': True},
            {'name': 'to', 'type': 'address', 'indexed': True},
            {'name': 'amount', 'type': 'uint256', 'indexed': False},
        ],
    },
]


class KeccakTests(unittest.TestCase):
    def test_empty_string_vector(self):
        digest = keccak256(b'').hex()
        self.assertEqual(digest, 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')


class AbiTests(unittest.TestCase):
    def test_function_selector(self):
        entry = TRANSFER_ABI[0]
        self.assertEqual(signature(entry), 'transfer(address,uint256)')
        self.assertEqual(function_selector(entry), '0xa9059cbb')

    def test_event_topic(self):
        entry = TRANSFER_ABI[1]
        topic = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
        self.assertEqual(event_topic(entry), topic)

    def test_tuple_signature(self):
        entry = {
            'type': 'function',
            'name': 'fill',
            'inputs': [
                {
                    'type': 'tuple[]',
                    'components': [
                        {'type': 'address'},
                        {'type': 'uint256'},
                    ],
                },
            ],
        }
        self.assertEqual(signature(entry), 'fill((address,uint256)[])')

    def test_extract_lists(self):
        functions = extract_functions(TRANSFER_ABI)
        events = extract_events(TRANSFER_ABI)
        self.assertEqual(len(functions), 1)
        self.assertEqual(len(events), 1)
        self.assertFalse(events[0]['anonymous'])


if __name__ == '__main__':
    unittest.main()

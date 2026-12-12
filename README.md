# abiextract

`abiextract` reads an Ethereum ABI JSON file and prints the 4-byte selector for each function or the 32-byte topic for each event. It is useful when wiring RPC filters or checking calldata by hand.

## Behavior

- Loads a top-level JSON array, the shape produced by solc and most explorers.
- Builds canonical signatures, including nested tuple components and array suffixes.
- Computes Keccak-256 in pure Python; no network calls and no external packages.
- `--selectors` prints only functions, `--topics` prints only events, and no flag prints both.
- `--json` returns a single object for scripts that prefer structured output.
- Anonymous events are included but marked in JSON output.

## Usage

```sh
PYTHONPATH=src python -m abiextract.cli token.abi.json --selectors
```

```text
0xa9059cbb  transfer(address,uint256)
0x095ea7b3  approve(address,uint256)
```

Event topics:

```sh
PYTHONPATH=src python -m abiextract.cli token.abi.json --topics
```

## Caveats

- The ABI must be a JSON array. Artifact wrappers that store the ABI under an `abi` key are not unwrapped.
- Overloaded functions keep the same name and differ by signature; output is not deduplicated.
- Keccak-256 is intentionally not SHA3-256. The implementation follows the original Keccak padding.

## Tests

```sh
PYTHONPATH=src python -m unittest discover -s tests -v
```

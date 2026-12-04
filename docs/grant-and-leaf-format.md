# Grant and leaf format

The specification and the worked guide live in [forestrie/protocol](https://github.com/forestrie/protocol):

- [`spec/log-authority-and-grants.md`](https://github.com/forestrie/protocol/blob/main/spec/log-authority-and-grants.md) — the normative wire map (§2.1) and commitment (§4).
- [`vectors/grant-and-leaf-format.md`](https://github.com/forestrie/protocol/blob/main/vectors/grant-and-leaf-format.md) — examples in Go, TypeScript and Python.
- [`vectors/fixtures/`](https://github.com/forestrie/protocol/tree/main/vectors/fixtures) — the conformance vectors that `tests/fixtures/` here copies.

The leaf is the mmr profile -01 leaf (protocol ADR-0072 D1 and D3): `mmr.LeafValue(mmrIndex, 0x01 || idtimestamp, InnerHash(...))`, from go-merklelog's `mmr` package. `LeafCommitment` takes the grant leaf's MMR node index for it. The fixtures were copied from protocol commit `ecc8a1d`.

This repository does not restate them.

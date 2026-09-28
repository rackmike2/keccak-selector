# keccak-selector

A dependency-free Rust implementation of Ethereum's Keccak-256 and the 4-byte
function selectors derived from canonical signatures. Whitespace is stripped
and parameter lists are re-joined with commas before hashing, so
`transfer(address, uint256)` and `transfer(address,uint256)` resolve to the
same selector. Digests use the original Keccak padding expected by the EVM,
not the SHA3-256 variant.

The CLI accepts any number of signatures and prints them either as plain
lines, as a JSON array, or as a sorted lookup table backed by a hash map
index.

```
cargo run --quiet -- transfer(address,uint256)
```

```
0xa9059cbb  transfer(address,uint256)
```

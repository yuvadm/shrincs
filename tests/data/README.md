# Upstream SHRINCS fixtures

`signatures.csv` contains the `pubkey`, `message`, `ctx`, and `signature`
columns from `signatures_valid.csv`, with LF line endings and no private inputs.
The rows are in the original order. These fixtures are derived from the
CC0-1.0-or-MIT [Python reference] (used under CC0-1.0).

To regenerate, run `python3 gen_test_vectors.py` from a checkout of the pinned
revision, then select those four columns. Before selecting columns, check that
the SHA-256 of `test_vectors/signatures_valid.csv` matches the upstream tracked
`test_vectors/signatures_valid.csv.fp`:

```text
25e48a0ead2232b13102fb3f91c4fc75ca3400160dc05c94cb48ffbdffa548c4
```

[Python reference]: https://github.com/SHRINCS/shrincs-bip/tree/ab78e53e09736576adc53a76a0e6aa0efbc8b6b7

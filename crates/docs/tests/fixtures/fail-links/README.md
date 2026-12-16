# Fixture

[ok](docs/a.md) [broken file](docs/missing.md) [broken anchor](docs/a.md#no-such-heading)

```md
[ignored](docs/not-checked.md)
```

`[also ignored](docs/not-checked.md)` and [titled](docs/a.md#real-heading "Title") and [angle](<docs/a.md#real-heading>).

[ref][r] and [bad ref][b]

[r]: docs/a.md
[b]: docs/gone.md

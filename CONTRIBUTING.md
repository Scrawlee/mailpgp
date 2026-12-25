# Contributing

Bug reports and fixes are welcome. For a new feature, open an issue first, so that nobody works for nothing.

- The commands that build and test each package are in the [README](README.md#contributing).
- The encryption and the lookup are in `crates/mailpgp`. The other packages only make the requests: a fix usually goes in the Rust code, and every language gets it.
- After a change to the Rust code, run `npm run build` in `npm` and commit `go/mailpgp.wasm`, which the Go module embeds.
- Pull requests are squashed. Their title becomes the commit message, as a [Conventional Commit](https://www.conventionalcommits.org).
- A vulnerability is reported in private: see [SECURITY.md](SECURITY.md).

# Rollover library crates

This crate is an internal part of [Rollover](https://github.com/jainprateek0603/Rollover),
a tool that finds 2036/2038 time problems in embedded-Linux firmware without source code.
It is published only so that the `rollover` binary can be installed with
`cargo install rollover`; its API follows the needs of that binary and is not covered by
semantic-versioning promises beyond the exact version the binary pins.

To use Rollover, install the binary:

```
cargo install rollover
```

or download a release build from
<https://github.com/jainprateek0603/Rollover/releases>. Documentation:
<https://github.com/jainprateek0603/Rollover#readme>.

Licensed under either of Apache License, Version 2.0 or MIT licence at your option.

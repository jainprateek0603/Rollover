# DWARF test fixtures

Built from this repository's own sources with Ubuntu 24.04's GCC 13 (x86-64), for the
DWARF reader test in `crates/rollover-elf/tests/dwarf.rs`:

```sh
gcc -g -O2 -shared -fPIC -Wl,-soname,libmix.so -o libmix-dbg-x86_64.so corpus/probes/libmix/libmix.c
gcc -g -O2 -shared -fPIC -Wl,-soname,libplain.so -o libplain-dbg-x86_64.so corpus/heur/libplain/libplain.c
```

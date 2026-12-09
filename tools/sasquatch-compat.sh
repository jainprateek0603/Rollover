#!/bin/sh
# Stand-in for sasquatch (https://github.com/onekey-sec/sasquatch) for test machines.
#
# unblob extracts SquashFS with sasquatch, a patched unsquashfs that also reads vendor
# variants. For standard little-endian SquashFS 4 images the distribution's unsquashfs
# gives the same result; this wrapper drops the endianness flags unblob adds and calls it.
# The CI `unpack` job installs it as /usr/local/bin/sasquatch. Use the real sasquatch for
# vendor images (big-endian, non-standard compression).
for a in "$@"; do
  shift
  case "$a" in -le|-be) ;; *) set -- "$@" "$a" ;; esac
done
exec unsquashfs "$@"

This release fixes two problems with large packages.

- **Packages compressed with xz are inspected faster.** The file was read one byte at a
  time. A package of 513 MiB took 210 seconds, longer than the default limit of
  120 seconds, and now takes 47 seconds on the same computer.
- **A file over the size limit gets the right message.** The workspace said "Instra is not
  answering". It now names the limit and says how to raise it.

Your data and settings stay as they are. Packages over 512 MiB still need a higher
`max_package_mib`; see [Commands](https://github.com/n0bra1nce11/Instra/blob/v1.0.1/docs/CLI.md).

## Install or update

Linux on amd64. Stop `instra ui` if it is running. Download both files below into one
directory, then:

```console
$ sha256sum --check SHA256SUMS
$ tar -xzf instra_1.0.1_linux_amd64.tar.gz
$ install -D -m 0755 instra_1.0.1_linux_amd64/instra ~/.local/bin/instra
$ instra version
```

No result means that software is safe. Releases are not signed: the checksum detects
damage, but does not prove who built the file. The
[notes for 1.0.0](https://github.com/n0bra1nce11/Instra/blob/v1.0.1/docs/RELEASE_NOTES_v1.0.0.md)
list the other limits.

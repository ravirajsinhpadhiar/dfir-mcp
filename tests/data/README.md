# Test artifacts

Real, publicly distributed sample artifacts. Hives and logs are stored xz-compressed and unpacked to a temporary folder by the tests. None of them come from a real case.

| File | Origin | Licence of origin repo | SHA-256 (uncompressed) |
|---|---|---|---|
| `security.evtx.xz` | [williballenthin/python-evtx](https://github.com/williballenthin/python-evtx), `tests/data/security.evtx` | Apache-2.0 | `5f29a03cf8c1b4bfbd82c4074ccc81ecfe85d7ee15375afc352ed5025c9a4d8d` |
| `NTUSER.DAT.xz` | [mkorman90/regipy](https://github.com/mkorman90/regipy), `regipy_tests/data/NTUSER.DAT.xz` | MIT | `6a38fcea924113963e4931725cc4c2f4f10e1240234cb1867d101a1cd92cd439` |
| `SYSTEM.xz` | [mkorman90/regipy](https://github.com/mkorman90/regipy), `regipy_tests/data/SYSTEM_WIN_10_1709.xz` (Windows 10 1709, has BAM, ShimCache and one USB stick) | MIT | `327b5f8ef6aac317d5ab35ddec2aa3fb4fba008559768353347a5ca4d660f058` |
| `Amcache.hve.xz` | [mkorman90/regipy](https://github.com/mkorman90/regipy), `regipy_tests/data/amcache.hve.xz` | MIT | `bd77d59379c4be223b41aa69dddae52269e8af78f429eabee89b56e6bcd52833` |
| `microsoft_example.lnk` | [Matmaus/LnkParse3](https://github.com/Matmaus/LnkParse3), `tests/samples/microsoft_example` (base64-decoded). It is the worked example from Microsoft's [MS-SHLLINK] specification, section 3. | MIT | `09ac337f52c4c9dc49772e97060145a316cb4af076cfb122fb4a219ecbfbfdd7` |

Browser history is tested against small SQLite databases that the tests create with the real Chromium and Firefox table layouts.

[MS-SHLLINK]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/16cb4ca1-9339-4d0c-a68d-bf1d6cc0f943

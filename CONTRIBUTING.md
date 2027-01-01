# Contributing

Bug reports, questions and small fixes are welcome. For anything bigger, please open an issue first so we can agree on the approach.

## Before you open a pull request

There are no automated tests yet. Please build with `build.bat` or CMake on Windows and run `kamos.exe all` once as a normal user and once as administrator.

New commands should call the Windows API directly, only read information, and get a row in the README's table.

Keep each pull request to one change, and say in the description how you tested it.

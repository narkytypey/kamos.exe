# kamos.exe: Windows system information through the Windows API

kamos is a small C++ command-line tool that shows who you are on a Windows machine and what is around you: token, privileges, groups, network adapters, processes and system details.

It does the job of `whoami /all`, `ipconfig /all`, `tasklist` and `systeminfo` in one program, by calling the Windows API directly instead of starting those commands. I wrote it to learn how these tools get their answers.

## Commands

| Command | Shows | Main API calls |
|---|---|---|
| `kamos.exe tokeninfo` | User name, SID, privileges, group membership | `OpenProcessToken`, `GetTokenInformation`, `LookupPrivilegeNameW` |
| `kamos.exe network` | Adapters, MAC, IPv4, IPv6, DNS servers, status | `GetAdaptersAddresses` |
| `kamos.exe proclist` | PID, parent PID, name, integrity level | `CreateToolhelp32Snapshot`, `GetTokenInformation` |
| `kamos.exe sysinfo` | OS build, CPU, memory, uptime | `RtlGetVersion`, `GetSystemInfo`, `GlobalMemoryStatusEx` |
| `kamos.exe dir <path>` | Files and sizes in a folder | `FindFirstFileW` |
| `kamos.exe all` | All of the above, with `C:\` as the folder | |

## Build

You need Windows and Visual Studio 2019 or newer with the C++ tools.

```bat
git clone https://github.com/narkytypey/kamos.exe.git kamos
cd kamos
build.bat
```

Or with CMake:

```bat
cmake -B build
cmake --build build --config Release
```

## Good to know

- It reads information and changes nothing on the machine.
- `proclist` shows `n/a` for the integrity level of processes your user may not open. Run it as administrator to see more.
- Starting no child processes does not hide the tool. Security products also watch API calls, and a defender can see everything it does.
- The output is plain text only.

## Layout

```
sources/main.cpp     commands and usage text
sources/modules.cpp  one function per command
sources/utils.cpp    string conversion and headings
```

Use it only on machines you own or are allowed to test.

## License

[Unlicense](LICENSE) (public domain).

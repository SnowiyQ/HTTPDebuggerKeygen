# HTTPDebuggerKeygen

A C# keygen for [HTTP Debugger Pro](https://www.httpdebugger.com/), reverse-engineered from `HTTPDebuggerUI.exe`.

Tested on versions 9.0.0.12 and 10.x.

## Build

```sh
dotnet build -c Release
```

## Usage

Close HTTP Debugger, then run:

```sh
HTTPDebuggerKeygen.exe
```

Writes the generated key to `HKCU\SOFTWARE\MadeForNet\HTTPDebuggerPro` and launches HTTP Debugger when required by newer versions.

Use an explicit executable path if HTTP Debugger is installed in a custom location:

```sh
HTTPDebuggerKeygen.exe --exe "C:\Program Files (x86)\HTTPDebuggerPro\HTTPDebuggerUI.exe"
```

Additional options:

```text
--label <name>   Set the displayed license name
--no-launch      Generate the key without launching HTTP Debugger
--dry-run        Check compatibility without making changes
--patch-file     Apply the compatibility patch to the executable
--restore        Restore the executable from its backup
```

## License

Public domain. Educational use only.

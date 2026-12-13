# <img src="assets/logo.png" width="40" alt=""> Aftermath

> **AI-assisted project.** The code of this project was written with the help of an AI assistant,
> directed and tested by the author. Expect rough edges and please report any bug you find.

A free Windows tool, written in Rust, that looks for what an infection left behind.

**This is not an antivirus.** It does not provide real-time protection and does
not replace Microsoft Defender. No account or API key is required.

## Download

Get `Aftermath-Setup` from the
[Releases page](../../releases/latest) and run it. Windows 10 or 11, 64-bit.
Nothing else needs to be installed.

The installer is not code-signed, so Windows SmartScreen may warn you: click
"More info", then "Run anyway".

## Features

- **Known threats**: SHA-256 hashes and YARA rules.
- **Signatures**: Authenticode verification, including Windows catalog signatures.
- **Running processes**: unsigned programs in Temp or AppData, fake system names,
  encoded PowerShell commands, unusual parent processes, sustained CPU or GPU
  use, network connections.
- **Persistence**: startup folders, Run registry keys, scheduled tasks, services.
- **In-depth folder scan**: scripts, ZIP archives (with size and depth limits)
  and Roblox files (`.rbxl`, `.rbxm`, `.rbxlx`, `.rbxmx`).
- **Reversible quarantine** and a list of trusted files.
- **Progress bar** with the percentage done and the estimated time left.
- **Export**: copy the report to the clipboard, or save it as text or JSON.
- **Update check** against the GitHub releases, with the release notes. It only
  runs when you ask, unless you enable it at startup in the settings.
- **Interface** in English, French, Spanish and German, with light and dark
  themes. Both follow Windows by default.

## Build

You need Windows, [Rust](https://rustup.rs/) (MSVC toolchain) and the Visual
Studio C++ Build Tools.

```powershell
cargo build --release
```

This produces two programs in `target\release`:

- `aftermath.exe`: the graphical app.
- `aftermath-cli.exe`: the command-line version (in English).

Run as administrator to see all processes and scheduled tasks.

To create the installer yourself, install
[Inno Setup 6](https://jrsoftware.org/isinfo.php), then run:

```powershell
.\installer\build.ps1
```

## Scan modes

| Mode | What is examined |
|---|---|
| Quick | Programs and scripts in Temp, AppData, ProgramData and Downloads, plus startup entries, tasks, services and processes |
| Full | Every file on a drive, plus startup entries and processes. Can take hours |
| Folder or project | One folder in depth: file contents, scripts and archives |
| Running programs | Processes only |

## Command line

```powershell
.\target\release\aftermath-cli.exe quick              # quick scan
.\target\release\aftermath-cli.exe full D:\           # full scan
.\target\release\aftermath-cli.exe folder <folder>    # folder scan
.\target\release\aftermath-cli.exe processes          # running programs
.\target\release\aftermath-cli.exe help
```

## Reading the results

- **Known malware**: matches a recorded threat or a highly reliable rule.
- **Suspicious**: several clues, or one strong clue. This is not proof. For
  example, unsigned free software that starts with Windows shows up here. If you
  know it, mark it as trusted.
- **Information**: worth knowing, no cause for concern on its own.
- **Not scanned**: what the scanner could not read.

"Nothing found" does not guarantee that the computer is clean.

## If a threat is found

1. Quarantine the file (it can be restored).
2. Run a Microsoft Defender offline scan.
3. Change your passwords **from another device**.

## What the scanner never does

- Execute a scanned file.
- Delete or stop anything without confirmation.
- Upload your files. With the optional services and the update check off, it does not use
  the network.

## Optional services

Both are disabled until you enter your own free key in the settings. Keys are
stored in the Windows Credential Manager.

- **[MalwareBazaar](https://auth.abuse.ch/)**: downloads malware hashes from the
  last 48 hours. A full export downloaded from their website can also be imported.
- **[VirusTotal](https://www.virustotal.com/)**: sends only the SHA-256 of
  suspicious files. The free key is for non-commercial use only, limited to
  4 requests per minute and 500 per day.

## Limitations

- Rootkits and very recent threats may go unnoticed.
- RAR and 7z archives are not opened (they are listed as not scanned).
- Files over 64 MB are only checked by hash.
- Certificate revocation is checked offline, using what Windows already knows.

## Tests

```powershell
cargo test
.\target\release\aftermath-cli.exe folder tests\samples --hashes tests\test_hashes.txt
```

All test samples are harmless: no real malware is included.

## Contributing

| Folder | Content |
|---|---|
| `crates/engine` | Detection: files, signatures, YARA, processes, quarantine |
| `crates/gui` | Graphical app (egui) |
| `crates/cli` | Command-line version |
| `rules` | YARA rules ([how to add one](rules/LICENSES.md)) |
| `tests/samples` | Harmless test files |

User-facing messages use `tr!("english", "français", "español", "deutsch")`.
Before opening a pull request, run `cargo fmt`, `cargo clippy --all-targets`
and `cargo test`. Never add real malware to the repository.

## License

[MIT](LICENSE).

## Third-party rules

This project includes the
[ReversingLabs YARA rules](https://github.com/reversinglabs/reversinglabs-yara-rules)
(commit `e0a0be54`), under the MIT License, Copyright (c) 2020 ReversingLabs.
See [the license](rules/third-party/reversinglabs/LICENSE). Include it if you
distribute the program.

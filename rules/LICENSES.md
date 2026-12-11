# Included YARA rules

| Folder | Origin | License |
|---|---|---|
| `builtin/` | Written for this project | Same as the project (MIT) |
| `third-party/reversinglabs/` | https://github.com/reversinglabs/reversinglabs-yara-rules, commit `e0a0be54aa1e11ccfd6854e4f19e9476f328fd84` (2025-11-03) | MIT, Copyright (c) 2020 ReversingLabs. Full text in `third-party/reversinglabs/LICENSE` |

The MIT License allows free use and redistribution, provided its text is
included: ship it with the program.

You can add your own rules in `%LOCALAPPDATA%\Aftermath\rules`.
Check their license before sharing them.

## Writing a rule

Add a `.yar` file to `builtin/`. Set the `level` metadata to `info`,
`suspicious` or `malicious`, and write `description` in English.
`description_fr`, `description_es` and `description_de` are optional.

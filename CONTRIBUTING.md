# Contributing

Thanks for helping improve Eggy iOS Toolkit.

## Ground rules

- Contribute original code, tests, and documentation.
- Never commit application packages, game binaries, dynamic libraries, save data, device logs, screenshots, or credentials.
- Never add detection evasion, anti-cheat bypass, payment bypass, or account-access functionality.
- Keep offsets and hashes version-specific and require explicit expected values.
- Prefer synthetic fixtures and deterministic output.

## Development

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
```

On Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
python -m unittest discover -s tests -v
```

## Pull requests

- Use a descriptive title and Conventional Commit style.
- Add tests for behavior changes.
- Update documentation and known limitations.
- Confirm that generated artifacts are ignored.

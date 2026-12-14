# Contributing

Thanks for taking the time to help.

## Ground rules

- **No binaries in the repository.** Tests build the headers they need in
  memory (see `tests/fixtures.py`). Do not attach or commit executables,
  builds, or archives of real projects, in pull requests or in issues.
- **Standard library only.** The tool must run on a clean Python 3.9+.
- **Tests first.** Add a failing test that shows the bug or the new
  behaviour, then make it pass.

## Running the tests

```sh
python3 -m unittest discover -s tests -t . -v
```

CI runs the same command on Ubuntu and macOS with Python 3.9 and 3.12.

## Reporting a wrong detection

Open an issue with:

- the output of `archguard <target> --json` for the affected file only, and
- the first 1024 bytes of the file as hex (`xxd -l 1024 file`), if you are
  allowed to share them. Headers contain no game content, but check for
  yourself before posting.

## Unity Editor script

The C# script has not been verified inside Unity by the maintainers yet.
Reports that include the Unity version, the host platform and the Console
output of `Tools > Build Arch Guard > Log Current Architecture Settings`
are especially useful.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/) in English,
for example `fix: treat fat64 tables as universal`.

## License

By contributing you agree that your contribution is licensed under the MIT
License of this repository.

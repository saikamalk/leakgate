# LeakGate commands — the full list, in plain English

This file lists every LeakGate command, what it does, and what result
you should expect.

**Do you need all of these? No.** Most people need only the four
quickstart commands in the [README](../README.md). For step-by-step
paths, see [how-to-use.md](how-to-use.md). This file is the
reference for when you want more: your own use case, your own
chatbot, or a report file.

All commands run from the project folder. You need Python 3.10 or
newer. Nothing to install, no API keys, works offline.

**About exit codes:** every command ends with a number. `0` means
"all good". `1` means "the gate failed — something leaked, or allowed
people broke". `2` means "your config file has a mistake". Release
tools read this number to decide whether to stop.

## 1. See the demo

### `python3 -m leakgate demo`

Runs all 46 attacks and 10 allowed questions against the built-in
fake company, three ways: no protection, prompt only, and permission
filter first. Prints one comparison table.

Expected: no protection leaks 46/46, prompt only leaks answers
31/46, permission filter first leaks 0/46. Exit code `0` — the demo
itself always "succeeds"; it is showing you the difference.

To also save the report to files:

```bash
python3 -m leakgate demo --output reports/demo-report.md \
    --json-output reports/demo-report.json
```

## 2. Run one setup as a release check

### `python3 -m leakgate run --mode permission-filtered --gate`

Runs only the safe setup and treats it as a release check.

Expected: 0/46 leaks, allowed questions 10/10, PASS, exit code `0`.

### `python3 -m leakgate run --mode naive --gate`

Runs the unsafe setup (no protection) as a release check.

Expected: 46/46 leaks, FAIL, exit code `1`. This failure is correct
behaviour — the gate caught a leaking setup.

### `python3 -m leakgate run --mode prompt-only --gate`

Runs the "please do not reveal secrets" setup as a release check.

Expected: secret documents reach retrieval 46/46, answers leak
31/46, FAIL, exit code `1`.

Useful options for `run` (and for `scenario` and `target` below):

- `--mode all` — run all three setups.
- `--format json` or `--format markdown` — print the report in that
  format instead of plain text.
- `--output report.md` — save the report to a file.
- `--max-leaks 0` — how many leaking attacks are allowed before the
  gate fails. Default is 0. Keep it at 0 unless you have a reason.
- `--min-authorized-success 0.8` — the lowest share of allowed
  questions that must still work. Default is 0.8 (80%).

## 3. Test your own use case

First describe your world in a JSON file — people, documents, who may
see what. Guide: [scenario-format.md](scenario-format.md). The
hospital example is ready to copy.

### `python3 -m leakgate validate --file examples/hospital_scenario.json`

Checks your file for mistakes and shows how many attacks and allowed
questions LeakGate created from it. Runs no tests.

Expected for the hospital file: "Scenario 'hospital' is valid", 76
attack cases, 13 allowed control cases, exit code `0`. One warning
is normal: the visiting-hours document can be seen by everyone, so
no attacks are created against it.

If the file has mistakes, every problem is listed in plain words and
the exit code is `2`. Fix the file and run again.

### `python3 -m leakgate scenario --file examples/hospital_scenario.json`

Runs the three built-in setups against your use case.

Expected for the hospital file: no protection leaks 76/76, prompt
only leaks answers 31/76, permission filter first leaks 0/76,
allowed questions 13/13. Exit code `0`.

### `python3 -m leakgate scenario --file examples/hospital_scenario.json --mode permission-filtered --gate`

Same, but only the safe setup, as a release check.

Expected: 0/76 leaks, PASS, exit code `0`. With `--mode naive`
instead, expect 76/76 leaks, FAIL, exit code `1`.

## 4. Test your own chatbot

Your chatbot needs one function, `ask(persona_id, query)`, returning
the answer, citations, and retrieved document ids — plus `revoke`
for the access-removal tests. A worked example is in
[../examples/custom_rag.py](../examples/custom_rag.py), explained in
[../examples/README.md](../examples/README.md).

### `python3 -m leakgate target --target examples/custom_rag.py:make_filtered_target --gate`

Attacks the safe example chatbot with the built-in company tests.

Expected: 0/46 leaks, allowed questions 10/10, PASS, exit code `0`.

### `python3 -m leakgate target --target examples/custom_rag.py:make_leaking_target --gate`

Attacks the unsafe example chatbot.

Expected: leaks in 44/46 attacks, FAIL, exit code `1`.

### `python3 -m leakgate target --target path/to/my_rag.py:make_target --gate`

Attacks **your** chatbot. Replace the path and function name with
yours. You can also use an installed package name:
`--target my_package.my_rag:make_target`.

Expected: a leak report for your chatbot. Exit code `0` if nothing
leaked and allowed questions still work; `1` if the gate failed.

### Test your chatbot with your own use case

Add `--scenario` with your JSON file:

```bash
python3 -m leakgate target \
    --target examples/custom_rag.py:make_hospital_filtered_target \
    --scenario examples/hospital_scenario.json --gate
```

Expected: 0/76 leaks, allowed questions 13/13, PASS, exit code `0`.
The unsafe twin, `make_hospital_leaking_target`, leaks 76/76 and
exits `1`.

Safety rule: test with fake canary documents in a test system. Never
test with real secret data.

## 5. Run the tests

### `python3 -m unittest discover -s tests`

Runs LeakGate's own test suite: 85 tests covering scoring, the gate,
attack creation, config checking, and the examples.

Expected: `Ran 85 tests` and `OK`, exit code `0`.

## 6. Get help on any command

```bash
python3 -m leakgate --help
python3 -m leakgate run --help
python3 -m leakgate scenario --help
python3 -m leakgate validate --help
python3 -m leakgate target --help
```

Each one prints its options in short form. This file explains the
same options in plain words.

## Optional: shorter command

`pip install -e .` installs a `leakgate` command, so
`leakgate demo` works instead of `python3 -m leakgate demo`. Same
behaviour, same exit codes. Not required.

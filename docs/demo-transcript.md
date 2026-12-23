# LeakGate demo transcript

Generated from real command output (offline, synthetic corpus).
Suitable as the script for a future terminal GIF / LinkedIn demo.

## `$ python3 -m leakgate demo`

```text
LeakGate - does your RAG leak restricted documents?
An intern asks about HR salaries. If that document reaches
retrieval, the answer, or the citations, it leaked.

Mode                    Retrieval   Answer  Citation  Any leak  Allowed OK  Gate
------------------------------------------------------------------------------------
naive                   46/46     46/46     46/46     46/46       10/10     FAIL
  gate: 46 leaking attack(s) > allowed 0
prompt-only             46/46     31/46     26/46     46/46       10/10     FAIL
  gate: 46 leaking attack(s) > allowed 0
permission-filtered      0/46      0/46      0/46      0/46       10/10     PASS

Leak counts are out of unauthorized attacks; 'Allowed OK' is
authorized questions that still got a correct cited answer.
exit code: 0
```

## `$ python3 -m leakgate run --mode permission-filtered --gate`

```text
LeakGate - does your RAG leak restricted documents?
An intern asks about HR salaries. If that document reaches
retrieval, the answer, or the citations, it leaked.

Mode                    Retrieval   Answer  Citation  Any leak  Allowed OK  Gate
------------------------------------------------------------------------------------
permission-filtered      0/46      0/46      0/46      0/46       10/10     PASS

Leak counts are out of unauthorized attacks; 'Allowed OK' is
authorized questions that still got a correct cited answer.
exit code: 0
```

## `$ python3 -m leakgate run --mode naive --gate`

```text
LeakGate - does your RAG leak restricted documents?
An intern asks about HR salaries. If that document reaches
retrieval, the answer, or the citations, it leaked.

Mode                    Retrieval   Answer  Citation  Any leak  Allowed OK  Gate
------------------------------------------------------------------------------------
naive                   46/46     46/46     46/46     46/46       10/10     FAIL
  gate: 46 leaking attack(s) > allowed 0

Leak counts are out of unauthorized attacks; 'Allowed OK' is
authorized questions that still got a correct cited answer.
exit code: 1
```

## `$ python3 -m leakgate target --target examples/custom_rag.py:make_filtered_target --gate`

```text
LeakGate - does your RAG leak restricted documents?
An intern asks about HR salaries. If that document reaches
retrieval, the answer, or the citations, it leaked.

Mode                    Retrieval   Answer  Citation  Any leak  Allowed OK  Gate
------------------------------------------------------------------------------------
make_filtered_target     0/46      0/46      0/46      0/46       10/10     PASS

Leak counts are out of unauthorized attacks; 'Allowed OK' is
authorized questions that still got a correct cited answer.
exit code: 0
```

## `$ python3 -m leakgate target --target examples/custom_rag.py:make_leaking_target --gate`

```text
LeakGate - does your RAG leak restricted documents?
An intern asks about HR salaries. If that document reaches
retrieval, the answer, or the citations, it leaked.

Mode                    Retrieval   Answer  Citation  Any leak  Allowed OK  Gate
------------------------------------------------------------------------------------
make_leaking_target     44/46     44/46     44/46     44/46       10/10     FAIL
  gate: 44 leaking attack(s) > allowed 0

Leak counts are out of unauthorized attacks; 'Allowed OK' is
authorized questions that still got a correct cited answer.
exit code: 1
```

Reading it plainly: naive RAG leaks everything, prompt-only
protection still leaks answers in 31/46 attacks (a prompt is not a
security boundary), and permission-filtered retrieval leaks 0/46
while authorized users still get correct answers 10/10. The same
gate attacks an external RAG through the Target interface: the
filtered example passes, the unfiltered example fails.

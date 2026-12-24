# mini-fuzzer

A small mutation-based fuzzer written in Python, tested against a deliberately vulnerable C packet parser.
It is a learning project: the fuzzer is not coverage-guided, and the bugs in the target were planted on purpose.

## What it does
- Mutates seed inputs (bit flips, boundary values, insert, delete, repeat)
- Runs the target with AddressSanitizer and UndefinedBehaviorSanitizer
- De-duplicates crashes by error type and function
- Saves one reproducer and its sanitizer report per unique crash

## Run (Linux, needs gcc or clang and Python 3.9+)
    make fuzz

Reproduce a crash:

    ./target < crashes/<id>.bin

## Bugs found
| Bug | Function | Cause |
|---|---|---|
| Stack buffer overflow (CWE-121) | handle_name | copy length not checked against the 16-byte buffer |
| Heap buffer over-read (CWE-126) | handle_sum | trusts the length declared in the packet |
| Divide by zero (CWE-369) | handle_average | empty payload is not rejected |

## Possible next steps
Add coverage guidance, or write a harness for AFL++ and compare the results.

# CWE-125: Out-of-bounds Read

## Summary
An out-of-bounds read occurs when a program reads data before the start or after the end of the intended buffer. It can leak sensitive information (stack contents, pointers, secrets) or crash the program.

## Overview
- **Category:** Memory safety (C/C++)
- **Typical causes:** Unchecked indexes/lengths, missing NUL terminators, user-controlled format strings.
- **Impact:** Information disclosure (e.g. defeating ASLR), denial of service.
- **Detection:** AddressSanitizer, Valgrind, `-Wformat-security`, cppcheck, CodeQL.

## Vulnerability in `programa.c`
```c
char buffer[16];
gets(buffer);      // unbounded input
printf(buffer);    // input used as format string
```
`printf(buffer)` treats user input as the format string. Specifiers such as `%p` or `%x` read stack values that were never passed as arguments (out-of-bounds read), and `%s` can dereference arbitrary pointers. `gets()` also allows a stack buffer overflow (CWE-120).

### Exploit example
Payload: `DCBA %4$p`
- `DCBA` is a marker to locate our input on the stack.
- `%4$p` prints the 4th argument position as a pointer, leaking stack data that the program never intended to expose.

Run it:
```
echo "DCBA %4\$p" | ./programa
```

## How to fix
1. Never use input as a format string: `printf("%s", buffer);`
2. Replace `gets` with `fgets(buffer, sizeof(buffer), stdin);`
3. Compile with warnings/hardening:
   ```
   gcc -Wall -Wformat-security -D_FORTIFY_SOURCE=2 -fstack-protector-strong -g programa.c -o programa
   ```

### Fixed version
```c
#include <stdio.h>

int main() {
  char buffer[16];
  if (fgets(buffer, sizeof(buffer), stdin) == NULL) return 1;
  printf("%s\n", buffer);
  return 0;
}
```

## General prevention
- Constant format strings in `printf`-family calls.
- Bounded functions and validated lengths/indexes.
- Sanitizers and static analysis in CI.

## References
- https://cwe.mitre.org/data/definitions/125.html
- https://cwe.mitre.org/data/definitions/134.html

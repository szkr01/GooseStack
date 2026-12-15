#!/usr/bin/env bash
# Emit an ELF with a single 280,007-instruction function and stack accesses at the end.
set -euo pipefail
out="${1:-build/samples/oversized.so}"
mkdir -p -- "$(dirname -- "$out")"
src="$(mktemp)"
trap 'rm -f -- "$src"' EXIT
cat >"$src" <<'ASM'
.text
.globl stack_work
.type stack_work,@function
stack_work:
    push %rbp
    mov %rsp,%rbp
    sub $16,%rsp
    .rept 140000
    nop
    mov %eax,%eax
    .endr
    mov %edi,-4(%rbp)
    mov -4(%rbp),%eax
    leave
    ret
.size stack_work, .-stack_work
.section .note.GNU-stack,"",@progbits
ASM
"${CC:-gcc}" -x assembler -nostdlib -shared -Wl,--build-id=none -o "$out" "$src"

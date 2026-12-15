#!/usr/bin/env bash
# Emit an ELF with a single large function and stack accesses at the end.
set -euo pipefail
out="${1:-build/samples/oversized.so}"
repeat="${2:-140000}"
if [[ ! "$repeat" =~ ^[1-9][0-9]{0,5}$ ]] || (( repeat > 900000 )); then
    echo 'Repetition count must be in 1..900000' >&2
    exit 2
fi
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
    .rept repeat_count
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
"${CC:-gcc}" -x assembler -Wa,--defsym,repeat_count="$repeat" -nostdlib -shared -Wl,--build-id=none -o "$out" "$src"

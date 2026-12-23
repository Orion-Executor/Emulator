.data
PUBLIC emu_probe_saved_rsp
emu_probe_saved_rsp DQ 0

.code
PUBLIC emu_probe_dispatch
emu_probe_dispatch PROC
    mov qword ptr [emu_probe_saved_rsp], rsp
    mov rax, rcx
    mov rsp, qword ptr [rax + 32]
    mov r9,  qword ptr [rax + 24]
    mov r8,  qword ptr [rax + 16]
    mov rdx, qword ptr [rax + 8]
    mov rcx, qword ptr [rax]
    jmp qword ptr [rax + 40]
emu_probe_dispatch ENDP

PUBLIC emu_probe_trampoline
emu_probe_trampoline PROC
    mov rsp, qword ptr [emu_probe_saved_rsp]
    ret
emu_probe_trampoline ENDP

PUBLIC emu_spoof_call
emu_spoof_call PROC
    mov rax, rcx
    mov r11, rsp
    mov r10, qword ptr [rax + 40]
    mov r9,  qword ptr [rax + 48]
    mov qword ptr [r9], r11
    mov rsp, r10
    mov r9,  qword ptr [rax + 32]
    mov r8,  qword ptr [rax + 24]
    mov rdx, qword ptr [rax + 16]
    mov rcx, qword ptr [rax + 8]
    jmp qword ptr [rax]
emu_spoof_call ENDP

PUBLIC emu_spoof_probe
emu_spoof_probe PROC
    mov rax, rcx
    add rax, rdx
    ret
emu_spoof_probe ENDP

END

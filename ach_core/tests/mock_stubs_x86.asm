; x86 (32-bit MASM ml.exe) exact byte-layout short stubs for ach_core 4-stage pipeline verification
.686
.MODEL FLAT, C

_TEXT SEGMENT

    ; 5 contiguous 0xCC padding bytes immediately preceding 3-byte `xor eax, eax; ret`
    DB 0CCh, 0CCh, 0CCh, 0CCh, 0CCh
PUBLIC Hotpatch_UPLAY_ACH_Write
Hotpatch_UPLAY_ACH_Write PROC
    xor eax, eax
    ret
Hotpatch_UPLAY_ACH_Write ENDP

    ; Non-padding instruction bytes immediately preceding 3-byte unpadded `xor eax, eax; ret`
PUBLIC PrecedingNonPaddingFn
PrecedingNonPaddingFn PROC
    mov eax, 2Ah
    ret
PrecedingNonPaddingFn ENDP

PUBLIC Unpadded_UPC_Init
Unpadded_UPC_Init PROC
    xor eax, eax
    ret
Unpadded_UPC_Init ENDP

_TEXT ENDS
END

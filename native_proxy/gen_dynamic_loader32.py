"""Generate x86 ASM jump-thunks + DEF file for all UbiAPI.dll exports."""

from pathlib import Path
from core.pe_detector import parse_pe


def main() -> None:
    ubi = parse_pe(Path("runtime/lumaplay/x86/UbiAPI.dll"))
    exports = sorted(set(ubi.export_names))
    print(f"Generating dynamic x86 thunks for {len(exports)} UbiAPI exports...")

    asm_lines = [
        ".intel_syntax noprefix",
        ".extern _ResolveUplayExport@8",
        ".bss",
    ]
    for idx, _fn in enumerate(exports):
        asm_lines.append(".align 4")
        asm_lines.append(f"slot_{idx}: .long 0")

    asm_lines.append('.section .rdata,"dr"')
    for idx, fn in enumerate(exports):
        escaped = fn.replace("\\", "\\\\").replace('"', '\\"')
        asm_lines.append(f'str_{idx}: .asciz "{escaped}"')

    asm_lines.append(".text")
    for idx, _fn in enumerate(exports):
        asm_lines.extend(
            [
                f".globl _uplay_thunk_{idx}",
                f"_uplay_thunk_{idx}:",
                f"    mov eax, dword ptr [slot_{idx}]",
                "    test eax, eax",
                "    jnz 1f",
                "    push ecx",
                "    push edx",
                f"    push offset slot_{idx}",
                f"    push offset str_{idx}",
                "    call _ResolveUplayExport@8",
                "    pop edx",
                "    pop ecx",
                "    test eax, eax",
                "    jz 2f",
                "1:",
                "    jmp eax",
                "2:",
                "    xor eax, eax",
                "    ret",
            ]
        )

    def_lines = ["EXPORTS"]
    for idx, fn in enumerate(exports):
        def_lines.append(f"    {fn} = uplay_thunk_{idx}")

    Path("native_proxy/uplay_r1_dynamic_thunks32.s").write_text(
        "\n".join(asm_lines) + "\n", encoding="utf-8"
    )
    Path("native_proxy/uplay_r1_dynamic_loader32.def").write_text(
        "\n".join(def_lines) + "\n", encoding="utf-8"
    )
    print("Done.")


if __name__ == "__main__":
    main()

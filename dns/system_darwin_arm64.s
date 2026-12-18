#include "textflag.h"

TEXT dns_darwin_dlopen_trampoline<>(SB),NOSPLIT,$0-0
	JMP	dns_darwin_dlopen(SB)
GLOBL	·dnsDarwinDlopenTrampolineAddr(SB), RODATA, $8
DATA	·dnsDarwinDlopenTrampolineAddr(SB)/8, $dns_darwin_dlopen_trampoline<>(SB)

TEXT dns_darwin_dlsym_trampoline<>(SB),NOSPLIT,$0-0
	JMP	dns_darwin_dlsym(SB)
GLOBL	·dnsDarwinDlsymTrampolineAddr(SB), RODATA, $8
DATA	·dnsDarwinDlsymTrampolineAddr(SB)/8, $dns_darwin_dlsym_trampoline<>(SB)

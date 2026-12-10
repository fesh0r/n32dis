    MODULE fpindex_a
    
    EXPORTC asm_i
    EXPORTC asm_f
    EXPORTC asm_d
    EXPORT a_i
    EXPORT a_f
    EXPORT a_d

    AREADEF PROG,[CODE,READ,PIC,SHARED],DOUBLE
    AREADEF RODATA,[DATA,READ,PIC,SHARED],DOUBLE
    DEFSB RODATA

    AREA PROG

asm_i
    ENTER [], 0
    MOVD 12(FP), R7
    ADDR a_i, R6
    MOVD R6[R7:D], R0
    EXIT []
    RXP 0

asm_f
    ENTER [], 0
    MOVD 12(FP), R7
    ADDR a_f, R6
    MOVFL R6[R7:D], F0
    EXIT []
    RXP 0

asm_d
    ENTER [], 0
    MOVD 12(FP), R7
    ADDR a_d, R6
    MOVL R6[R7:Q], F0
    EXIT []
    RXP 0

    AREA RODATA

a_i DCD 0, 1, 2, 3
a_f DCF 0.1, 1.1, 2.1, 3.1
a_d DCL 0.2, 1.2, 2.2, 3.2

    END

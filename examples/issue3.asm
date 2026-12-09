    ABSORG :0400

    ENTRY
    CVTP R0, R1, R2
    DCB :6E, :80, :08
    FFSB R1, R2
    DCB :6E, :8C, :08
    LMR SC, R0
    DCB :1E, :4B, :04
    END

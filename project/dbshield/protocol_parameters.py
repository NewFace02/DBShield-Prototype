"""Fixed parameters for newly created v3 protocol state.

Changing this domain changes F2 derivation and the safe scalar bound. Such a
change requires a protocol/checkpoint version change, never an in-place edit.
"""
COUNTER_BITS = 32
COUNTER_SPACE = 1 << COUNTER_BITS
MAX_C_T = COUNTER_SPACE - 1

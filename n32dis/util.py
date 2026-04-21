"""General utility functions."""


def sign_extend(value: int, bits: int) -> int:
    """Return sign extended value of the given bit size.

    :param value: value to sign extend
    :type value: int
    :param bits: size of value in bits
    :type bits: int
    :return: sign extended value
    :rtype: int
    """
    sign_bit: int = 1 << (bits - 1)
    return (value & (sign_bit - 1)) - (value & sign_bit)


def sign_extend4(value: int) -> int:
    """Return sign extended 4 bit value.

    :param value: value to sign extend
    :type value: int
    :return: sign extended value
    :rtype: int
    """
    return (value & 0x7) - (value & 0x8)


def sign_extend7(value: int) -> int:
    """Return sign extended 7 bit value.

    :param value: value to sign extend
    :type value: int
    :return: sign extended value
    :rtype: int
    """
    return (value & 0x3F) - (value & 0x40)


def sign_extend14(value: int) -> int:
    """Return sign extended 14 bit value.

    :param value: value to sign extend
    :type value: int
    :return: sign extended value
    :rtype: int
    """
    return (value & 0x1FFF) - (value & 0x2000)


def sign_extend29(value: int) -> int:
    """Return sign extended 29 bit value.

    :param value: value to sign extend
    :type value: int
    :return: sign extended value
    :rtype: int
    """
    return (value & 0x0FFF_FFFF) - (value & 0x1000_0000)


def sign_extend30(value: int) -> int:
    """Return sign extended 30 bit value.

    :param value: value to sign extend
    :type value: int
    :return: sign extended value
    :rtype: int
    """
    return (value & 0x1FFF_FFFF) - (value & 0x2000_0000)

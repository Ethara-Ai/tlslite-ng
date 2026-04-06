# Copyright 2021 Sidney Markowitz All Rights Reserved.
# Distributed under MIT license.
# See file LICENSE for detail or copy at https://opensource.org/licenses/MIT

MAX_LENGTH = 15


def _get_next_key(key, length):
    """
    Returns reverse(reverse(key, len) + 1, len), where reverse(key, len) is
    the bit-wise reversal of the length least significant bits of key
    """
    pass


def _replicate_value(table, i, step, end, code):
    """
    Stores code in table[0], table[step], table[2*step], ..., table[end]
    Assumes end is integer multiple of step
    """
    pass


def _next_table_bit_size(count, length, root_bits):
    """
    Returns the table width of the next 2nd level table. count is the histogram
    of bit lengths for the remaining symbols, len is the code length of the
    next processed symbol
    """
    pass


class HuffmanCode:
    def __init__(self, bits, value):
        self.bits = bits  # number of bits used for this symbol
        self.value = value  # symbol value or table offset


def brotli_build_huffman_table(
        root_table, table, root_bits, code_lengths, code_lengths_size):
    pass

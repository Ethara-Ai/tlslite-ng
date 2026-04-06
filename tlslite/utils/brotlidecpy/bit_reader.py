# Copyright 2021 Sidney Markowitz All Rights Reserved.
# Distributed under MIT license.
# See file LICENSE for detail or copy at https://opensource.org/licenses/MIT


class BrotliBitReader:
    """
    Wrap a bytes buffer to enable reading 0 < n <=24 bits at a time, or
    transfer of arbitrary number of bytes
    """

    kBitMask = [
        0x000000, 0x000001, 0x000003, 0x000007, 0x00000f, 0x00001f, 0x00003f,
        0x00007f, 0x0000ff, 0x0001ff, 0x0003ff, 0x0007ff, 0x000fff, 0x001fff,
        0x003fff, 0x007fff, 0x00ffff, 0x01ffff, 0x03ffff, 0x07ffff, 0x0fffff,
        0x1fffff, 0x3fffff, 0x7fffff, 0xffffff
    ]

    def __init__(self, input_buffer):
        self.buf_ = bytearray(input_buffer)
        self.buf_len_ = len(input_buffer)
        self.pos_ = 0          # byte position in stream
        # current bit-reading position in current byte (number bits already
        # read from byte, 0-7)
        self.bit_pos_ = 0

    def reset(self):
        """Reset an initialized BrotliBitReader to start of input buffer"""
        pass

    def read_bits(self, n_bits, bits_to_skip=None):
        """
        Get n_bits unsigned integer treating input as little-endian byte
        stream, maybe advancing input buffer pointer

        n_bits: is number of bits to read from input buffer. Set to None or 0
            to seek ahead ignoring the value
        bits_to_skip: number of bits to advance in input_buffer, defaults to
            n_bits if it is None pass in 0 to peek at the next n_bits of value
            without advancing

        It is ok to have n_bits and bits_to_skip be different non-zero values
        if that is what is wanted

        Returns: the next n_bits from the buffer as a little-endian integer,
            0 if n_bits is None or 0
        """
        pass

    def copy_bytes(self, dest_buffer, dest_pos, n_bytes):
        """
        Copy bytes from input buffer. This will first skip to next byte
        boundary if not already on one
        """
        pass

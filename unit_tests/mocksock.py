# Copyright (c) 2015, Hubert Kario
#
# See the LICENSE file for legal information regarding use of this file.

import socket
import errno
class MockSocket(socket.socket):
    def __init__(self, buf, maxRet=None, maxWrite=None, blockEveryOther=False):
        # current position in read buffer (buf)
        self.index = 0
        # read buffer
        self.buf = buf
        # write buffer (data sent from application, to be asserted by test)
        self.sent = []
        self.closed = False
        # maximum number of bytes that socket will read/return at a time
        self.maxRet = maxRet
        # maximum number of bytes that socket will write at a time
        self.maxWrite = maxWrite
        # make socket rise errno.EWOULDBLOCK every other read or write
        self.blockEveryOther = blockEveryOther
        # if next read will be blocked
        self.blockRead = False
        # if next write will be blocked
        self.blockWrite = False

    def __repr__(self):
        return "MockSocket(index={0}, buf={1!r}, sent={2!r})".format(
                self.index, self.buf, self.sent)

    def recv(self, size):
        pass

    def send(self, data):
        pass

    def close(self):
        pass

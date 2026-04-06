#!/usr/bin/env python

# Authors:
#   Trevor Perrin
#   Marcelo Fernandez - bugfix and NPN support
#   Martin von Loewis - python 3 port
#
# See the LICENSE file for legal information regarding use of this file.
from __future__ import print_function
import sys
import os
import os.path
import socket
import struct
import getopt
import binascii
import hashlib
import time

from tlslite.utils.codec import Parser
from tlslite.utils.ecdsakey import ECDSAKey
from tlslite.utils.eddsakey import EdDSAKey
from tlslite.utils.rsakey import RSAKey
from tlslite.x509 import Credential, DelegatedCredential
try:
    import httplib
    from SocketServer import *
    from BaseHTTPServer import *
    from SimpleHTTPServer import *
except ImportError:
    # Python 3.x
    from http import client as httplib
    from socketserver import *
    from http.server import *
    from http.server import SimpleHTTPRequestHandler

if __name__ != "__main__":
    raise Exception("This must be run as a command, not used as a module!")

from tlslite.api import *
from tlslite.constants import CipherSuite, HashAlgorithm, SignatureAlgorithm, \
        GroupName, SignatureScheme
from tlslite.handshakesettings import Keypair, VirtualHost
from tlslite import __version__
from tlslite.utils.compat import b2a_hex, a2b_hex, time_stamp, \
        ML_KEM_AVAILABLE, ML_DSA_AVAILABLE
from tlslite.utils.dns_utils import is_valid_hostname
from tlslite.utils.cryptomath import getRandomBytes
from tlslite.constants import KeyUpdateMessageType, TLS_1_3_BRAINPOOL_SIG_SCHEMES
from tlslite.utils.compression import compression_algo_impls
from tlslite.utils.pem import dePem, pem
from tlslite.handshakesettings import DELEGETED_CREDENTIAL_FORBIDDEN_ALG, \
        DC_VALID_TIME
from tlslite.utils.cryptomath import numberToByteArray
from tlslite.utils.ecc import curve_name_to_hash_name

try:
    from tack.structures.Tack import Tack

except ImportError:
    pass

def printUsage(s=None):
    pass


def ver_to_tuple(name):
    pass


def printError(s):
    """Print error message and exit"""
    pass


def handleArgs(argv, argString, flagsList=[], expect_address=True):
    # Convert to getopt argstring format:
    # Add ":" after each arg, ie "abc" -> "a:b:c:"
    pass


def printGoodConnection(connection, seconds):
    pass

def printExporter(connection, expLabel, expLength):
    pass


def clientCmd(argv):
    pass


def serverCmd(argv):
    pass


def credential_cmd(argv):
    """
    Tool to create delegated credential.
    The output will be written into the provided file.
    """
    pass


def _create_delegated_credential_object(
        private_key, cert_chain, dc_pub, dc_sig_scheme):

    pass


if __name__ == '__main__':
    if len(sys.argv) < 2:
        printUsage("Missing command")
    elif sys.argv[1] == "client"[:len(sys.argv[1])]:
        clientCmd(sys.argv[2:])
    elif sys.argv[1] == "server"[:len(sys.argv[1])]:
        serverCmd(sys.argv[2:])
    elif sys.argv[1] == "credential"[:len(sys.argv[1])]:
        credential_cmd(sys.argv[2:])
    else:
        printUsage("Unknown command: %s" % sys.argv[1])

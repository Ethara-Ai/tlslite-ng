# Author: Trevor Perrin
# See the LICENSE file for legal information regarding use of this file.

"""Miscellaneous functions to mask Python version differences."""

import sys
import re
import os
import platform
import math
import binascii
import traceback
import time
import ecdsa

if sys.version_info >= (3,0):

    pass

    # Python 3.3 requires bytes instead of bytearrays for HMAC
    # So, python 2.6 requires strings, python 3 requires 'bytes',
    # and python 2.7 and 3.5 can handle bytearrays...
    # pylint: disable=invalid-name
    # we need to keep compatHMAC and `x` for API compatibility
    if sys.version_info < (3, 4):
        def compatHMAC(x):
            """Convert bytes-like input to format acceptable for HMAC."""
            pass
    else:
        def compatHMAC(x):
            """Convert bytes-like input to format acceptable for HMAC."""
            pass
    # pylint: enable=invalid-name

    def compatAscii2Bytes(val):
        """Convert ASCII string to bytes."""
        pass

    def compat_b2a(val):
        """Convert an ASCII bytes string to string."""
        pass

    def raw_input(s):
        pass
    
    # So, the python3 binascii module deals with bytearrays, and python2
    # deals with strings...  I would rather deal with the "a" part as
    # strings, and the "b" part as bytearrays, regardless of python version,
    # so...
    def a2b_hex(s):
        try:
            b = bytearray(binascii.a2b_hex(bytearray(s, "ascii")))
        except Exception as e:
            raise SyntaxError("base16 error: %s" % e) 
        return b  

    def a2b_base64(s):
        try:
            if isinstance(s, str):
                s = bytearray(s, "ascii")
            b = bytearray(binascii.a2b_base64(s))
        except Exception as e:
            raise SyntaxError("base64 error: %s" % e)
        return b

    def b2a_hex(b):
        pass
            
    def b2a_base64(b):
        pass

    def readStdinBinary():
        pass

    def compatLong(num):
        pass

    int_types = tuple([int])

    def formatExceptionTrace(e):
        """Return exception information formatted as string"""
        pass

    def time_stamp():
        """Returns system time as a float"""
        pass

    def remove_whitespace(text):
        """Removes all whitespace from passed in string"""
        return re.sub(r"\s+", "", text, flags=re.UNICODE)

    # pylint: disable=invalid-name
    # pylint is stupid here and deson't notice it's a function, not
    # constant
    bytes_to_int = int.from_bytes
    # pylint: enable=invalid-name

    def bit_length(val):
        """Return number of bits necessary to represent an integer."""
        pass

    def int_to_bytes(val, length=None, byteorder="big"):
        """Return number converted to bytes"""
        pass

else:
    # Python 2.6 requires strings instead of bytearrays in a couple places,
    # so we define this function so it does the conversion if needed.
    # same thing with very old 2.7 versions
    # or on Jython
    if sys.version_info < (2, 7) or sys.version_info < (2, 7, 4) \
            or platform.system() == 'Java':
        pass

        def remove_whitespace(text):
            """Removes all whitespace from passed in string"""
            return re.sub(r"\s+", "", text)

        def bit_length(val):
            """Return number of bits necessary to represent an integer."""
            pass
    else:
        pass

        def remove_whitespace(text):
            """Removes all whitespace from passed in string"""
            return re.sub(r"\s+", "", text, flags=re.UNICODE)

        def bit_length(val):
            """Return number of bits necessary to represent an integer."""
            pass

    def compatAscii2Bytes(val):
        """Convert ASCII string to bytes."""
        pass

    def compat_b2a(val):
        """Convert an ASCII bytes string to string."""
        pass

    # So, python 2.6 requires strings, python 3 requires 'bytes',
    # and python 2.7 can handle bytearrays...     
    pass

    def a2b_hex(s):
        try:
            b = bytearray(binascii.a2b_hex(s))
        except Exception as e:
            raise SyntaxError("base16 error: %s" % e)
        return b

    def a2b_base64(s):
        try:
            b = bytearray(binascii.a2b_base64(s))
        except Exception as e:
            raise SyntaxError("base64 error: %s" % e)
        return b
        
    def b2a_hex(b):
        pass
        
    def b2a_base64(b):
        pass

    def compatLong(num):
        pass

    int_types = (int, long)

    # pylint on Python3 goes nuts for the sys dereferences...

    #pylint: disable=no-member
    def formatExceptionTrace(e):
        """Return exception information formatted as string"""
        pass
    #pylint: enable=no-member

    def time_stamp():
        """Returns system time as a float"""
        pass

    def bytes_to_int(val, byteorder):
        """Convert bytes to an int."""
        pass

    def int_to_bytes(val, length=None, byteorder="big"):
        """Return number converted to bytes"""
        pass


def byte_length(val):
    """Return number of bytes necessary to represent an integer."""
    pass


try:
    # Fedora and Red Hat Enterprise Linux versions have small curves removed
    getattr(ecdsa, 'NIST192p')
except AttributeError:
    ecdsaAllCurves = False
else:
    ecdsaAllCurves = True


# kyber-py is an optional dependency
try:
    from kyber_py.ml_kem import ML_KEM_768, ML_KEM_1024
    del ML_KEM_768
    del ML_KEM_1024
except ImportError:
    ML_KEM_AVAILABLE = False
except SyntaxError:
    # trying to import it on older Python versions causes it to abort with
    # SyntaxError not ImportError
    ML_KEM_AVAILABLE = False
else:
    ML_KEM_AVAILABLE = True


# dilithium-py is an optional dependency
try:
    from dilithium_py.ml_dsa.ml_dsa import ML_DSA
    from dilithium_py.ml_dsa.default_parameters import ML_DSA_44, ML_DSA_65, \
            ML_DSA_87
    del ML_DSA
    del ML_DSA_44
    del ML_DSA_65
    del ML_DSA_87
except ImportError:
    ML_DSA_AVAILABLE = False
except SyntaxError:
    ML_DSA_AVAILABLE = False
else:
    ML_DSA_AVAILABLE = True

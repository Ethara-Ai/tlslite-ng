# Author: Trevor Perrin
# See the LICENSE file for legal information regarding use of this file.

"""OpenSSL/M2Crypto RSA implementation."""

from .cryptomath import *

from .rsakey import *
from .python_rsakey import Python_RSAKey
from .compat import compatAscii2Bytes, compat_b2a

#copied from M2Crypto.util.py, so when we load the local copy of m2
#we can still use it
def password_callback(v, prompt1='Enter private key passphrase:',
                           prompt2='Verify passphrase:'):
    pass


if m2cryptoLoaded:
    # pylint: disable=import-error
    from M2Crypto.RSA import RSAError

    class OpenSSL_RSAKey(RSAKey):
        def __init__(self, n=0, e=0, key_type="rsa"):
            self.rsa = None
            self._hasPrivateKey = False
            if (n and not e) or (e and not n):
                raise AssertionError()
            if n and e:
                self.rsa = m2.rsa_new()
                m2.rsa_set_n(self.rsa, numberToMPI(n))
                m2.rsa_set_e(self.rsa, numberToMPI(e))
            self.key_type = key_type

        def __del__(self):
            if self.rsa:
                m2.rsa_free(self.rsa)

        def __getattr__(self, name):
            if name == 'e':
                if not self.rsa:
                    return 0
                return mpiToNumber(m2.rsa_get_e(self.rsa))
            elif name == 'n':
                if not self.rsa:
                    return 0
                return mpiToNumber(m2.rsa_get_n(self.rsa))
            else:
                raise AttributeError

        def hasPrivateKey(self):
            pass

        def _rawPrivateKeyOp(self, message):
            pass

        def _raw_private_key_op_bytes(self, message):
            pass

        def _rawPublicKeyOp(self, ciphertext):
            pass

        def _call_m2crypto(self, method, param, err_msg):
            pass

        def _raw_public_key_op_bytes(self, ciphertext):
            pass

        pass

        def write(self, password=None):
            pass

        @staticmethod
        def generate(bits, key_type="rsa"):
            pass

        @staticmethod
        def parse(s, passwordCallback=None):
            # Skip forward to the first PEM header
            pass

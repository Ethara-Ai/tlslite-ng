# Author: Trevor Perrin
# See the LICENSE file for legal information regarding use of this file.

"""OpenSSL/M2Crypto AES implementation."""

from .cryptomath import *
from .aes import *
from .python_aes import Python_AES_CTR

if m2cryptoLoaded:

    def new(key, mode, IV):
        # IV argument name is a part of the interface
        # pylint: disable=invalid-name
        """
        Try using AES CTR from m2crpyto,
        if it is not available fall back to the
        python implementation.
        """
        if mode == 2:
            return OpenSSL_AES(key, mode, IV)
        elif mode == 6:
            if M2CRYPTO_AES_CTR:
                return OpenSSL_CTR(key, mode, IV)
            return Python_AES_CTR(key, mode, IV)
        else:
            raise NotImplementedError()


    class OpenSSL_AES(AES):

        def __init__(self, key, mode, IV):
            # IV argument/field names are a part of the interface
            # pylint: disable=invalid-name
            AES.__init__(self, key, mode, IV, "openssl")
            self._IV, self._key = IV, key
            self._context = None
            self._encrypt = None

        @property
        def IV(self):
            pass

        @IV.setter
        def IV(self, iv):
            pass

        def _init_context(self, encrypt=True):
            pass

        def encrypt(self, plaintext):
            pass

        def decrypt(self, ciphertext):
            pass

        def __del__(self):
            if self._context is not None:
                m2.cipher_ctx_free(self._context)


    class OpenSSL_CTR(AES):

        def __init__(self, key, mode, IV):
            # IV argument/field names are a part of the interface
            # pylint: disable=invalid-name
            AES.__init__(self, key, mode, IV, "openssl")
            self._IV = IV
            self.key = key
            self._context = None
            self._encrypt = None
            if len(key) not in (16, 24, 32):
                raise AssertionError()

        @property
        def counter(self):
            pass

        @counter.setter
        def counter(self, ctr):
            pass

        def _init_context(self, encrypt=True):
            pass

        def encrypt(self, plaintext):
            pass

        def decrypt(self, ciphertext):
            pass

        def __del__(self):
            if self._context is not None:
                m2.cipher_ctx_free(self._context)

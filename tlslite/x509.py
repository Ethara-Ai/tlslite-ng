# Authors:
#   Trevor Perrin
#   Google - parsing subject field
#
# See the LICENSE file for legal information regarding use of this file.

"""Class representing an X.509 certificate."""

from ecdsa.keys import VerifyingKey

from tlslite.errors import TLSDecryptionFailed

from .utils.asn1parser import ASN1Parser
from .utils.cryptomath import *
from .utils.keyfactory import (
    _createPublicRSAKey,
    _create_public_ecdsa_key,
    _create_public_dsa_key,
    _create_public_eddsa_key,
    _create_public_mldsa_key,
)
from .utils.pem import *
from .utils.compat import compatHMAC, b2a_hex
from .constants import TLS_1_3_BRAINPOOL_SIG_SCHEMES, AlgorithmOID, RSA_PSS_OID, ExtensionType, \
    SignatureAlgorithm, HashAlgorithm, SignatureScheme
from .utils.ecc import curve_name_to_hash_name
from .errors import TLSIllegalParameterException

class X509(object):
    """
    This class represents an X.509 certificate.

    :vartype bytes: bytearray
    :ivar bytes: The DER-encoded ASN.1 certificate

    :vartype publicKey: ~tlslite.utils.rsakey.RSAKey
    :ivar publicKey: The subject public key from the certificate.

    :vartype subject: bytearray
    :ivar subject: The DER-encoded ASN.1 subject distinguished name.

    :vartype certAlg: str
    :ivar certAlg: algorithm of the public key, "rsa" for RSASSA-PKCS#1 v1.5,
        "rsa-pss" for RSASSA-PSS, "ecdsa" for ECDSA
    """

    def __init__(self):
        """Create empty certificate object."""
        self.bytes = bytearray(0)
        self.serial_number = None
        self.subject_public_key = None
        self.publicKey = None
        self.subject = None
        self.certAlg = None
        self.sigalg = None
        self.issuer = None

    def __hash__(self):
        """Calculate hash of object."""
        return hash(bytes(self.bytes))

    def __eq__(self, other):
        """Compare other object for equality."""
        if not hasattr(other, "bytes"):
            return NotImplemented
        return self.bytes == other.bytes

    def __ne__(self, other):
        """Compare with other object for inequality."""
        if not hasattr(other, "bytes"):
            return NotImplemented
        return not self == other

    def parse(self, s):
        """
        Parse a PEM-encoded X.509 certificate.

        :type s: str
        :param s: A PEM-encoded X.509 certificate (i.e. a base64-encoded
            certificate wrapped with "-----BEGIN CERTIFICATE-----" and
            "-----END CERTIFICATE-----" tags).
        """
        pass

    def parseBinary(self, cert_bytes):
        """
        Parse a DER-encoded X.509 certificate.

        :type bytes: L{str} (in python2) or L{bytearray} of unsigned bytes
        :param bytes: A DER-encoded X.509 certificate.
        """
        pass

    def getFingerprint(self):
        """
        Get the hex-encoded fingerprint of this certificate.

        :rtype: str
        :returns: A hex-encoded fingerprint.
        """
        pass

    def writeBytes(self):
        """Serialise object to a DER encoded string."""
        pass


def get_algorithm(alg_identifier):
    """
    Retrive the algoritm from the AlgorithmIdentifier
    """
    pass

def _eddsa_pubkey_parsing(subject_public_key_info):
    """
    Convert the raw DER encoded EdDSA parameters into public key object.

    :param subject_public_key_info: bytes like object with the DER encoded
        public key in it
    """
    pass


def _mldsa_pubkey_parsing(subject_public_key_info):
    """
    Convert the raw DER encoded ML-DSA parameters into a public key object.

    :param subject_public_key_info: bytes like object with the DER encoded
        public key in it
    """
    pass


def _rsa_pubkey_parsing(subject_public_key_info, cert_alg):
    """
    Parse the RSA public key from the certificate.

    :param subject_public_key_info: ASN1Parser object with subject
        public key info of X.509 certificate
    """
    pass
    # pylint: enable=invalid-name

def _ecdsa_pubkey_parsing(subject_public_key_info):
    """
    Convert the raw DER encoded ECDSA parameters into public key object

    :param subject_public_key_info: bytes like object with DER encoded
        public key in it
    """
    pass
    # pylint: enable=invalid-name

def _dsa_pubkey_parsing(subject_public_key_info):
    """
    Convert the raw DER encoded DSA parameters into public key object

    :param subject_public_key_info: bytes like object with DER encoded
      global parameters and public key in it
    """
    pass
    # pylint: enable=invalid-name


class Credential(object):
    """
    This class represents a credential.

    :vartype valid_time: int
    :ivar valid_time: time, after which the delegated
      credential is no longer valid.

    :vartype dc_cert_verify_algorithm: tuple(int,int)
    :ivar dc_cert_verify_algorithm: the signature algorithm of the credential
      key pair.

    :vartype subject_public_key_info: bytearray (ASN1_subjectPublicKeyInfo)
    :ivar subject_public_key_info: the credential's public key, a DER-
      encoded.
    """

    def __init__(
            self, valid_time=0,
            dc_cert_verify_algorithm=None,
            subject_public_key_info=None,
            bytes=None
    ):
        """Create empty credential object."""
        self.valid_time = valid_time
        self.dc_cert_verify_algorithm = dc_cert_verify_algorithm
        self.subject_public_key_info = subject_public_key_info
        self.bytes = bytes
        self.subject_public_key = None
        self.pub_key_alg = None
        self.pub_key = None

    def parse_pub_key(self):
        """
        Parse a DER-encoded [X.690] SubjectPublicKeyInfo
        to extract public key
        """
        pass

    @staticmethod
    def marshal(valid_time, dc_cert_verify_algorithm, subject_public_key_info):
        """
        Encode the credential raw bytes.

        :vartype valid_time: int
        :ivar valid_time: time, after which the delegated
            credential is no longer valid.

        :vartype dc_cert_verify_algorithm: tuple(int,int)
        :ivar dc_cert_verify_algorithm: the signature algorithm of the credential
            key pair.

        :vartype subject_public_key_info: bytearray (ASN1_subjectPublicKeyInfo)
        :ivar subject_public_key_info: the credential's public key, a DER-
            encoded.

        """
        pass

class DelegatedCredential(object):
    """
    This class represents a delegated credential.

    :vartype cred: Credential
    :ivar cred: the credential structure

    :vartype algorithm: tuple(int,int)
    :ivar algorithm: The signature algorithm used to create
      DelegatedCredential.signature.

    :vartype signature: bytearray
    :ivar signature: The delegation, a signature that binds the credential to
      the end-entity certificate's public key.
    """

    def __init__(self, cred=None, algorithm=None,
                 signature=None):
        """Create empty credential object."""
        self.cred = cred
        self.algorithm = algorithm
        self.signature = signature

    def parse(self, parser):
        """Parsing Delegating Credendial."""
        pass

    def write(self):
        """Serialise object to a DER encoded string."""
        pass

    def verify(self, certificate_entry, client_hello, cert_verify):
        """
        Verify that the delegated credential is valid.

        Checks if the the delegated credential did not expire,
        the algorithms are of a type advertized by the client,
        the verify alg matches the scheme in peer's message.
        """
        pass

    @staticmethod
    def compute_certificate_dc_sig_context(cert_bytes, cred_bytes, dc_alg):
        """
        Reconstructs the certificate signature context
        over the delegated credential.
        """
        pass

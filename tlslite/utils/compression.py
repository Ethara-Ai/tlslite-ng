# Authors:
#   George Pantelakis
#
# See the LICENSE file for legal information regarding use of this file.

"""compression module

This module has basic supported compression modules."""

from ..constants import CertificateCompressionAlgorithm
from .lists import getFirstMatching
from ..errors import TLSDecodeError

compression_algo_impls = {
    "brotli_compress": None,
    "brotli_decompress": None,
    "brotli_accepts_limit": None,
    "zstd_compress": None,
    "zstd_decompress": None,
    "zstd_accepts_limit": None
}

try:
    import brotli
    compression_algo_impls["brotli_compress"] = brotli.compress
    compression_algo_impls["brotli_decompress"] = brotli.decompress
    compression_algo_impls["brotli_accepts_limit"] = False
except ImportError:
    try:
        from .brotlidecpy import decompress
        compression_algo_impls["brotli_decompress"] = decompress
        compression_algo_impls["brotli_accepts_limit"] = True
    except ImportError:
        pass

try:
    import zstandard
    compression_algo_impls["zstd_compress"] = zstandard.compress
    compression_algo_impls["zstd_decompress"] = zstandard.decompress
    compression_algo_impls["zstd_accepts_limit"] = True
except ImportError:
    try:
        import zstd
        compression_algo_impls["zstd_compress"] = zstd.compress
        compression_algo_impls["zstd_decompress"] = zstd.decompress
    except ImportError:
        pass


def choose_compression_send_algo(version, extension, valid_algos):
    pass

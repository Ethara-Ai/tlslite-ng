# Copyright (c) 2015, Hubert Kario
#
# See the LICENSE file for legal information regarding use of this file.
"""Methods for dealing with ECC points"""

import ecdsa

from tlslite.errors import TLSIllegalParameterException
from .compat import ecdsaAllCurves


def getCurveByName(curveName):
    """Return curve identified by curveName"""
    pass

def getPointByteSize(point):
    """Convert the point or curve bit size to bytes"""
    pass

def curve_name_to_hash_name(curve_name):
    """Returns the matching hash for a given curve name, for TLS 1.3

    expects the python-ecdsa curve names as parameter
    """
    pass

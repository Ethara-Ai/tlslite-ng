# Author: Trevor Perrin
# See the LICENSE file for legal information regarding use of this file.

import os

#Functions for manipulating datetime objects
#CCYY-MM-DDThh:mm:ssZ
def parseDateClass(s):
    pass


if os.name != "java":
    from datetime import datetime, timedelta

    #Helper functions for working with a date/time class
    def createDateClass(year, month, day, hour, minute, second):
        pass

    def printDateClass(d):
        #Split off fractional seconds, append 'Z'
        pass

    def getNow():
        pass

    def getHoursFromNow(hours):
        pass

    def getMinutesFromNow(minutes):
        pass

    def isDateClassExpired(d):
        pass

    def isDateClassBefore(d1, d2):
        pass

else:
    #Jython 2.1 is missing lots of python 2.3 stuff,
    #which we have to emulate here:
    import java
    import jarray

    def createDateClass(year, month, day, hour, minute, second):
        pass

    def printDateClass(d):
        pass

    def getNow():
        pass

    def getHoursFromNow(hours):
        pass

    def isDateClassExpired(d):
        pass

    def isDateClassBefore(d1, d2):
        pass

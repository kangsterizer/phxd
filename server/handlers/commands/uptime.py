from __future__ import absolute_import
from shared.HLProtocol import *
import time

def handle( server , user , args , ref ):
    if user.isGuest():
        from server.handlers.ChatHandler import chatReply
        chatReply( server , user , ref , "/uptime is not available to guests." )
        return
    secs = int( time.time() - server.startTime )
    # Use floor-division so each component is an int (Py3's / is float).
    days = secs // 86400
    secs -= ( days * 86400 )
    hours = secs // 3600
    secs -= ( hours * 3600 )
    mins = secs // 60
    secs -= ( mins * 60 )
    str = "\r > Uptime: %d days, %d hours, %d minutes, and %d seconds." % ( days , hours , mins , secs )
    chat = HLPacket( HTLS_HDR_CHAT )
    chat.addString( DATA_STRING , str )
    if ref > 0:
        chat.addInt32( DATA_CHATID , ref )
    server.sendPacket( user.uid , chat )

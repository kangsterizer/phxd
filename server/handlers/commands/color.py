from __future__ import absolute_import
from shared.HLProtocol import *
def handle( server , user , arg , ref ):
    if len( arg ) > 0:
        try:
            val = int( arg )
        except ValueError:
            return
        val = max( 0 , min( 0xFFFF , val ) )
        if not user.hasPriv( PRIV_KICK_USERS ):
            val &= ~STATUS_ADMIN
        if user.status != val:
            user.status = val
            server.dispatchPacket( user.uid, HLPacket(HTLC_HDR_USER_CHANGE) )

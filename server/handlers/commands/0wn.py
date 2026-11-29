from __future__ import absolute_import
from shared.HLProtocol import *
from shared.HLTypes import HLException

def handle( server , user , arg , ref):
    if not user.hasPriv( PRIV_MODIFY_USERS ):
        raise HLException( "You are not allowed to use /0wn." )
    chat = HLPacket( HTLS_HDR_CHAT)
    try:
        parts = arg.split()
        uid = int(parts[0])
        var = parts[1]
        val = parts[2]
    except ( IndexError , ValueError ):
        chat.addString( DATA_STRING , "\rUsage: /0wn uid variable value (and not var=value)" )
        server.sendPacket( user.uid , chat )
        return

    # NOTE: previously called ``packet.getNumber(...)`` here, but ``packet``
    # was undefined at this point (it's created several lines below). The
    # caller already gives us ``uid`` directly — use it.
    tuser = server.getUser( uid )
    if tuser is None:
        chat.addString( DATA_STRING , "\rSorry, this user does not exists." )
        server.sendPacket( user.uid , chat )
        return

    try:
        if ( var == "color" ):
            tuser.status = int(val)
        elif ( var == "name" ):
            tuser.nick = val
        elif ( var == "icon" ):
            tuser.icon = int(val)
        else:
            chat.addString( DATA_STRING , "\rUsage: /0wn uid variable value (color|name|icon)" )
            server.sendPacket( user.uid , chat )
            return
    except ValueError:
        chat.addString( DATA_STRING , "\rInvalid value for %s." % var )
        server.sendPacket( user.uid , chat )
        return

    chat.addString( DATA_STRING , "\r0wning %s, %s=%s" % (uid, var, val) )
    server.sendPacket( user.uid, chat )
    server.dispatchPacket( tuser.uid , HLPacket(HTLC_HDR_USER_CHANGE) )

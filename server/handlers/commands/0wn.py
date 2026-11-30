from __future__ import absolute_import
from shared.HLProtocol import *
from shared.HLTypes import HLException

def handle( server , user , arg , ref):
    # Changing someone else's nick/icon/status is a moderator action.
    if not user.hasPriv( PRIV_KICK_USERS ):
        raise HLException( "You are not allowed to use /0wn." )
    chat = HLPacket( HTLS_HDR_CHAT)
    try:
        parts = arg.split()
        uid = int( parts[0] )
        var = parts[1]
        val = parts[2]
        if var in ( "color" , "icon" ):
            val = int( val ) & 0xFFFF
    except ( IndexError , ValueError ):
        chat.addString( DATA_STRING , "\rUsage: /0wn uid variable value (and not var=value)" )
        server.sendPacket( user.uid , chat )
        return

    if var not in ( "color" , "name" , "icon" ):
        chat.addString( DATA_STRING , "\rUsage: /0wn uid variable value (color|name|icon)" )
        server.sendPacket( user.uid , chat )
        return

    tuser = server.getUser( uid )
    if ( tuser is None ) or ( not tuser.isLoggedIn() ) or ( not tuser.local ):
        chat.addString( DATA_STRING , "\rSorry, this user does not exists." )
        server.sendPacket( user.uid , chat )
        return
    if tuser.account.login != user.account.login and tuser.hasPriv( PRIV_KICK_PROTECT ):
        chat.addString( DATA_STRING , "\rSorry, %s cannot be 0wned." % tuser.nick )
        server.sendPacket( user.uid , chat )
        return

    if var == "name":
        # Moderators may give any name: the nickname rules don't apply here.
        val = cleanNick( val )[:MAX_NICK_LEN]
        if tuser.isIRC:
            val = val.replace( " " , "_" )
        if not val:
            chat.addString( DATA_STRING , "\rUsage: /0wn uid variable value (color|name|icon)" )
            server.sendPacket( user.uid , chat )
            return

    chat.addString( DATA_STRING , "\r0wning %s, %s=%s" % (uid, var, val) )
    server.sendPacket( user.uid, chat )
    oldnick = tuser.nick
    if ( var == "color" ):
        tuser.status = ( val & ~STATUS_ADMIN ) | ( tuser.status & STATUS_ADMIN )
    elif ( var == "name" ):
        tuser.nick = val
    elif ( var == "icon" ):
        tuser.icon = val
    change = HLPacket( HTLS_HDR_USER_CHANGE )
    change.addNumber( DATA_UID , tuser.uid )
    change.addString( DATA_NICK , tuser.nick )
    change.addNumber( DATA_ICON , tuser.icon )
    change.addNumber( DATA_STATUS , tuser.status )
    change.addString( DATA_IRC_OLD_NICK , oldnick )
    if tuser.color >= 0:
        change.addInt32( DATA_COLOR , tuser.color )
    server.broadcastPacket( change )

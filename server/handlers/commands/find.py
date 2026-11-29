from __future__ import absolute_import
from shared.HLProtocol import *
from config import SHOW_DOTFILES
import os

FIND_MAX_ENTRIES = 20000
FIND_MAX_MATCHES = 100

def handle( server , user , arg , ref ):
    if not user.hasPriv( PRIV_DOWNLOAD_FILES ):
        # Searching is for those who may fetch what it finds.
        from server.handlers.ChatHandler import chatReply
        chatReply( server , user , ref , "You are not allowed to search files." )
        return
    if len( arg ) > 0:
        if not server.allowRate( "command" , user.uid , MAX_COMMANDS_PER_10S , 10 ):
            from server.handlers.ChatHandler import tooFast
            tooFast( server , user , ref )
            return
        pre = len( user.account.fileRoot )
        matches = []
        # The walk runs on the server's only thread: bound it so a search
        # of a large share can't stall everyone.
        visited = 0
        stopped = False
        for ( root , dirs , files ) in os.walk( user.account.fileRoot ):
            if not user.hasPriv( PRIV_VIEW_DROPBOXES ):
                # Don't search (or reveal the contents of) drop boxes.
                dirs[:] = [ d for d in dirs if "DROP BOX" not in d.upper() ]
            if not SHOW_DOTFILES:
                # Nor hidden files and folders.
                dirs[:] = [ d for d in dirs if not d.startswith( "." ) ]
                files = [ f for f in files if not f.startswith( "." ) ]
            entries = [ ( "+ " , name ) for name in dirs ] + [ ( "- " , name ) for name in files ]
            for ( prefix , name ) in entries:
                visited += 1
                if ( visited > FIND_MAX_ENTRIES ) or ( len( matches ) >= FIND_MAX_MATCHES ):
                    stopped = True
                    break
                if arg.upper() in name.upper():
                    matches.append( prefix + os.path.join( root , name )[pre:] )
            if stopped:
                matches.append( "(search stopped: too many files or matches)" )
                break
        found = "(none)"
        if len( matches ) > 0:
            found = "\r > ".join( matches )
        matchStr = "\r > --- search results for '%s' ------------\r > %s" % ( arg , found )
        chat = HLPacket( HTLS_HDR_CHAT )
        chat.addString( DATA_STRING , matchStr )
        if ref > 0:
            chat.addInt32( DATA_CHATID , ref )
        server.sendPacket( user.uid , chat )

from __future__ import absolute_import
from shared.HLProtocol import *
from config import SHOW_DOTFILES
import os

def handle( server , user , arg , ref ):
    if len( arg ) > 0:
        froot = os.path.realpath( user.account.fileRoot )
        pre = len( froot )
        matches = []
        for ( root , dirs , files ) in os.walk( froot ):
            in_dropbox = "DROP BOX" in os.path.relpath( root , froot ).upper()
            kept_dirs = []
            for name in dirs:
                if not SHOW_DOTFILES and name.startswith( "." ):
                    continue
                if not user.hasPriv( PRIV_VIEW_DROPBOXES ) and "DROP BOX" in name.upper():
                    continue
                if in_dropbox and not name.upper().startswith( "DROP" ) and user.account.login.upper() not in name.upper():
                    continue
                kept_dirs.append( name )
                if arg.upper() in name.upper():
                    matches.append( "+ " + os.path.join( root , name )[pre:] )
            dirs[:] = kept_dirs
            for name in files:
                if not SHOW_DOTFILES and name.startswith( "." ):
                    continue
                if arg.upper() in name.upper():
                    matches.append( "- " + os.path.join( root , name )[pre:] )
        found = "(none)"
        if len( matches ) > 0:
            found = "\r > ".join( matches )
        matchStr = "\r > --- search results for '%s' ------------\r > %s" % ( arg , found )
        chat = HLPacket( HTLS_HDR_CHAT )
        chat.addString( DATA_STRING , matchStr )
        if ref > 0:
            chat.addInt32( DATA_CHATID , ref )
        server.sendPacket( user.uid , chat )

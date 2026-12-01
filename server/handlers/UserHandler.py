from __future__ import absolute_import
from shared.HLProtocol import *
from shared.HLUtils import *
from shared.HLTypes import *
from config import *
from shared.HLPassword import hashPassword , needsUpgrade , verifyPassword
import time

# Checked against when an account doesn't exist (see handleLogin).
DUMMY_HASH = hashPassword( "phxd-no-such-account" )

def readAgreement( server ):
    """ Returns the connection agreement text (str, CR line endings), or ""
    if there is none.

    The file is read on every login so admins can edit it without
    restarting the server. It is whatever the editor saved (typically
    UTF-8 with LF line endings), while Hotline expects CR line endings. If
    the file is missing or unreadable, the text is empty: clients still get
    an (empty) agreement, which unblocks them. """
    try:
        with open( SERVER_AGREEMENT_PATH , "rb" ) as fp:
            raw = fp.read()
    except ( IOError , OSError ) as e:
        server.log.warning(
            "agreement file %r unreadable (%s) — pushing empty agreement" ,
            SERVER_AGREEMENT_PATH , e ,
        )
        return ""
    # Decode as UTF-8 (handles non-ASCII characters like em-dashes); invalid
    # bytes become replacement characters rather than crashing.
    text = raw.decode( 'utf-8' , errors = 'replace' )
    # Hotline / classic Mac line endings are CR, not LF.
    return text.replace( '\r\n' , '\r' ).replace( '\n' , '\r' ).strip( '\r' )

def installHandler( server ):
    server.registerPacketHandler( UserHandler() )

class UserHandler( HLPacketHandler ):
    def __init__( self ):
        HLPacketHandler.__init__( self )
        self.registerHandlerFunction( HTLC_HDR_LOGIN , self.handleLogin )
        self.registerHandlerFunction( HTLC_HDR_USER_CHANGE , self.handleUserChange )
        self.registerHandlerFunction( HTLC_HDR_USER_LIST , self.handleUserList )
        self.registerHandlerFunction( HTLC_HDR_USER_INFO , self.handleUserInfo )
        self.registerHandlerFunction( HTLC_HDR_MSG , self.handleMessage )
        self.registerHandlerFunction( HTLC_HDR_KICK , self.handleUserKick )
        self.registerHandlerFunction( HTLC_HDR_BROADCAST , self.handleBroadcast )
        self.registerHandlerFunction( HTLC_HDR_PING , self.handlePing )
        # Hotline 1.5+ banner download — ack with empty TASK so the client
        # treats "no banner" as success and stops asking. Implementing a
        # real banner would require its own file-transfer dance.
        self.registerHandlerFunction( HTLC_HDR_DOWNLOAD_BANNER , self.handleDownloadBanner )
        # The "I clicked Agree" reply. Our handleLogin already broadcasts
        # the user-join, so all this needs to do is ack — the client
        # uses the ack as the cue to enable Chat / Files / News tabs.
        self.registerHandlerFunction( HTLC_HDR_AGREED , self.handleAgreed )
    
    def handleUserDisconnected( self , server , user ):
        if user.isLoggedIn():
            leave = HLPacket( HTLS_HDR_USER_LEAVE )
            leave.addNumber( DATA_UID , user.uid )
            server.broadcastPacket( leave )
    
    def handleLogin( self , server , user , packet ):
        if user.isLoggedIn():
            raise HLException( "You are already logged in." , False)

        # Diagnostics: dump every object so we can see exactly what the
        # client sent (type, size, hex). Helpful when porting against
        # third-party clients whose framing might differ subtly.
        try:
            for obj in packet.objs:
                if obj.type == DATA_PASSWORD:
                    hex_data = "<redacted>"
                elif isinstance( obj.data , (bytes , bytearray) ):
                    hex_data = obj.data.hex()
                else:
                    hex_data = repr( obj.data )
                server.log.debug(
                    "  login pkt obj type=0x%04x len=%d data=%s" ,
                    obj.type , len( obj.data ) , hex_data ,
                )
        except Exception:
            pass

        # ``DATA_LOGIN`` and ``DATA_PASSWORD`` carry XOR-encoded raw bytes,
        # not text — use ``getBinary``. ``HLDecode`` auto-detects the
        # client's XOR mask (0xFF for classic clients, 0x7F for the
        # Mierau Swift client) and returns plaintext ``bytes``. The login
        # goes to the account DB which stores ``str``, so decode it; the
        # password stays bytes for md5.
        raw_login_wire = packet.getBinary( DATA_LOGIN , HLEncode( "guest" ) )
        raw_pass_wire  = packet.getBinary( DATA_PASSWORD , b"" )
        login_bytes = HLDecode( raw_login_wire )
        password = HLDecode( raw_pass_wire )
        # Some Hotline-1.x-era clients use the documented ``XOR 0xFF`` for
        # logins/passwords; if a particular client doesn't, the decoded
        # bytes won't match a real login. Log the hex of both the wire form
        # and the post-HLEncode form so any encoding mismatch is obvious.
        try:
            server.log.debug(
                "handleLogin wire bytes  login=%s password=<%d bytes>" ,
                raw_login_wire.hex() , len( raw_pass_wire ) ,
            )
            server.log.debug(
                "handleLogin decoded     login=%s password=<%d bytes>" ,
                login_bytes.hex() , len( password ) ,
            )
        except Exception:
            pass
        login = login_bytes.decode( 'mac-roman' , errors = 'replace' ) if isinstance( login_bytes , (bytes , bytearray) ) else login_bytes

        server.log.debug( "handleLogin: connID-side login=%r ip=%s" , login , user.ip )

        reason = server.checkForBan( user.ip )

        if reason != None:
            raise HLException( "You are banned: %s" % reason , True)
        if ( not server.isShared( user.ip ) ) and not server.allowRate( "login" , user.ip , MAX_LOGINS_PER_MINUTE , 60 ):
            raise HLException( "Too many logins from your address, please try again in a minute." , True)

        user.account = server.database.loadAccount( login )
        if user.account == None and user.isIRC:
            # IRC nicks are case-insensitive and NickServ / server-password
            # logins often use the nick as the account name, so match
            # case-insensitively (Hotline logins stay exact).
            storedLogin = server.database.findLogin( login )
            if storedLogin != None:
                login = storedLogin
                user.account = server.database.loadAccount( login )
        if user.account == None:
            # Take as long as checking a real password, so response times
            # don't reveal which accounts exist either.
            verifyPassword( DUMMY_HASH , password )
            server.log.info( "Login failed: account %r not found (ip=%s)" , login[:64] , user.ip )
            server.recordLoginFailure( user.ip )
            # Same message as a wrong password, so that failed logins
            # don't reveal which accounts exist.
            raise HLException( "Login or password is incorrect." , True)
        # ``HLEncode`` always returns ``bytes`` (the on-the-wire form)
        # post-port, so feed those directly to md5.
        password_for_hash = password if isinstance( password , (bytes , bytearray) ) else password.encode( 'mac-roman' )
        if not verifyPassword( user.account.password , password_for_hash ):
            # IRC logins carry no nick; keep the one the user already has.
            nick_raw = packet.getString( DATA_NICK , user.nick or "unnamed" )
            user.nick = cleanNick( nick_raw )[:MAX_NICK_LEN]

            server.logEvent( LOG_TYPE_LOGIN , "Login failure" , user )
            server.log.info( "Login failed: bad password for %r (ip=%s)" , login[:64] , user.ip )
            server.recordLoginFailure( user.ip )
            # The account was loaded for this attempt only; a failed login
            # must not leave it (and its privileges) attached to the user.
            user.account = None
            raise HLException( "Login or password is incorrect." , True)
        if needsUpgrade( user.account.password ):
            # Replace the old unsalted MD5 hash now that we know the
            # password. (Before fileRoot gets its default below, so the
            # default isn't written into the account.)
            user.account.password = hashPassword( password_for_hash )
            try:
                server.database.saveAccount( user.account )
            except Exception:
                server.log.exception( "Could not upgrade the password hash of %r" , login )
        if user.account.fileRoot == "":
            user.account.fileRoot = FILE_ROOT
        
        # The nickname an IRC client registered with: if it isn't free, the
        # client is told its new one below.
        registeredNick = user.nick
        self.handleUserChange( server , user , packet )
        
        # The post-login handshake is three packets, in this order. The
        # exact field set in the LOGIN reply matters — the classic 1.9
        # client appears to keep its "loading agreement" task pending
        # forever if the reply is missing fields it expects. Cross-checked
        # against Mobius (reference/mobius/hotline/server.go:593-614),
        # which is actively maintained and known to work with the 1.9.2
        # client, the canonical reply carries three fields:
        #   - DATA_VERSION    (0xA0) = 190 (0x00BE) — server protocol version.
        #     We previously sent 151; the 1.9 client may treat lower
        #     versions as "older server" and run a different post-login
        #     flow that doesn't unblock the agreement task.
        #   - DATA_BANNERID   (0xA1) = [0,0] — community banner placeholder.
        #     Even with no banner hosted, the field must be present.
        #   - DATA_SERVERNAME (0xA2) — display name.
        #
        # After the reply we push:
        #   2. tranUserAccess push (HTLS_HDR_SELFINFO, 0x162) — carries
        #      DATA_PRIVS. The client uses this to gate admin menus
        #      ("Administer Accounts" etc.); without it, those menus
        #      play an error sound and refuse to open.
        #   3. tranShowAgreement push (HTLS_HDR_SHOW_AGREEMENT, 0x6D) —
        #      the agreement text. The client blocks Chat/Files/News
        #      tabs until this arrives.
        info = HLPacket( HTLS_HDR_TASK , packet.seq )
        info.addInt16( DATA_VERSION , 190 )
        info.addInt16( DATA_BANNERID , 0 )
        info.addString( DATA_SERVERNAME , SERVER_NAME )
        server.sendPacket( user.uid , info )

        access = HLPacket( HTLS_HDR_SELFINFO )
        access.addInt64( DATA_PRIVS , user.account.privs )
        server.sendPacket( user.uid , access )

        # The agreement packet is always sent (clients wait for it), but
        # users with PRIV_NO_AGREEMENT ("Don't show agreement") get the
        # "no agreement" field instead of the text; clients then agree on
        # their own and finish logging in.
        agreement = HLPacket( HTLS_HDR_SHOW_AGREEMENT )
        agreement_text = None
        if user.hasPriv( PRIV_NO_AGREEMENT ):
            agreement.addInt16( DATA_NOAGREEMENT , 1 )
        else:
            agreement_text = readAgreement( server )
            # Mac-roman is the wire encoding; replace anything outside the
            # mac-roman set with '?' rather than crashing.
            agreement.addBinary( DATA_STRING , agreement_text.encode( 'mac-roman' , errors = 'replace' ) )
        if BANNER_URL:
            # Where the banner is: clients read it from the agreement.
            agreement.addInt16( DATA_BANNER_TYPE , 1 )
            agreement.addString( DATA_BANNER_URL , BANNER_URL )
        server.sendPacket( user.uid , agreement )
        server.logEvent( LOG_TYPE_LOGIN , "Login successful" , user )
        server.database.updateAccountStats( login , 0 , 0 , True )

        # Set this after login, so the user does not get their own join packet.
        # link user.valid = True
        server.handleUserLogin( user ) #link
    
        if user.isIRC:
            ( c , u ) = server.clients[user.uid]
            irc_nick = ircText( user.nick )
            if user.nick != registeredNick:
                # Renamed at login (taken, or another account's name).
                c.ircWrite( ":%s!~%s@localhost NICK :%s\r\n" % ( ircText( registeredNick ) , ircText( registeredNick ) , irc_nick ) )

            c.ircWrite( ":%s!~%s@localhost JOIN :#public\r\n" % ( irc_nick , irc_nick ) )
            userlist = server.getOrderedUserlist()
            nicks = ""
            for myuser in userlist:
                if myuser.uid != user.uid:
                    nicks += " "+ircCheckUserNick( myuser )
            # The client itself under the nickname it knows (not <uid>_<nick>,
            # which it would list as someone else, forever).
            data = ":"+IRC_SERVER_NAME+" 353 "+irc_nick+" = #public :"+irc_nick+nicks+"\r\n"
            data += ":"+IRC_SERVER_NAME+" 366 "+irc_nick+" #public :End of /NAMES list.\r\n"
            data += "%s NOTICE %s :You are now identified for %s.\r\n" % ( NICKSERV_PREFIX , irc_nick , ircText( login ) )
            data += "NOTICE * :*** You have been forced to join #public\r\n"
            c.ircWrite( data )
            if agreement_text:
                # IRC has no agreement window: show the text as notices.
                # Those who stay connected have seen it.
                sender = ":" + IRC_SERVER_NAME
                c.ircNotice( "*** Server agreement:" , sender )
                for line in agreement_text.split( "\r" ):
                    # A notice can't be empty; keep blank lines as spacing.
                    c.ircNotice( line or " " , sender )
        
        # show welcome msg, needs script support in exec/login !!!
        ret = ""
        ret = shell_exec( user , 'login', '')
        if ret != None:
            chat = HLPacket( HTLS_HDR_CHAT )
            chat.addString( DATA_STRING , ret )
            server.sendPacket( user.uid , chat )
    
    def handleUserChange( self , server , user , packet , keepNickOnConflict = False ):
        # Changes a client asks for (nick, icon) are broadcast to everyone:
        # limit them. Internal ones (idle, away, account updates) carry
        # neither field and aren't counted.
        if ( packet.getString( DATA_NICK ) is not None or packet.getNumber( DATA_ICON ) is not None ) \
                and not server.allowRate( "userchange" , user.uid , 10 , 10 ):
            return
        oldnick = user.nick
        wanted = cleanNick( packet.getString( DATA_NICK , user.nick ) )[:MAX_NICK_LEN]
        # Check to see if they can use any name; if not, set their nickname to their account name.
        # Users that aren't logged in yet (e.g. hit by the idle check) have
        # no account, so leave their nickname alone.
        if not user.hasPriv( PRIV_USE_ANY_NAME ) and user.account is not None:
            wanted = cleanNick( user.account.name )[:MAX_NICK_LEN]
        if user.account is not None:
            if not user.isLoggedIn():
                # Logging in: never refused, but a nickname that is taken or
                # belongs to another account is replaced by a free one.
                wanted = server.freeNick( user , wanted )
            elif wanted != oldnick:
                problem = server.nickProblem( user , wanted )
                if problem is not None:
                    if keepNickOnConflict:
                        # E.g. HTLC_HDR_AGREED after login already chose a free nick:
                        # keep the assigned nick without dropping icon/color updates.
                        wanted = oldnick
                    elif user.isIRC:
                        # IRC's "nickname is already in use": the client keeps its nick.
                        ( c , u ) = server.clients[user.uid]
                        c.ircWrite( ":%s 433 %s %s :%s\r\n" % ( IRC_SERVER_NAME , ircText( oldnick ) ,
                                                                ircText( wanted ).replace( " " , "_" ) , problem ) )
                        return
                    else:
                        raise HLException( problem )
        if user.isIRC:
            # IRC nicknames have no spaces. Done before anyone is told the
            # nickname: IRC clients know users by it, and one that changed
            # after the JOIN would never be matched by the PART.
            wanted = wanted.replace( " " , "_" )
        user.nick = wanted
        user.icon = packet.getNumber( DATA_ICON , user.icon ) & 0xFFFF
        color = packet.getNumber( DATA_COLOR , user.color )
        if ( color is not None ) and ( -1 <= color <= 0xFFFFFFFF ):
            # Sent back to clients as 32 bits: ignore anything larger.
            user.color = color
        
        # Set their admin status according to their kick priv.
        #if user.hasPriv( PRIV_KICK_USERS ):
        #   user.status |= STATUS_ADMIN
        #else:
        #   user.status &= ~STATUS_ADMIN

        change = HLPacket( HTLS_HDR_USER_CHANGE )
        change.addNumber( DATA_UID , user.uid )
        change.addString( DATA_NICK , user.nick )
        change.addNumber( DATA_ICON , user.icon )
        change.addNumber( DATA_STATUS , user.status )
        change.addString ( DATA_IRC_OLD_NICK , oldnick )
        if user.color >= 0:
            change.addInt32( DATA_COLOR , user.color )
        
        server.broadcastPacket( change )    
    
    def handleUserList( self , server , user , packet ):
        list = HLPacket( HTLS_HDR_TASK , packet.seq )
        for u in server.getOrderedUserlist():
            list.addBinary( DATA_USER , u.flatten() )
        server.sendPacket( user.uid , list )

    def handleUserInfo( self , server , user , packet ):
        uid = packet.getNumber( DATA_UID , 0 )
        u = server.getUser( uid )
        
        if not user.hasPriv( PRIV_USER_INFO ) and ( uid != user.uid ):
            raise HLException("You cannot view user information.")
        if u == None or not u.isLoggedIn():
            raise HLException("Invalid user.")
        
        # Format the user's idle time. Use floor-division so each
        # component stays an int — Py3's ``/`` on ints returns float.
        secs = int( time.time() - u.lastPacketTime )
        days = secs // 86400
        secs -= ( days * 86400 )
        hours = secs // 3600
        secs -= ( hours * 3600 )
        mins = secs // 60
        secs -= ( mins * 60 )
        idle = ""
        if days > 0:
            idle = "%d:%02d:%02d:%02d" % ( days , hours , mins , secs )
        else:
            idle = "%02d:%02d:%02d" % ( hours , mins , secs )
        if u.isIRC:
            proto = "IRC"
        else:
            proto = "Hotline"
        str = "nickname: %s\r     uid: %s\r   login: %s\rrealname: %s\r   proto: %s\r address: %s\r    idle: %s\r" % ( u.nick , u.uid , u.account.login , u.account.name , proto , u.ip , idle )
        str += "--------------------------------\r"
        xfers = server.fileserver.findTransfersForUser( uid )
        for xfer in xfers:
            type = ( "[DL]" , "[UL]" )[xfer.type]
            speed = "%dk/sec" % ( xfer.getTotalBPS() // 1024 )
            str += "%s %-27.27s\r     %d%% @ %s\r" % ( type , xfer.name , xfer.overallPercent() , speed )
        if len( xfers ) == 0:
            str += "No file transfers.\r"
        str += "--------------------------------\r"
        
        info = HLPacket( HTLS_HDR_TASK , packet.seq )
        info.addNumber( DATA_UID , u.uid )
        info.addString( DATA_NICK , u.nick )
        info.addString( DATA_STRING , str )
        server.sendPacket( user.uid , info )
    
    def handleMessage( self , server , user , packet ):
        uid = packet.getNumber( DATA_UID , 0 )
        str = packet.getString( DATA_STRING , "" )
        
        if not user.hasPriv( PRIV_SEND_MESSAGES ):
            raise HLException("You are not allowed to send messages.")
        if server.getUser( uid ) == None:
            raise HLException("Invalid user.")
        
        msg = HLPacket( HTLS_HDR_MSG )
        msg.addNumber( DATA_UID , user.uid )
        msg.addString( DATA_NICK , user.nick )
        msg.addString( DATA_STRING , str )
        server.sendPacket( uid , msg )
        server.sendPacket( user.uid , HLPacket( HTLS_HDR_TASK , packet.seq ) )
    
    def handleUserKick( self , server , user , packet ):
        uid = packet.getNumber( DATA_UID , 0 )
        ban = packet.getNumber( DATA_BAN , 0 )
        who = server.getUser( uid )
        
        if not user.hasPriv( PRIV_KICK_USERS ):
            raise HLException("You are not allowed to disconnect users.")
        if who == None or not who.isLoggedIn():
            raise HLException("Invalid user.")
        if who.account.login != user.account.login and who.hasPriv( PRIV_KICK_PROTECT ):
            raise HLException("%s cannot be disconnected." % who.nick)
        
        action = "Kicked"
        if ban > 0:
            action = "Banned"
            server.addTempBan( who.ip , "Temporary ban." )
        
        server.disconnectUser( uid )
        server.sendPacket( user.uid , HLPacket( HTLS_HDR_TASK , packet.seq ) )
        server.logEvent( LOG_TYPE_USER , "%s %s [%s]" % ( action , who.nick , who.account.login ) , user )
    
    def handleBroadcast( self , server , user , packet ):
        str = packet.getString( DATA_STRING , "" )
        if not user.hasPriv( PRIV_BROADCAST ):
            raise HLException("You cannot broadcast messages.")
        broadcast = HLPacket( HTLS_HDR_BROADCAST )
        broadcast.addString( DATA_STRING , str )
        server.broadcastPacket( broadcast )
        server.sendPacket( user.uid , HLPacket( HTLS_HDR_TASK , packet.seq ) )
    
    def handlePing( self , server , user , packet ):
        # packet.isIRC also covers IRC clients that PING before logging in.
        if packet.isIRC or user.isIRC:
            # Flattened into an IRC PONG echoing the PING's token.
            pong = HLPacket( HTLS_HDR_PING , packet.seq )
            token = packet.getString( DATA_STRING )
            if token:
                pong.addString( DATA_STRING , token )
            server.sendPacket( user.uid , pong )
        else:
            # Hotline keepalive (tranKeepConnectionAlive, 500): answer with
            # a reply to the client's transaction. Sending a new 500
            # transaction instead left the client's request unanswered,
            # and clients that time out keepalives then disconnect.
            server.sendPacket( user.uid , HLPacket( HTLS_HDR_TASK , packet.seq ) )

    def handleDownloadBanner( self , server , user , packet ):
        """ Stub for Hotline 1.5+ banner download. We don't host a banner,
        so reply with an empty successful TASK and let the client move on.
        """
        server.sendPacket( user.uid , HLPacket( HTLS_HDR_TASK , packet.seq ) )

    def handleAgreed( self , server , user , packet ):
        """ Client→server confirmation that the user clicked Agree on the
        connection agreement modal. Our login flow already broadcasts
        the user-join, so this is just an ack — the client uses our
        TASK reply as the cue to enable Chat / Files / News. The packet
        also carries the user's chosen nick / icon / status — apply
        them in case they differ from what we read out of the LOGIN
        packet earlier (some clients send placeholders in LOGIN and
        only commit final values in AGREED).
        """
        # If the AGREED packet carries nick/icon, treat it like a
        # USER_CHANGE so any updates broadcast correctly.
        if ( packet.getString( DATA_NICK , None ) is not None ) or ( packet.getNumber( DATA_ICON , None ) is not None ):
            self.handleUserChange( server , user , packet , keepNickOnConflict = True )
        server.sendPacket( user.uid , HLPacket( HTLS_HDR_TASK , packet.seq ) )
        if BANNER_URL and not user.isIRC:
            # Some clients only look for the banner here, after agreeing.
            banner = HLPacket( HTLS_HDR_BANNER )
            banner.addBinary( DATA_BANNER_TYPE , b"URL " )
            banner.addString( DATA_BANNER_URL , BANNER_URL )
            server.sendPacket( user.uid , banner )

from __future__ import absolute_import
from __future__ import print_function
from struct import *
from struct import pack
from config import *
import random
import re

# Defaults for options missing from older config.py files.
try:
    IRC_GUEST_LOGIN_DELAY
except NameError:
    IRC_GUEST_LOGIN_DELAY = 5
try:
    LOG_LEVEL
except NameError:
    LOG_LEVEL = "INFO"
try:
    TCP_KEEPALIVE_IDLE
except NameError:
    TCP_KEEPALIVE_IDLE = 60
    TCP_KEEPALIVE_INTERVAL = 15
    TCP_KEEPALIVE_COUNT = 4
    TCP_USER_TIMEOUT = 90
try:
    IRC_TLS_PORT
except NameError:
    IRC_TLS_PORT = 0
try:
    HOTLINE_TLS_PORT
except NameError:
    HOTLINE_TLS_PORT = 0
try:
    TLS_CERT
except NameError:
    TLS_CERT = ""
    TLS_KEY = ""
try:
    LOGIN_TIMEOUT
except NameError:
    LOGIN_TIMEOUT = 60
try:
    MAX_CONNECTIONS_PER_IP
except NameError:
    MAX_CONNECTIONS_PER_IP = 10
try:
    MAX_LOGIN_FAILURES
except NameError:
    MAX_LOGIN_FAILURES = 5
    LOGIN_FAILURE_WINDOW = 5 * 60
try:
    MAX_PACKET_SIZE
except NameError:
    MAX_PACKET_SIZE = 256 * 1024
# Largest transaction accepted before logging in (a login is well under
# 1 KB): a partial packet is held in memory until it is complete.
MAX_PRELOGIN_PACKET_SIZE = 16 * 1024
try:
    MAX_IRC_LINE
except NameError:
    MAX_IRC_LINE = 8192
try:
    MIN_FREE_SPACE_MB
except NameError:
    MIN_FREE_SPACE_MB = 1024
try:
    MAX_CONNECTIONS_TOTAL
except NameError:
    MAX_CONNECTIONS_TOTAL = 1000
# Addresses tracked at once by the rate limits and failed-login counts;
# beyond this, the oldest are forgotten (bounding their memory and the
# cost of cleaning them up, whatever the number of attacking addresses).
MAX_TRACKED_KEYS = 20000
try:
    LOG_LINES_PER_MINUTE
except NameError:
    LOG_LINES_PER_MINUTE = 300
try:
    MAX_CONNECTS_PER_MINUTE
except NameError:
    MAX_CONNECTS_PER_MINUTE = 60
try:
    MAX_LOGINS_PER_MINUTE
except NameError:
    MAX_LOGINS_PER_MINUTE = 20
try:
    MAX_COMMANDS_PER_10S
except NameError:
    MAX_COMMANDS_PER_10S = 5
try:
    MAX_CHAT_LINES
except NameError:
    MAX_CHAT_LINES = 20
    MAX_CHAT_LINES_PER_10S = 30
# Output (bytes) the server keeps for a client that isn't reading it
# before disconnecting it: unread output is held in memory.
MAX_PENDING_OUTPUT = 2 * 1024 * 1024
try:
    SHARED_ADDRESSES
except NameError:
    SHARED_ADDRESSES = [ "auto" ]

def defaultGateway( routes = "/proc/net/route" ):
    """ This host's IPv4 default gateway (Linux), or None. """
    import socket , struct
    try:
        with open( routes ) as fp:
            for line in fp.readlines()[1:]:
                fields = line.split()
                if len( fields ) > 2 and fields[1] == "00000000":
                    return socket.inet_ntoa( struct.pack( "<L" , int( fields[2] , 16 ) ) )
    except ( OSError , ValueError ):
        pass
    return None

def sharedAddresses():
    """ The set of SHARED_ADDRESSES, with "auto" resolved. """
    result = set()
    for addr in SHARED_ADDRESSES:
        if addr == "auto":
            gateway = defaultGateway()
            if gateway:
                result.add( gateway )
        elif addr:
            result.add( addr )
    return result

# Packets (or IRC lines) a connection may send before logging in.
MAX_PRELOGIN_PACKETS = 50
try:
    MAX_TRANSFERS_PER_USER
except NameError:
    MAX_TRANSFERS_PER_USER = 20
try:
    ALLOW_LINKS_OUTSIDE_FILE_ROOT
except NameError:
    ALLOW_LINKS_OUTSIDE_FILE_ROOT = False
try:
    XMLRPC_INTERFACE
except NameError:
    XMLRPC_INTERFACE = "127.0.0.1"
try:
    LINK_ALLOWED_HOSTS
except NameError:
    LINK_ALLOWED_HOSTS = [ "127.0.0.1" , "::1" ]

def hasFreeSpace( directory , size ):
    """ True if ``size`` more bytes can be written in ``directory`` while
    leaving MIN_FREE_SPACE_MB free on its disk. """
    import os
    try:
        info = os.statvfs( directory )
    except OSError:
        return False
    free = info.f_bavail * info.f_frsize
    return size + MIN_FREE_SPACE_MB * 1024 * 1024 <= free

# Source prefix for notices from the (virtual) NickServ service.
NICKSERV_PREFIX = ":NickServ!NickServ@services"

def buildTrackerClientPacket(name, description, port, users, tlsPort=0):
    """Builds an info packet incorporating the specified name
    and description strings and user numbers integer.
    ``tlsPort`` is the Hotline TLS port, if any: it goes in the two bytes
    after the user count (always zero before), which trackers pass on to
    clients, as Mobius does.
    ``name`` and ``description`` may be ``str`` (encoded as mac-roman,
    like the rest of the protocol) or ``bytes``; each is truncated to
    the 255 bytes a one-byte length prefix can describe.
    """
    def _field(value):
        if isinstance(value, str):
            value = value.encode('mac-roman', errors='replace')
        value = bytes(value)[:255]
        return pack('B', len(value)) + value
    return b'\x00\x01%s%s%s%s%s%s\x00' % (
            pack('>H', port), pack('>H', users), pack('>H', tlsPort), pack("I",
            random.randint(0, 4294967295)), _field(name),
            _field(description))

# Characters not allowed in IRC nicknames (RFC 2812: letters, digits and -[]\`^{}|_).
IRC_NICK_INVALID = re.compile( r'[^A-Za-z0-9\-\[\]\\`^{}|_]' )

def ircSafeNick( nick ):
    """ Converts a Hotline nickname into a valid IRC nickname. Apostrophes become
    backticks (the closest valid look-alike) and other invalid characters are
    dropped, rather than truncating the nick at the first invalid character. """
    if isinstance( nick , (bytes , bytearray) ):
        nick = nick.decode( 'mac-roman' )
    nick = ( nick or "" ).replace( "'" , "`" )
    return IRC_NICK_INVALID.sub( "" , nick )

CONTROL_CHARS = re.compile( r'[\x00-\x1f\x7f]' )

def cleanNick( nick ):
    """ Removes control characters (CR, LF, tab, NUL, ...) from a nickname:
    they have no place in one, and would let a nick inject lines into IRC
    output or break the tab-separated text database. """
    if isinstance( nick , (bytes , bytearray) ):
        nick = nick.decode( 'mac-roman' )
    return CONTROL_CHARS.sub( "" , nick or "" )

# Characters that pass for others in a nickname, mapped after the nickname is
# lowercased and its accents dropped. The protocol's character set is Mac Roman,
# so these are the lookalikes there are. i, l, 1, | and dotless i are all one
# letter here (so CatKiIler and CatKi11er are CatKiller); a few genuinely
# different names then count as the same (Bill and Bili), which is the price.
_NICK_LOOKALIKES = str.maketrans( {
    "0": "o" , "1": "l" , "i": "l" , "|": "l" , "\u0131": "l" , "\u00a1": "l" ,
    "\u00f8": "o" , "\u00e6": "ae" , "\u0153": "oe" , "\u00df": "ss" ,
    "\u00b5": "u" , "\u03bc": "u" , "\u0192": "f" ,
} )

def nickKey( nick ):
    """ The form nicknames are compared in, so that one can't pass for
    another: lower case, accents dropped, lookalikes merged, letters and
    digits only ("Cät Kı11er", "CATKILLER" and "cat_killer" are the same).
    A nickname with no letters or digits is compared as it is, lower case. """
    import unicodedata
    nick = cleanNick( nick )
    folded = unicodedata.normalize( "NFKD" , nick.lower() ).translate( _NICK_LOOKALIKES )
    key = "".join( c for c in folded if c.isascii() and c.isalnum() )
    return key or nick.lower()

def ircText( text ):
    """ Makes text safe to put inside a single IRC line: CR and LF would
    end the line and start a new (forged) one, NUL is forbidden. """
    if text is None:
        return ""
    if isinstance( text , (bytes , bytearray) ):
        text = text.decode( 'mac-roman' )
    return str( text ).replace( "\r" , " " ).replace( "\n" , " " ).replace( "\0" , "" )

def ircNick( uid , nick ):
    """ Returns the IRC nickname of a user: <uid>_<sanitized nick>. """
    return str( uid ) + "_" + ircSafeNick( nick )

def ircCheckUserNick( user ):
    """ Check for nick conformance to IRC standards and rename a correct one """
    return ircNick( user.uid , user.nick )

def HLCharConst( str ):
    """ Returns the numeric equivalent of a 4-character string (OSType in classic Mac OS).
    Used for file types, creator codes, and magic numbers. """
    if len( str ) != 4:
        return 0
    return 0 + ( ord( str[0] ) << 24 ) + ( ord( str[1] ) << 16 ) + ( ord( str[2] ) << 8 ) + ord( str[3] )

def HLEncode( s ):
    """ Encodes plaintext for the wire per Hotline 1.x spec: byte-wise
    XOR with 0xFF. Symmetric in theory, but inbound credentials may
    arrive XORed with 0x7F instead (see ``HLDecode``), so we keep
    outbound at the documented mask and only auto-detect on inbound.
    Accepts ``str`` or ``bytes`` and always returns ``bytes``. Strings
    are interpreted as mac-roman, matching the rest of the protocol. """
    if s is None:
        return None
    if isinstance( s , str ):
        s = s.encode( 'mac-roman' )
    return bytes( 255 - b for b in s )


def HLDecode( s ):
    """ Decodes XOR-encoded wire bytes for credentials, or returns the
    bytes unchanged if they look like plaintext.

    Three real on-wire encodings have shown up in testing:

      * ``XOR 0xFF`` — the documented Hotline 1.x mask. Used by the
        classic Hotline client for login credentials. Encoded printable
        ASCII always lands in ``[0x80, 0xFF]`` (bit 7 set on every byte).
      * ``XOR 0x7F`` — the variant used by the Mierau Swift client at
        github.com/mierau/hotline for login credentials. Encoded
        printable ASCII always lands in ``[0x00, 0x1F]`` (control
        bytes — bit 7 AND bit 6 clear on every byte).
      * Plain ASCII — used by the classic client for *non-credential*
        logins (notably ACCOUNT_READ / ACCOUNT_DELETE, where the login
        is just a key, not a secret). Lands in the printable range.

    Pick the mask by majority byte class. Very short inputs (≤2 bytes)
    are almost always sentinels (e.g. the single-byte 0x00 "password
    unchanged" marker that decodes to 0xFF) — for those we always use
    the documented XOR 0xFF, since real plaintext logins of that
    length aren't meaningful.

    Returns ``bytes`` (the same length as the input). Caller is
    responsible for decoding to ``str`` if a textual login is needed. """
    if s is None:
        return None
    if isinstance( s , str ):
        s = s.encode( 'mac-roman' )
    if not s:
        return b""
    if len( s ) <= 2:
        return bytes( 0xFF ^ b for b in s )
    high = sum( 1 for b in s if b >= 0x80 )
    ctrl = sum( 1 for b in s if b < 0x20 )
    if high > len( s ) // 2:
        return bytes( 0xFF ^ b for b in s )
    if ctrl > len( s ) // 2:
        return bytes( 0x7F ^ b for b in s )
    # Looks like printable ASCII already — leave it alone.
    return bytes( s )

def isPingType( type ):
    """ Returns True if the packet type can be considered a ping packet, i.e.
    the server should not consider it when determining idle behavior. """
    if type == HTLC_HDR_PING:
        return True
    elif type == HTLC_HDR_USER_LIST:
        return True
    elif type == HTLC_HDR_USER_INFO:
        return True
    elif type == HTLC_HDR_ICON_GET:
        return True
    else:
        return False

class HLObject:
    def __init__( self , type , data ):
        self.type = type
        self.data = data
    
    def __str__( self ):
        return "HLObject [type=%d,size=%d]" % ( self.type , len( self.data ) )
    
    def getObjects( self, type ):
        objs = []
        for obj in self.objs:
            if obj.type == type:
                objs.append( obj )
        return objs

    def flatten( self ):
        """ Returns a flattened, byte-swapped string for this hotline object. """
        #Significantly modified
        type_bytes = self.type.to_bytes(2, byteorder='big')
        data_bytes = self.data
        if not isinstance(self.data, (bytes, bytearray)):
            # make it bytes
            data_bytes = self.data.encode('mac-roman', errors='replace')
        # A field's length is 16 bits on the wire: longer data (e.g. a
        # very long message from a client) is cut rather than failing to
        # send at all. (The length was also taken before encoding.)
        data_bytes = bytes(data_bytes[:0xFFFF])
        len_bytes = len(data_bytes).to_bytes(2, byteorder='big')
        return type_bytes + len_bytes + data_bytes


class HLPacket:
    def __init__( self , type = 0 , seq = 0 , flags = 0 , isIRC = 0 ):
        self.objs = []
        self.type = type
        # Per the Hotline protocol spec, the transaction ID "must be != 0"
        # (see reference/mobius/hotline/transaction.go:80 — "Unique
        # transaction ID (must be != 0)"). Replies copy the request's
        # ID so they always get a non-zero value, but server-pushed
        # transactions (TranShowAgreement, TranUserAccess, chat, etc.)
        # were going out with seq=0 because nothing was passed in.
        # The classic 1.9 client silently drops those, which is why the
        # "Loading Agreement" task never resolved and pushed chat
        # messages didn't appear. Auto-assign a random non-zero ID
        # whenever the caller didn't supply one.
        if seq == 0:
            seq = random.randint( 1 , 0xFFFFFFFF )
        self.seq = seq
        self.flags = flags
        self.isIRC = isIRC
        self.server = None
        self.irctrap = ""
        # IRC-only: a CAP subcommand for HLConnection to answer, and a raw
        # reply line to send back to the client.
        self.irccap = None
        self.ircreply = ""
        self.connID = 0
    
    def __str__( self ):
        s = "HLPacket [type=%x,seq=%d,flags=%d]" % ( self.type , self.seq , self.flags )
        for obj in self.objs:
            s += "\n  " + str( obj )
        return s
    
    def _ircNick( self ):
        """ Returns the IRC nick of the connection this packet came from. """
        try:
            user = self.server.getUser( self.connID )
            if user and user.nick:
                return user.nick
        except AttributeError:
            pass
        return "*"

    def _ircLogin( self , login , password ):
        """ Turns this IRC line into a Hotline login packet. """
        self.type = HTLC_HDR_LOGIN
        self.addString( DATA_LOGIN , HLEncode( login ) )
        self.addString( DATA_PASSWORD , HLEncode( password ) )

    def _parseNickServ( self , text ):
        """ Handles a message to NickServ. Supports the usual services syntax:
        ``IDENTIFY <password>`` (account = current nick) and
        ``IDENTIFY <account> <password>``. """
        if text.startswith( ":" ):
            text = text[1:]
        words = text.strip().split( None , 2 )
        if words and words[0].upper() in ( "IDENTIFY" , "LOGIN" ) and len( words ) >= 2:
            if len( words ) == 3:
                self._ircLogin( words[1] , words[2] )
            else:
                self._ircLogin( self._ircNick() , words[1] )
        else:
            self.ircreply = ( "%s NOTICE %s :Usage: IDENTIFY <password> or IDENTIFY <account> <password>\r\n"
                % ( NICKSERV_PREFIX , self._ircNick() ) )

    def parse( self , data ):
        """ Tries to parse an entire packet from the data passed in. If successful,
        returns the number of bytes parsed, otherwise returns 0. """
        if self.isIRC:
            if len( data ) == 0:
                return 0
            # Twisted hands us ``bytes`` for IRC traffic too; the IRC parsing
            # code below works on ``str``, so decode once here.
            if isinstance( data , (bytes , bytearray) ):
                data = data.decode( 'mac-roman' )
            line = data.split( "\n" )[0]
            if line == "":
                line = data.split( "\r" )[0]
            cmd = line.split( " " )[0].upper()
            if cmd == "NICK":
                self.type = HTLC_HDR_USER_CHANGE
                if line.split( " " )[1].startswith( ":" ):
                    self.addString( DATA_NICK , line.split( " " )[1][1:])
                else:
                    self.addString( DATA_NICK , line.split( " " )[1] )
                self.addNumber( DATA_ICON , 500 )
                self.addNumber( DATA_COLOR , 1 )
            
            elif cmd == "PING":
                self.type = HTLC_HDR_PING
                # Keep the token so the PONG can echo it back; clients
                # use it to match replies (lag measurement).
                token = line.split( " " , 1 )[1] if " " in line else ""
                if token.startswith( ":" ):
                    token = token[1:]
                if token:
                    self.addString( DATA_STRING , token )
            
            elif cmd.startswith("LAGTIME"):
                return len( line )

            elif cmd == "USER":
                # Registration is handled during the IRC handshake.
                return len( line )

            elif cmd == "CAP":
                # Answered by HLConnection; we support no IRCv3 capabilities.
                parts = line.split( " " , 2 )
                if len( parts ) > 1:
                    self.irccap = ( parts[1].upper() , parts[2] if len( parts ) > 2 else "" )
                return len( line )

            elif cmd == "PASS":
                # Server password: "account:password", or "password" for the
                # account matching the nick.
                if " " in line:
                    arg = line.split( " " , 1 )[1]
                    if arg.startswith( ":" ):
                        arg = arg[1:]
                    if ":" in arg:
                        login , password = arg.split( ":" , 1 )
                        self._ircLogin( login , password )
                    else:
                        self._ircLogin( self._ircNick() , arg )
                return len( line )

            elif cmd in ( "NICKSERV" , "NS" ):
                self._parseNickServ( line.split( " " , 1 )[1] if " " in line else "" )
                return len( line )

            elif cmd == "PONG":
                # Keepalive replies from IRC clients; nothing to do.
                return len( line )
            
            elif cmd == "PRIVMSG":
                # Chat
                if line.split( " " )[1].startswith("#"):
                    try:
                        if line.split( " ", 2)[2].startswith( ":" ):
                            reply = line.split( " " , 2 )[2][1:]
                        else:
                            reply = line.split( " " , 2 )[2]
                        chatid = line.split( " " )[1].replace( "#" , "" )
                        if chatid != "public":
                            chatid = int( chatid )
                        else:
                            chatid = 0
                        self.type = HTLC_HDR_CHAT
                        self.addString( DATA_STRING , reply )
                        self.addNumber( DATA_OPTION , 0 )
                        self.addNumber( DATA_CHATID , chatid )
                    except:
                        # Malformed channel message: ignore it (no log line:
                        # any client could send these as fast as it likes).
                        pass
                # Private Message
                else:
                    # Authentication "bots"
                    if line.split( " " , 2 )[1].lower() == "nickserv":
                        parts = line.split( " " , 2 )
                        self._parseNickServ( parts[2] if len( parts ) > 2 else "" )
                    elif line.split( " " , 2 )[1] == "loginserv":
                        self.type = HTLC_HDR_LOGIN
                        loginStr = line.split(" ", 3)[2]
                        if loginStr.startswith(":"):
                            # In IRC private messages not containing space separated text
                            # are not prefixed with a colon character ":". This is important
                            # for passwordless login to loginserv, i.e. Guest login.
                            loginStr = loginStr[1:]
                        self.addString( DATA_LOGIN , HLEncode( loginStr ) )
                        try:
                            self.addString( DATA_PASSWORD , HLEncode( line.split( " " , 4 )[3] ) )
                        except IndexError:
                            # No password provided, but HL can handle blank passwords, try that.
                            self.addString(DATA_PASSWORD, HLEncode(""))
                    else:
                        try:
                            uid = int( line.split( " " , 2 )[1].split( "_" , 1 )[0] )
                            self.type = HTLC_HDR_MSG
                            self.addNumber( DATA_UID , uid )
                            self.addString( DATA_STRING , line.split( " " , 2 )[2][1:] )
                        except:
                            # Malformed private message: ignore it.
                            pass
            elif cmd == "WHO":
                self.type = HTLC_HDR_USER_LIST
                
            elif cmd == "WHOIS":
                try:
                    uid = int( line.split( " " , 2 )[1].split( "_" , 1 )[0] ) 
                except:
                    return 0
                self.type = HTLC_HDR_USER_INFO
                self.addNumber( DATA_UID , uid )
                
            elif cmd == "KICK":
                try:
                    uid = int( line.split( " " , 2 )[2].split( "_" , 1 )[0] )
                except:
                    return len( line )
                self.type = HTLC_HDR_KICK
                self.addNumber( DATA_UID , uid )
                self.addNumber( DATA_BAN , 0 )

            elif cmd == "MODE":
                return len( line )

            elif cmd == "JOIN":
            #TODO if chat does not exists, send a HTLC_HDR_CHAT_CREATE
                try:
                    chatid = int( line.split( "#" )[1] )
                except:
                    return len( line )
                self.type = HTLC_HDR_CHAT_JOIN
                self.addNumber( DATA_CHATID , chatid )
                
                
            elif cmd == "PART":
                try:
                    chatid = int( line.split( "#" )[1] )
                except:
                     return len( line )
                self.type = HTLC_HDR_CHAT_LEAVE
                self.addNumber( DATA_CHATID , chatid )
            
            elif cmd == "INVITE":
                uid = int( line.split( " " , 2 )[1].split( "_" , 1 )[0] )
                chatid = int ( line.split( " " , 3 )[2].replace( "#" , "" ) )
                self.type = HTLC_HDR_CHAT_INVITE
                self.addNumber( DATA_CHATID , chatid )
                self.addNumber( DATA_UID , uid )
            
            elif cmd == "QUIT":
                self.server.removeConnection( self.connID )

            else:
                self.irctrap = cmd

            return len( line )
        # This is the Hotline code now.
        else:
            if len( data ) < 20:
                return 0
            ( self.type , self.seq , self.flags , size , check ) = unpack( "!5L", data[0:20] )
            if ( len( data ) - 20 ) < size:
                return 0
            if size >= 2:
                end = 20 + size
                pos = 20
                count = unpack( "!H" , data[pos:pos+2] )[0]
                pos += 2
                while count > 0:
                    if pos + 4 > end:
                        raise error( "object header past the end of the packet" )
                    ( obj_type , obj_size ) = unpack( "!2H", data[pos:pos+4] )
                    pos += 4
                    if pos + obj_size > end:
                        raise error( "object data past the end of the packet" )
                    obj = HLObject( obj_type , data[pos:pos+obj_size] )
                    self.addObject( obj )
                    pos += obj_size
                    count = count - 1
            return 20 + size
    
    def addObject( self , obj ):
        """ Adds a HLObject to the object list. """
        self.objs.append( obj )
    
    def addString( self , type , data ):
        """ Wraps a string in a HLObject and adds it. """
        obj = HLObject( type , data )
        self.addObject( obj )
    
    def addNumber( self , type , data ):
        """ Wraps a number in a HLObject, byte-swapping it based
        on its magnitude, and adds it. """
        num = int( data )
        packed = b""
        if num < ( 1 << 16 ):
            packed = pack( "!H" , num )
        elif num < ( 1 << 32 ):
            packed = pack( "!L" , num )
        elif num < ( 1 << 64 ):
            packed = pack( "!Q" , num )
        obj = HLObject( type , packed )
        self.addObject( obj )
    
    def addInt16( self , type , data ):
        """ Adds a 16-bit byte-swapped number as a HLObject. """
        num = int( data )
        obj = HLObject( type , pack( "!H" , num ) )
        self.addObject( obj )
    
    def addInt32( self , type , data ):
        """ Adds a 32-bit byte-swapped number as a HLObject. """
        num = int( data )
        obj = HLObject( type , pack( "!L" , num ) )
        self.addObject( obj )
    
    def addInt64( self , type , data ):
        """ Adds a 64-bit byte-swapped number as a HLObject. """
        num = int( data )
        obj = HLObject( type , pack( "!Q" , num ) )
        self.addObject( obj )
    
    def addBinary( self , type , data ):
        """ Functionally equivalent to addString. """
        self.addString( type , data )
    
    def getString( self , type , default = None ):
        """ Returns a ``str`` for the specified object type, or
        ``default`` when the specified type is not present. The on-the-wire
        form is decoded as mac-roman to match the rest of the protocol. """
        for obj in self.objs:
            if ( obj.type == type ) and ( len( obj.data ) > 0 ):
                if isinstance( obj.data , (bytes , bytearray) ):
                    return obj.data.decode( 'mac-roman' )
                return obj.data
        return default

    def getNumber( self , type , default = None ):
        """ Returns a byte-swapped number for the specified object type, or
        a default value when the specified type is not present. """
        for obj in self.objs:
            if obj.type == type:
                if len( obj.data ) == 2:
                    return unpack( "!H" , obj.data )[0]
                elif len( obj.data ) == 4:
                    return unpack( "!L" , obj.data )[0]
                elif len( obj.data ) == 8:
                    return unpack( "!Q" , obj.data )[0]
        return default

    def getBinary( self , type , default = None ):
        """ Returns ``bytes`` for the specified object type, or ``default``
        when the specified type is not present. Used for raw protocol
        payloads (XOR-encoded credentials, packed dir descriptors, GIFs). """
        for obj in self.objs:
            if ( obj.type == type ) and ( len( obj.data ) > 0 ):
                if isinstance( obj.data , str ):
                    return obj.data.encode( 'mac-roman' )
                return bytes( obj.data )
        return default
    
    def _ircRealName( self , viewer , u ):
        """ The "real name" shown for ``u`` in WHO replies: its account's
        name only for those allowed to see user info (as for Hotline
        clients), so guests can't tell who holds privileged accounts. """
        if ( viewer is not None ) and ( viewer.uid == u.uid or viewer.hasPriv( PRIV_USER_INFO ) ):
            return ircText( u.account.name ).replace( " " , "_" ) or "-"
        return ircCheckUserNick( u )

    def _ircHost( self , viewer , u ):
        """ The host part of ``u``'s IRC hostmask as shown to ``viewer``:
        IP addresses are only shown to users allowed to see user info (as
        for Hotline clients) and to the user themselves. """
        if ( viewer is not None ) and ( viewer.uid == u.uid or viewer.hasPriv( PRIV_USER_INFO ) ):
            return ircText( u.ip )
        return "hidden"

    def flatten( self , user ):
        """ Returns a flattened string of this packet and embedded objects. """
        data = ""
        if self.isIRC:
            if self.type == HTLS_HDR_PING:
                # RFC 2812: PONG <server> :<token from the PING>
                token = self.getString( DATA_STRING , IRC_SERVER_NAME )
                data = "PONG "+IRC_SERVER_NAME+" :"+ircText( token )+"\r\n"
            
            elif self.type == HTLS_HDR_CHAT:
                text = self.getString( DATA_STRING , "" )
                try:
                    ( c , u ) = self.server.clients[self.getNumber( DATA_UID )]
                except KeyError:
                    u = None
                if u is not None:
                    # this should be hanlded already elsewhere but forgot :(
                    if user.uid == u.uid:
                        # IRC clients show their own messages themselves.
                        return b""
                    # Public chat shows the plain nick, without the uid prefix.
                    mynick = ircSafeNick( u.nick ) or ( "user" + str( u.uid ) )
                    # A user's chat line is CHAT_FORMAT ("\r<nick>:  <text>"):
                    # drop the "<nick>: " prefix, IRC shows the sender itself.
                    try:
                        chat = text.split( ": " , 1 )[1]
                    except IndexError:
                        chat = text
                    chat = chat.replace( "\r" , " " )[1:]
                else:
                    # Server replies (scripts, commands) have no nick prefix:
                    # keep the whole text, its lines separated by spaces.
                    mynick = "PHXD"
                    chat = text.lstrip( "\r" ).replace( "\r" , " " )
                chatid = self.getNumber( DATA_CHATID )
                if chatid == None:
                    channel = "public"
                else:
                    channel = str(chatid)
                data = ":"+mynick+" PRIVMSG #"+channel+" :"+ircText( chat )+"\r\n"
                
            elif self.type == HTLS_HDR_MSG:
                chat = self.getString( DATA_STRING )
                try:
                    ( c , u ) = self.server.clients[self.getNumber( DATA_UID )]
                    mynick = ircCheckUserNick( u )
                    myip = self._ircHost( user , u )
                except KeyError:
                    mynick = "PHXD"
                    myip = "127.0.0.1"
                data = ":"+mynick+"!~"+mynick+"@"+myip+" PRIVMSG "+ircText( user.nick )+" :"+ircText( chat )+"\r\n"
            
            elif self.type == HTLS_HDR_USER_LEAVE:
                ( c, u ) = self.server.clients[self.getNumber( DATA_UID )]
                mynick = ircCheckUserNick( u )	
                if u.isIRC:
                    proto = "IRC"
                else:
                    proto = "Hotline"
                data = ":"+mynick+"!~"+mynick+"@"+self._ircHost( user , u )+" PART #public :Client disconnected from "+proto+"\r\n"

            elif self.type == HTLS_HDR_USER_CHANGE:
                ( c, u ) = self.server.clients[self.getNumber( DATA_UID )]
                mynick = ircCheckUserNick( u )
                oldnick = ircText( self.getString( DATA_IRC_OLD_NICK , "" ) )
                host = self._ircHost( user , u )
                if not u.valid: # Login ? If so, force join the public channel
                    data = ":"+mynick+"!~"+mynick+"@"+host+" JOIN :#public\r\n"
                else:
                    if ircText( u.nick ) == oldnick:
                        data = "NOTICE *: *** "+oldnick+" changed status to "+str( u.status )+"\r\n"
                    else:
                        if user.uid == u.uid:
                            data = ":"+oldnick+"!~"+oldnick+"@"+host+" NICK :"+ircText( user.nick )+"\r\n"
                        else:
                            data = ":"+ircNick( u.uid , oldnick )+" NICK "+ircCheckUserNick( u )+"\r\n"
                        
            elif self.type == HTLS_HDR_TASK:
                # check for HTLC_HDR_USER_LIST reply:
                if self.getBinary( DATA_USER ):
                    keys = list(self.server.clients.keys())
                    keys.sort()
                    for uid in keys:
                        ( c , u ) = self.server.clients[uid]
                        mynick = ircCheckUserNick( u )
                        if u.isLoggedIn():
                            data += ":"+IRC_SERVER_NAME+" 352 "+mynick+" #public "+mynick+" "+self._ircHost( user , u )+" "+IRC_SERVER_NAME+" "+self._ircRealName( user , u )+"\r\n"
                    data += ":"+IRC_SERVER_NAME+" 315 "+ircText( user.nick )+" #public :End of /WHO list.\r\n"
                
                # HTLC_HDR_USER_INFO then :)
                elif self.getString( DATA_NICK ):
                    uid = self.getNumber( DATA_UID )
                    ( c , u ) = self.server.clients[uid]
                    mynick = ircCheckUserNick( u )
                    info = self.getString( DATA_STRING )
                    
                    idle = info.split( "idle: " )[1].split( '\r' )[0]
                    if u.isIRC:
                        proto = "IRC"
                    else:
                        proto = "Hotline"
                    
                    me = ircText( user.nick )
                    data = ":"+IRC_SERVER_NAME+" 311 "+me+" "+mynick+" ~"+mynick+" "+self._ircHost( user , u )+" * :"+ircText( u.account.name ).replace(" ", "_")+"\r\n"
                    data += ":"+IRC_SERVER_NAME+" 312 "+me+" "+mynick+" "+IRC_SERVER_NAME+" :http//chatonly.org\r\n"
                    data += ":"+IRC_SERVER_NAME+" 320 "+me+" "+mynick+" :Using protocol "+proto+"\r\n"
                    data += ":"+IRC_SERVER_NAME+" 317 "+me+" "+mynick+" "+ircText( idle )+" 0 :seconds idle, signon time\r\n"
                    data += ":"+IRC_SERVER_NAME+" 318 "+me+" "+mynick+" :End of /WHOIS list.\r\n"

            elif self.type == HTLS_HDR_CHAT_INVITE:
                chatid = self.getNumber( DATA_CHATID)
                uid = self.getNumber( DATA_UID )
                ( c , u ) = self.server.clients[uid]
                mynick = ircCheckUserNick( u )
                data = ":PHXD PRIVMSG #public :"+mynick+" invites you to join private chat #"+str(chatid)+"\r\n"
            elif self.type == HTLS_HDR_CHAT_USER_LEAVE:
                chatid = self.getNumber( DATA_CHATID)
                uid = self.getNumber( DATA_UID )
                ( c , u ) = self.server.clients[uid]
                mynick = ircCheckUserNick( u )
                data = ":"+mynick+"!~"+mynick+"@"+self._ircHost( user , u )+" PART #"+str( chatid )+" :Client left channel #"+str( chatid )+"\r\n"

            elif self.type == HTLS_HDR_CHAT_USER_CHANGE:
                # Basically this is a JOIN packet for a private chat
                chatid = self.getNumber( DATA_CHATID)
                uid = self.getNumber( DATA_UID )
                ( c , u ) = self.server.clients[uid]
                mynick = ircNick( uid , self.getString( DATA_NICK , u.nick ) )
                data = ":"+mynick+"!~"+mynick+"@"+self._ircHost( user , u )+" JOIN :#"+str(chatid)+"\r\n"

            elif self.type == HTLS_HDR_BROADCAST:
                data = "NOTICE * :*** BROADCAST: "+ircText( self.getString( DATA_STRING , "" ) )+"\r\n"

            # Twisted's transport.write requires bytes in Python 3.
            return data.encode( 'mac-roman' ) if isinstance( data , str ) else data
        # Normal Hotline processing
        else:
            data = b""
            for obj in self.objs:
                data += obj.flatten()

            return pack( "!5L1H" , self.type , self.seq , self.flags , len( data ) + 2 , len( data ) + 2 , len( self.objs ) ) + data

# Client packet types

HTLC_HDR_NEWS_GET =		0x00000065
HTLC_HDR_NEWS_POST =		0x00000067
HTLC_HDR_CHAT = 		0x00000069
HTLC_HDR_LOGIN = 		0x0000006B
HTLC_HDR_MSG =			0x0000006C
HTLC_HDR_KICK =			0x0000006E
HTLC_HDR_CHAT_CREATE =		0x00000070
HTLC_HDR_CHAT_INVITE =		0x00000071
HTLC_HDR_CHAT_DECLINE =		0x00000072
HTLC_HDR_CHAT_JOIN =		0x00000073
HTLC_HDR_CHAT_LEAVE =		0x00000074
HTLC_HDR_CHAT_SUBJECT =		0x00000078
# Sent by the client after the user clicks "Agree" on the connection
# agreement modal. Carries the user's chosen nick/icon/status; we use
# it to finalise the join even though our existing handleLogin path
# has already broadcast the user-change notification.
HTLC_HDR_AGREED =		0x00000079
HTLC_HDR_FILE_LIST =		0x000000C8
HTLC_HDR_FILE_GET =		0x000000CA
HTLC_HDR_FILE_PUT =		0x000000CB
HTLC_HDR_FILE_DELETE =		0x000000CC
HTLC_HDR_FILE_MKDIR =		0x000000CD
HTLC_HDR_FILE_GETINFO =		0x000000CE
HTLC_HDR_FILE_SETINFO =		0x000000CF
HTLC_HDR_FILE_MOVE =		0x000000D0
HTLC_HDR_FILE_ALIAS =		0x000000D1
HTLC_HDR_USER_LIST =		0x0000012C
HTLC_HDR_USER_INFO =		0x0000012F
HTLC_HDR_USER_CHANGE =		0x00000130
HTLC_HDR_ACCOUNT_CREATE =	0x0000015E
HTLC_HDR_ACCOUNT_DELETE =	0x0000015F
HTLC_HDR_ACCOUNT_READ =		0x00000160
HTLC_HDR_ACCOUNT_MODIFY =	0x00000161
# tranListUsers (348) — sent by the client when "Administer Accounts"
# opens. The client expects a TASK reply containing one DATA_STRING
# (0x65) field per account on the server, where each DATA_STRING
# payload is itself a serialized sub-packet:
#   [2-byte field count]
#   [DATA_NICK   (0x66) tag/len/data]   — display name
#   [DATA_LOGIN  (0x69) tag/len/data]   — XOR-encoded login
#   [DATA_PRIVS  (0x6E) tag/len/data]   — 8-byte access bitmap
#   [DATA_PASSWORD (0x6A) tag/len/data] — present iff a password is set,
#                                          value "x" as a placeholder
# Cross-checked against Mobius (HandleListUsers in
# reference/mobius/internal/mobius/transaction_handlers.go:697 and
# Account.Read in reference/mobius/hotline/account.go:34).
HTLC_HDR_ACCOUNT_LIST =		0x0000015C
# tranUpdateUser (349) — the v1.5+ batch user editor sends this whenever
# the user clicks "Save" in the Administer Accounts window. It can carry
# a mix of create / modify / delete / rename operations, one per outer
# DATA_STRING field. Each DATA_STRING payload is a serialized sub-packet:
#   [2-byte sub-field count]
#   [DATA_STRING   (0x65) — original login, present only on RENAME]
#   [DATA_LOGIN    (0x69) — new/current login, always present]
#   [DATA_NICK     (0x66) — display name]
#   [DATA_PASSWORD (0x6A) — password, see semantics below]
#   [DATA_PRIVS    (0x6E) — 8-byte access bitmap]
# Operation type is inferred:
#   * sub-field count == 1                              → DELETE
#   * DATA_STRING present                               → RENAME (+ modify)
#   * account exists                                    → MODIFY
#   * account does not exist                            → CREATE
# Password semantics (mirrored from Mobius):
#   * DATA_PASSWORD missing entirely → clear password
#   * DATA_PASSWORD == single 0x00   → leave password unchanged
#   * DATA_PASSWORD == anything else → set new password
# Reply: empty TASK ack.
HTLC_HDR_ACCOUNT_UPDATE =	0x0000015D
HTLC_HDR_BROADCAST =		0x00000163
HTLC_HDR_PING =			0x000001F4

# Hotline 1.5+ extensions used by some clients (e.g. mierau/hotline Swift).
# Not all servers implement these; sending a success-with-no-data TASK ack
# is usually enough to keep the client happy and let it move on.
HTLC_HDR_DOWNLOAD_BANNER =	0x000000D4

# Threaded news (Hotline 1.5+ — distinct from the old flat news at 0x65).
# Currently stubbed to return empty results — see TODO.md for full impl.
HTLC_HDR_NEWS_CAT_LIST =	0x00000172
HTLC_HDR_NEWS_ART_LIST =	0x00000173
HTLC_HDR_NEWS_CAT_NEW =		0x00000174
HTLC_HDR_NEWS_FLDR_NEW =	0x00000175
HTLC_HDR_NEWS_CAT_DELETE =	0x00000178
HTLC_HDR_NEWS_ART_GET =		0x00000190
HTLC_HDR_NEWS_ART_POST =	0x0000019A
HTLC_HDR_NEWS_ART_DELETE =	0x0000019B

# Avaraline protocol additions

HTLC_HDR_ICON_LIST =		0x00000745
HTLC_HDR_ICON_SET =		0x00000746
HTLC_HDR_ICON_GET =		0x00000747

# Server packet types

HTLS_HDR_NEWS_POST =		0x00000066
HTLS_HDR_MSG =			0x00000068
HTLS_HDR_CHAT =			0x0000006A
# Server→client push: the connection agreement text. Hotline clients
# (classic 1.9, Mierau Swift) block most UI features — Chat, Files,
# news pane — until they receive this packet, even when the body is
# empty or the user has PRIV_NO_AGREEMENT set.
HTLS_HDR_SHOW_AGREEMENT =	0x0000006D
# Server→client push: where the server's banner is (DATA_BANNER_TYPE,
# DATA_BANNER_URL), sent after the client agrees.
HTLS_HDR_BANNER =		0x0000007A
HTLS_HDR_CHAT_INVITE =		0x00000071
HTLS_HDR_CHAT_USER_CHANGE =	0x00000075
HTLS_HDR_CHAT_USER_LEAVE =	0x00000076
HTLS_HDR_CHAT_SUBJECT =		0x00000077
HTLS_HDR_USER_CHANGE =		0x0000012D
HTLS_HDR_USER_LEAVE =		0x0000012E
HTLS_HDR_SELFINFO =		0x00000162
HTLS_HDR_BROADCAST =		0x00000163
HTLS_HDR_PING = 		0x000001f4
HTLS_HDR_TASK =			0x00010000

# Avaraline protocol additions

HTLS_HDR_ICON_CHANGE =		0x00000748

HTLS_HDR_LINK_LOGIN =          0x00000800
HTLS_HDR_LINK_JOIN =           0x00000801
HTLS_HDR_LINK_LEAVE =          0x00000802
HTLS_HDR_LINK_PACKET =         0x00000803

# Common data (object) types

DATA_ERROR =		0x0064
DATA_STRING = 		0x0065
DATA_NICK = 		0x0066
DATA_UID =		0x0067
DATA_ICON =		0x0068
DATA_LOGIN = 		0x0069
DATA_PASSWORD = 	0x006A
DATA_XFERID =		0x006B
DATA_XFERSIZE =		0x006C
DATA_OPTION =		0x006D
DATA_PRIVS =		0x006E
DATA_STATUS =		0x0070
DATA_BAN =		0x0071
DATA_CHATID =		0x0072
DATA_SUBJECT =		0x0073
DATA_VERSION =		0x00A0
# Community banner ID — sent in the LOGIN TASK reply alongside DATA_VERSION /
# DATA_SERVERNAME. Mobius and other modern Hotline servers send a 2-byte
# placeholder ([0,0]) here even when no community banner is hosted; the
# classic 1.9 client appears to require the field to consider the LOGIN
# response complete and unblock the agreement-loading task.
DATA_BANNERID =		0x00A1
# In HTLS_HDR_SHOW_AGREEMENT, instead of the text: 1 = no agreement to show
# (the user has PRIV_NO_AGREEMENT). 154 as in the original field list and
# the mierau/hotline client; 152 (which Mobius uses) is the banner type.
DATA_NOAGREEMENT =	0x009A
# The server's banner: its type (1, or 'URL ' in HTLS_HDR_BANNER, for one at a
# web address) and that address.
DATA_BANNER_TYPE =	0x0098
DATA_BANNER_URL =	0x0099
DATA_SERVERNAME =	0x00A2
DATA_FILE =		0x00C8
DATA_FILENAME =		0x00C9
DATA_DIR =		0x00CA
DATA_RESUME =		0x00CB
DATA_XFEROPTIONS =	0x00CC
DATA_FILETYPE =		0x00CD
DATA_FILECREATOR =	0x00CE
DATA_FILESIZE =		0x00CF
DATA_NEWFILE =		0x00D3
DATA_NEWDIR =		0x00D4
DATA_USER =		0x012C

# Avaraline protocol additions

DATA_GIFICON =		0x0300
DATA_GIFLIST =		0x0301
DATA_NEWSLIMIT =	0x0320
DATA_COLOR =		0x0500
DATA_PACKET =           0x0600

# IRC needed hackery
DATA_IRC_OLD_NICK = 	0x0400

# Hotline's idea of "bit 0" is ass backwards

PRIV_DELETE_FILES =	1 << 63
PRIV_UPLOAD_FILES =	1 << 62
PRIV_DOWNLOAD_FILES =	1 << 61
PRIV_RENAME_FILES =	1 << 60
PRIV_MOVE_FILES =	1 << 59
PRIV_CREATE_FOLDERS =	1 << 58
PRIV_DELETE_FOLDERS =	1 << 57
PRIV_RENAME_FOLDERS =	1 << 56
PRIV_MOVE_FOLDERS =	1 << 55
PRIV_READ_CHAT =	1 << 54
PRIV_SEND_CHAT =	1 << 53
PRIV_CREATE_CHATS =	1 << 52
PRIV_DELETE_CHATS =	1 << 51
PRIV_SHOW_USER =	1 << 50
PRIV_CREATE_USERS =	1 << 49
PRIV_DELETE_USERS =	1 << 48
PRIV_READ_USERS =	1 << 47
PRIV_MODIFY_USERS =	1 << 46
PRIV_CHANGE_PASSWORD =	1 << 45
PRIV_UNKNOWN =		1 << 44
PRIV_READ_NEWS =	1 << 43
PRIV_POST_NEWS =	1 << 42
PRIV_KICK_USERS =	1 << 41
PRIV_KICK_PROTECT =	1 << 40
PRIV_USER_INFO =	1 << 39
PRIV_UPLOAD_ANYWHERE =	1 << 38
PRIV_USE_ANY_NAME =	1 << 37
PRIV_NO_AGREEMENT =	1 << 36
PRIV_COMMENT_FILES =	1 << 35
PRIV_COMMENT_FOLDERS =	1 << 34
PRIV_VIEW_DROPBOXES =	1 << 33
PRIV_MAKE_ALIASES =	1 << 32
PRIV_BROADCAST =	1 << 31

PRIV_SEND_MESSAGES =	1 << 23

# Status bits

STATUS_AWAY =		1 << 0
STATUS_ADMIN =		1 << 1
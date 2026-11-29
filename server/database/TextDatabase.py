from __future__ import absolute_import
from server.HLDatabase import HLDatabase
from shared.HLTypes import *
from config import *
from datetime import datetime
from os import mkdir , listdir , sep
import os
import re

def _as_str( s ):
    """ The account file is text — accept ``bytes`` from the wire too. """
    if isinstance( s , (bytes , bytearray) ):
        return s.decode( 'mac-roman' )
    return s

def _has_bad_chars( value ):
    s = _as_str( value or "" )
    return any( ch in s for ch in ( "\t" , "\r" , "\n" , "\x00" ) )


class TextDatabase (HLDatabase):
    """ Text-based implementation of HLDatabase. """

    def __init__( self ):
        self.newsDir = DB_FILE_NEWSDIR
        self.accountsFile = DB_FILE_ACCOUNTS
        self.logFile = DB_FILE_LOG
        self.banlistFile = DB_FILE_BANLIST
        self.regexNewsID = re.compile( "^([0-9]+)" )
        self.logTypes = {
            1: "General" ,
            2: "Login" ,
            3: "Users" ,
            4: "Accounts" ,
            5: "Files" ,
            6: "Transfers" ,
            7: "Trackers" ,
            99: "Errors" ,
        }
    
    def _writeAccounts( self , lines ):
        """ Replaces the accounts file atomically: the new contents go to a
        temporary file that is renamed over the old one, so a full disk or
        a crash mid-write can't leave a truncated file (and lose every
        account). Raises OSError if the new file can't be written, leaving
        the old one in place. """
        tmp = self.accountsFile + ".tmp"
        try:
            with open( tmp , "w" ) as fp:
                fp.write( "".join( lines ) )
                fp.flush()
                os.fsync( fp.fileno() )
            os.replace( tmp , self.accountsFile )
        except OSError:
            try:
                os.unlink( tmp )
            except OSError:
                pass
            raise

    def loadAccount( self , login ):
        """ Creates a new HLAccount object and loads information for the specified login into it. Returns None if unsuccessful. """
        login = _as_str( login )
        acct = None
        try:
            fp = open( self.accountsFile , "r" )
        except IOError:
            return acct
        for l in fp.readlines():
            if l.split( "\t" )[0] == login:
                acct = HLAccount( login )
                try:
                    ( acct.id , acct.password , acct.name , acct.privs , acct.fileRoot ) = l.rstrip( "\n" ).split( "\t" )[1:6]
                    ( acct.id , acct.privs ) = ( int( acct.id ) , int( acct.privs ) )
                    break
                except ValueError:
                    return None
        fp.close()
        return acct
    
    def findLogin( self , login ):
        """ Returns the stored login matching the specified login case-insensitively,
        or None if there is no match or the match is ambiguous (several
        accounts differing only by case). """
        login = _as_str( login ).lower()
        try:
            with open( self.accountsFile , "r" ) as fp:
                matches = [ l.split( "\t" )[0] for l in fp if l.split( "\t" )[0].lower() == login ]
        except IOError:
            return None
        if len( matches ) == 1:
            return matches[0]
        return None

    def saveAccount( self , acct ):
        """ Saves the specified HLAccount object to the database. If the HLAccount has a non-zero ID, the information is updated, otherwise a new account is inserted. """
        if any( _has_bad_chars( v ) for v in ( acct.login , acct.name , acct.password , acct.fileRoot ) ):
            return False
        try:
            fp = open( self.accountsFile , "r" )
            lines = fp.readlines()
            fp.close()
        except IOError:
            lines = []
        if acct.id > 0:
            # Finds the account lines that corresponds to the provided ID and updates the account's info.
            found = False
            for l in range( len( lines ) ):
                try:
                    if int( lines[l].split( "\t" )[1] ) == acct.id:
                        found = True
                        ( bytesDown , bytesUp , lastLogin ) = lines[l].rstrip( "\n" ).split( "\t" )[6:9]
                        lines[l] = "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" % ( acct.login , acct.id , acct.password , acct.name , acct.privs , acct.fileRoot , bytesDown , bytesUp , lastLogin )
                        break
                except IndexError:
                    continue
                except ValueError:
                    return False
            if not found:
                return False
            self._writeAccounts( lines )
        else:
            # First check to see if the login already exists.
            for l in lines:
                if l.split( "\t" )[0] == acct.login:
                    return False
            # Find the largest UID then append to the account file. The UID
            # column is text in the file but compared numerically — Py2 would
            # silently order ``str > int`` by type name; Py3 raises TypeError.
            # Coerce to int up front and skip rows that don't look like ints.
            maxuid = 0
            for l in range( len( lines ) ):
                try:
                    uid = int( lines[l].split( "\t" )[1] )
                except (IndexError , ValueError):
                    continue
                else:
                    if uid > maxuid:
                        maxuid = uid
            lines.append( "%s\t%s\t%s\t%s\t%s\t%s\t0\t0\t0000-00-00 00:00:00\n" % ( acct.login , maxuid + 1 , acct.password , acct.name , acct.privs , acct.fileRoot ) )
            self._writeAccounts( lines )
        return True
    
    def listAccounts( self ):
        """ Reads every account row from the text DB and returns a list
        of fully-populated HLAccount objects. Used by handleAccountList
        (the "Administer Accounts" admin window). Skips malformed rows
        rather than aborting — a single broken line shouldn't make the
        whole admin window unusable. """
        accounts = []
        try:
            fp = open( self.accountsFile , "r" )
        except IOError:
            return accounts
        for l in fp.readlines():
            parts = l.rstrip( "\n" ).split( "\t" )
            if len( parts ) < 6:
                continue
            try:
                acct = HLAccount( parts[0] )
                acct.id = int( parts[1] )
                acct.password = parts[2]
                acct.name = parts[3]
                acct.privs = int( parts[4] )
                acct.fileRoot = parts[5]
            except ValueError:
                continue
            accounts.append( acct )
        fp.close()
        return accounts

    def deleteAccount( self , login ):
        """ Deletes an account with the specified login. """
        login = _as_str( login )
        try:
            fp = open( self.accountsFile , "r" )
        except IOError:
            return False
        ( found , lines ) = ( False , fp.readlines() )
        fp.close()
        for l in range( len( lines ) ):
            if lines[l].split( "\t" )[0] == login:
                found = True
                del( lines[l] )
                break
        if not found:
            return False
        self._writeAccounts( lines )
        return True
    
    def updateAccountStats( self , login , downloaded , uploaded , setDate = False ):
        login = _as_str( login )
        try:
            fp = open( self.accountsFile , "r" )
        except IOError:
            return False
        ( found , lines ) = ( False , fp.readlines() )
        fp.close()
        for l in range( len( lines ) ):
            if lines[l].split( "\t" )[0] == login:
                found = True
                try:
                    ( acctLogin, acctID , acctPass , acctName , acctPrivs , acctFileRoot , acctBytesDown, acctBytesUp , acctLastLogin ) = lines[l].rstrip( "\n" ).split( "\t" )
                except ValueError:
                    return False
                else:
                    if ( downloaded > 0 ) or ( uploaded > 0 ):
                        acctBytesDown = int( acctBytesDown ) + downloaded
                        acctBytesUp = int( acctBytesUp ) + uploaded
                    if setDate:
                        acctLastLogin = datetime.now().strftime( "%Y-%m-%d %H:%M:%S" )
                    lines[l] = "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" % ( acctLogin , acctID , acctPass , acctName , acctPrivs , acctFileRoot , acctBytesDown , acctBytesUp , acctLastLogin )
                    break
        if not found:
            return False
        self._writeAccounts( lines )
        return True
    
    def loadNewsPosts( self , limit = 0 ):
        posts = []
        files = listdir( self.newsDir )
        if limit > len( files ):
            limit = len( files )
        if limit == 0:
            files = listdir( self.newsDir )
        else:
            files = files[len( files ) - limit:len( files )]
        for f in files:
            post = HLNewsPost()
            fp = open( "%s%s%s" % ( self.newsDir , sep , f ) , "r" )
            ( post.id , post.date , post.login , post.nick ) = fp.readline().rstrip( "\n" ).split( "\t" )
            post.post = "".join( fp.readlines() )
            fp.close()
            posts.append( post )
        return posts
    
    def saveNewsPost( self , post ):
        try:
            mkdir( self.newsDir )
        except OSError:
            pass
        # The highest existing post number (listdir() is in no particular
        # order, so its last entry isn't necessarily the newest post).
        maxid = 0
        for name in listdir( self.newsDir ):
            match = self.regexNewsID.match( name )
            if match:
                maxid = max( maxid , int( match.group() ) )
        if post.id > 0:
            maxid = post.id - 1
        else:
            clean_login = _as_str( post.login or "" ).replace( "\t" , " " ).replace( "\r" , " " ).replace( "\n" , " " )
            clean_nick = _as_str( post.nick or "" ).replace( "\t" , " " ).replace( "\r" , " " ).replace( "\n" , " " )
            # "x": never overwrite an existing post.
            fp = open( "%s%s%s.txt" % ( self.newsDir , sep , maxid + 1 ) , "x" )
            fp.write( "%s\t%s\t%s\t%s\n%s" % ( str( maxid + 1 ) , post.date , clean_login , clean_nick , post.post ) )
            fp.close()
        return True
    
    def checkBanlist( self , addr ):
        reason = None
        try:
            fp = open( self.banlistFile , "r" )
        except:
            return reason
        for l in fp.readlines():
            if l.split( "\t" )[0] == addr:
                try:
                    reason = l.split( "\t" )[1]
                except IndexError:
                    reason = "Reason not supplied."
                break
        return reason
    
    def logEvent( self , type , event , login = "" , nick = "" , ip = "" ):
            """
            This method is disabled, since we already have a pretty extensive
            logging facility using ENABLE_FILE_LOG. The difference is that file
            log runs at a DEBUG level while the DB log runs at INFO, but we have
            currentl no DEBUG messages available anyways, so it's redundant.
            """
            return
            fp = open( self.logFile , "a" )
            eventType = "???"
            try:
                eventType = self.logTypes[type]
            except NameError:
                pass
            fp.write( "\n%s\t%s\t%s\t%s\t%s\t%s" % ( eventType , login , nick , ip , event , datetime.now().strftime( "%Y-%m-%d %H:%M:%S" ) ) )
            fp.close()

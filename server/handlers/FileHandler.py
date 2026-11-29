from __future__ import absolute_import
from shared.HLProtocol import *
from shared.HLTypes import *
from config import *
from struct import pack
import os

def installHandler( server ):
    server.registerPacketHandler( FileHandler() )

def parseDir( dir ):
    parts = []
    if ( dir == None ) or ( len( dir ) < 5 ):
        return parts
    pos = 0
    count = unpack( "!H" , dir[pos:pos+2] )[0]
    pos += 3
    while ( pos + 2 <= len( dir ) ) and ( count > 0 ):
        size = unpack( "!H" , dir[pos:pos+2] )[0]
        pos += 2
        if pos + size > len( dir ):
            break
        # Wire data arrives as ``bytes``; decode so callers can join with
        # ``str`` paths (``os.sep.join`` rejects mixed bytes/str in Py3).
        part = dir[pos:pos+size]
        if isinstance( part , (bytes , bytearray) ):
            part = part.decode( 'mac-roman' )
        parts.append( part )
        pos += size + 1
        count -= 1
    return parts

def _validatePathPart( part ):
    if isinstance( part , (bytes , bytearray) ):
        part = part.decode( 'mac-roman' )
    if ( part in ( "." , ".." ) ) or ( "/" in part ) or ( "\\" in part ) or ( "\x00" in part ):
        raise HLException( "Invalid path." )
    return part

def buildPath( root , dir , file = None ):
    """ Build a path from a root directory, an array of directory parts, and a filename.
    Reject path traversal, separators, null bytes, and symlinks escaping ``root``. """
    real_root = os.path.realpath( root )
    pathArray = [ real_root ]
    for part in dir:
        part = _validatePathPart( part )
        if len( part ) > 0:
            pathArray.append( part )
    if ( file != None ) and ( len( file ) > 0 ):
        file = _validatePathPart( file )
        pathArray.append( file )
    candidate = os.path.join( *pathArray )
    real_target = os.path.realpath( candidate )
    if os.path.commonpath( [ real_root , real_target ] ) != real_root:
        raise HLException( "Invalid path." )
    return real_target

def _checkDropboxAccess( user , root , path ):
    real_root = os.path.realpath( root )
    rel = os.path.relpath( path , real_root )
    if rel == ".":
        return
    parts = rel.split( os.sep )
    for idx , part in enumerate( parts ):
        if "DROP BOX" in part.upper():
            if not user.hasPriv( PRIV_VIEW_DROPBOXES ):
                raise HLException( "You are not allowed to view drop boxes." )
            if idx + 1 < len( parts ):
                sub = parts[idx + 1]
                if ( not sub.upper().startswith( "DROP" ) ) and ( user.account.login.upper() not in sub.upper() ):
                    raise HLException( "Sorry, this is not your dropbox. You are not allowed to view it" )
            break

def getFileType( path ):
    if os.path.isdir( path ):
        return HLCharConst( "fldr" )
    elif path.endswith( ".hpf" ):
        return HLCharConst( "HTft" )
    else:
        return HLCharConst( "????" )

def getFileCreator( path ):
    if os.path.isdir( path ):
        return 0
    elif path.endswith( ".hpf" ):
        return HLCharConst( "HTLC" )
    else:
        return HLCharConst( "????" )

class FileHandler( HLPacketHandler ):
    def __init__( self ):
        HLPacketHandler.__init__( self )
        self.registerHandlerFunction( HTLC_HDR_FILE_LIST , self.handleFileList )
        self.registerHandlerFunction( HTLC_HDR_FILE_GET , self.handleFileDownload )
        self.registerHandlerFunction( HTLC_HDR_FILE_PUT , self.handleFileUpload )
        self.registerHandlerFunction( HTLC_HDR_FILE_DELETE , self.handleFileDelete )
        self.registerHandlerFunction( HTLC_HDR_FILE_MKDIR , self.handleFolderCreate )
        self.registerHandlerFunction( HTLC_HDR_FILE_MOVE , self.handleFileMove )
        self.registerHandlerFunction( HTLC_HDR_FILE_GETINFO , self.handleFileGetInfo )
        self.registerHandlerFunction( HTLC_HDR_FILE_SETINFO , self.handleFileSetInfo )
    
    def handleFileList( self , server , user , packet ):
        dir = parseDir( packet.getBinary( DATA_DIR ) )
        path = buildPath( user.account.fileRoot , dir )
        
        if not os.path.exists( path ):
            raise HLException("The specified directory does not exist.")
        if not os.path.isdir( path ):
            raise HLException("The specified path is not a directory.")
        _checkDropboxAccess( user , user.account.fileRoot , path )
        
        reply = HLPacket( HTLS_HDR_TASK , packet.seq )
        files = os.listdir( path )
        for fname in files:
            if SHOW_DOTFILES or ( fname[0] != '.' ):
                # Only list files starting with . if SHOW_DOTFILES is True.
                fpath = os.path.join( path , fname )
                type = getFileType( fpath )
                creator = getFileCreator( fpath )
                if os.path.isdir( fpath ):
                    size = len( os.listdir( fpath ) )
                else:
                    size = os.path.getsize( fpath )
                # ``os.listdir`` yields ``str`` in Py3; encode the name so
                # the trailing portion of the binary record is bytes.
                fname_bytes = fname.encode( 'mac-roman' ) if isinstance( fname , str ) else fname
                data = pack( "!5L" , type , creator , size , size , len( fname_bytes ) ) + fname_bytes
                reply.addBinary( DATA_FILE , data )
        server.sendPacket( user.uid , reply )
    
    def handleFileDownload( self , server , user , packet ):
        dir = parseDir( packet.getBinary( DATA_DIR ) )
        name = packet.getString( DATA_FILENAME , "" )
        resume = HLResumeData( packet.getBinary( DATA_RESUME ) )
        options = packet.getNumber( DATA_XFEROPTIONS , 0 )
        
        if not user.hasPriv( PRIV_DOWNLOAD_FILES ):
            raise HLException("You are not allowed to download files.")
        if not name:
            raise HLException("Specified file does not exist.")
        path = buildPath( user.account.fileRoot , dir , name )
        _checkDropboxAccess( user , user.account.fileRoot , path )
        if not os.path.isfile( path ):
            raise HLException("Specified file does not exist.")
        
        offset = resume.forkOffset( HLCharConst( "DATA" ) )
        if offset < 0 or offset > os.path.getsize( path ):
            raise HLException("Invalid resume offset.")
        xfer = server.fileserver.addDownload( user.uid , path , offset )
        
        reply = HLPacket( HTLS_HDR_TASK , packet.seq )
        # XFERSIZE/FILESIZE/XFERID are always 32-bit on the wire — using
        # the auto-sizing addNumber() truncates small values to 16 bits,
        # which the client rejects with "No reference number in reply".
        reply.addInt32( DATA_XFERSIZE , xfer.total )
        reply.addInt32( DATA_FILESIZE , xfer.dataSize )
        reply.addInt32( DATA_XFERID , xfer.id )
        server.sendPacket( user.uid , reply )

    def handleFileUpload( self , server , user , packet ):
        dir = parseDir( packet.getBinary( DATA_DIR ) )
        name = packet.getString( DATA_FILENAME , "" )
        size = packet.getNumber( DATA_XFERSIZE , 0 )
        options = packet.getNumber( DATA_XFEROPTIONS , 0 )
        
        if not user.hasPriv( PRIV_UPLOAD_FILES ):
            raise HLException("You are not allowed to upload files.")
        if not name:
            raise HLException("Invalid path.")
        
        upDir = buildPath( user.account.fileRoot , dir )
        if not os.path.isdir( upDir ):
            raise HLException("The specified directory does not exist.")
        relUpDir = os.path.relpath( upDir , os.path.realpath( user.account.fileRoot ) )
        if ( not user.hasPriv( PRIV_UPLOAD_ANYWHERE ) ) and ( "UPLOAD" not in relUpDir.upper() ):
            raise HLException("You must upload to an upload directory.")

        path = buildPath( user.account.fileRoot , dir , name )
        if os.path.exists( path ):
            # If this path exists, theres already a complete file.
            raise HLException("File already exists.")
        
        # Make sure we have enough disk space to accept the file. In Py3
        # ``os.statvfs`` returns a named tuple, not an indexable mapping —
        # the old ``F_BAVAIL`` / ``F_FRSIZE`` constants from the (removed)
        # ``statvfs`` module are gone. Use the named attributes instead.
        info = os.statvfs( upDir )
        free = info.f_bavail * info.f_frsize
        if size > free:
            raise HLException("Insufficient disk space.")
        
        # All uploads in progress should have this extension.
        path = buildPath( user.account.fileRoot , dir , name + ".hpf" )
        
        xfer = server.fileserver.addUpload( user.uid , path )
        if size > 0:
            xfer.total = size
        reply = HLPacket( HTLS_HDR_TASK , packet.seq )
        # XFERID must be 32-bit on the wire (see handleFileDownload).
        reply.addInt32( DATA_XFERID , xfer.id )
        if os.path.exists( path ):
            resume = HLResumeData()
            resume.setForkOffset( HLCharConst( "DATA" ) , os.path.getsize( path ) )
            reply.addBinary( DATA_RESUME , resume.flatten() )
        server.sendPacket( user.uid , reply )
    
    def handleFileDelete( self , server , user , packet ):
        dir = parseDir( packet.getBinary( DATA_DIR ) )
        name = packet.getString( DATA_FILENAME , "" )
        
        if not user.hasPriv( PRIV_DELETE_FILES ) and not user.hasPriv( PRIV_DELETE_FOLDERS ):
            raise HLException("You are not allowed to delete files.")
        if not name:
            raise HLException("Specified file does not exist.")
        path = buildPath( user.account.fileRoot , dir , name )
        if path == os.path.realpath( user.account.fileRoot ):
            raise HLException("Invalid path.")
        if not os.path.lexists( path ):
            raise HLException("Specified file does not exist.")
        
        if os.path.islink( path ):
            if not user.hasPriv( PRIV_DELETE_FILES ):
                raise HLException("You are not allowed to delete files.")
            os.unlink( path )
        elif os.path.isdir( path ):
            if not user.hasPriv( PRIV_DELETE_FOLDERS ):
                raise HLException("You are not allowed to delete folders.")
            # First, recursively delete everything inside the directory.
            for ( root , dirs , files ) in os.walk( path , topdown = False ):
                for fname in files:
                    os.unlink( os.path.join( root , fname ) )
                for dname in dirs:
                    os.rmdir( os.path.join( root , dname ) )
            # Then delete the directory itself.
            os.rmdir( path )
        else:
            if not user.hasPriv( PRIV_DELETE_FILES ):
                raise HLException("You are not allowed to delete files.")
            os.unlink( path )
        
        server.sendPacket( user.uid , HLPacket( HTLS_HDR_TASK , packet.seq ) )
    
    def handleFolderCreate( self , server , user , packet ):
        dir = parseDir( packet.getBinary( DATA_DIR ) )
        name = packet.getString( DATA_FILENAME , "" )
        
        if not user.hasPriv( PRIV_CREATE_FOLDERS ):
            raise HLException("You are not allowed to create folders.")
        if not name:
            raise HLException("Invalid path.")
        path = buildPath( user.account.fileRoot , dir , name )
        if path == os.path.realpath( user.account.fileRoot ):
            raise HLException("Invalid path.")
        if os.path.exists( path ):
            raise HLException("Specified directory/file already exists.")
        
        os.mkdir( path , 0o755 )
        server.sendPacket( user.uid , HLPacket( HTLS_HDR_TASK , packet.seq ) )
    
    def handleFileMove( self , server , user , packet ):
        oldDir = parseDir( packet.getBinary( DATA_DIR ) )
        newDir = parseDir( packet.getBinary( DATA_NEWDIR ) )
        name = packet.getString( DATA_FILENAME , "" )
        
        if not user.hasPriv( PRIV_MOVE_FILES ) and not user.hasPriv( PRIV_MOVE_FOLDERS ):
            raise HLException("You are not allowed to move files.")
        if not name:
            raise HLException("Invalid file or directory.")
        oldPath = buildPath( user.account.fileRoot , oldDir , name )
        newPath = buildPath( user.account.fileRoot , newDir , name )
        if oldPath == os.path.realpath( user.account.fileRoot ):
            raise HLException("Invalid path.")
        
        if not os.path.exists( oldPath ):
            raise HLException("Invalid file or directory.")
        if os.path.isdir( oldPath ) and not user.hasPriv( PRIV_MOVE_FOLDERS ):
            raise HLException("You are not allowed to move folders.")
        if ( not os.path.isdir( oldPath ) ) and not user.hasPriv( PRIV_MOVE_FILES ):
            raise HLException("You are not allowed to move files.")
        if os.path.exists( newPath ):
            raise HLException("The specified file already exists.")
        
        os.rename( oldPath , newPath )
        server.sendPacket( user.uid , HLPacket( HTLS_HDR_TASK , packet.seq ) )
    
    def handleFileGetInfo( self , server , user , packet ):
        dir = parseDir( packet.getBinary( DATA_DIR ) )
        name = packet.getString( DATA_FILENAME , "" )
        
        path = buildPath( user.account.fileRoot , dir , name )
        _checkDropboxAccess( user , user.account.fileRoot , path )
        if not os.path.exists( path ):
            raise HLException("No such file or directory.")
        
        info = HLPacket( HTLS_HDR_TASK , packet.seq )
        info.addString( DATA_FILENAME , name )
        # FILESIZE/FILETYPE/FILECREATOR are 32-bit on the wire; addNumber's
        # auto-sizing would shrink small values (or 0 for folders) to 16 bits.
        info.addInt32( DATA_FILESIZE , os.path.getsize( path ) )
        info.addInt32( DATA_FILETYPE , getFileType( path ) )
        info.addInt32( DATA_FILECREATOR , getFileCreator( path ) )
        server.sendPacket( user.uid , info )
    
    def handleFileSetInfo( self , server , user , packet ):
        dir = parseDir( packet.getBinary( DATA_DIR ) )
        oldName = packet.getString( DATA_FILENAME , "" )
        newName = packet.getString( DATA_NEWFILE , oldName )
        
        if ( oldName != newName ) and ( not user.hasPriv( PRIV_RENAME_FILES ) ) and ( not user.hasPriv( PRIV_RENAME_FOLDERS ) ):
            raise HLException("You cannot rename files.")
        if not oldName or not newName:
            raise HLException("Invalid file or directory.")
        
        oldPath = buildPath( user.account.fileRoot , dir , oldName )
        newPath = buildPath( user.account.fileRoot , dir , newName )
        real_root = os.path.realpath( user.account.fileRoot )
        if oldPath == real_root or newPath == real_root:
            raise HLException("Invalid path.")
        
        if not os.path.exists( oldPath ):
            raise HLException("Invalid file or directory.")
        if oldName != newName:
            if os.path.isdir( oldPath ) and not user.hasPriv( PRIV_RENAME_FOLDERS ):
                raise HLException("You cannot rename folders.")
            if ( not os.path.isdir( oldPath ) ) and not user.hasPriv( PRIV_RENAME_FILES ):
                raise HLException("You cannot rename files.")
        if os.path.exists( newPath ):
            raise HLException("The specified file already exists.")
        
        os.rename( oldPath , newPath )
        server.sendPacket( user.uid , HLPacket( HTLS_HDR_TASK , packet.seq ) )

import os
import re
import shlex
import subprocess

_SAFE_CMD_RE = re.compile( r'^[A-Za-z0-9_-]+$' )

def shell_exec(user, cmd, arg):
    if not isinstance( cmd , str ) or not _SAFE_CMD_RE.fullmatch( cmd ):
        return None
    exec_dir = os.path.realpath( os.path.join( "." , "support" , "exec" ) )
    script_path = os.path.realpath( os.path.join( exec_dir , cmd ) )
    if os.path.dirname( script_path ) != exec_dir or not os.path.isfile( script_path ) or not os.access( script_path , os.X_OK ):
        return None

    try:
        argv = shlex.split( arg ) if arg else []
    except ValueError:
        return None

    nick = user.nick
    if isinstance( nick , (bytes , bytearray) ):
        nick = nick.decode( 'mac-roman' )
    proto = "IRC" if user.isIRC else "Hotline"

    def _clean( val ):
        return str( val ).replace( '\x00' , '' )

    env = os.environ.copy()
    env['_LOGIN'] = _clean( user.account.login if user.account else '' )
    env['_UID'] = _clean( user.uid )
    env['_IP'] = _clean( user.ip )
    env['_ICON'] = _clean( user.icon )
    env['_COLOR'] = _clean( user.status )
    env['_NICK'] = _clean( nick )
    env['_NAME'] = _clean( user.account.name if user.account else '' )
    env['_PRIVS'] = _clean( user.account.privs if user.account else 0 )
    env['_FROOT'] = _clean( user.account.fileRoot if user.account else '' )
    env['_PROTO'] = proto

    try:
        proc = subprocess.run(
            [script_path] + argv,
            shell=False,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
        )
    except ( OSError , subprocess.TimeoutExpired ):
        return None

    if proc.returncode != 0 or proc.stderr:
        return None
    return proc.stdout.decode( 'utf-8' , errors = 'replace' )

#from twisted.internet import utils

#def shell_exec ( user, cmd, arg ):
#   return utils.getProcessOuput(cmd, arg)

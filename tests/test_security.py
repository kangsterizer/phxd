"""Security regression tests covering RCE, path traversal, authz, leaks, and DoS."""
from __future__ import annotations

import logging
import os
import struct
from hashlib import md5

import pytest

from shared.HLProtocol import (
    DATA_BAN,
    DATA_CHATID,
    DATA_DIR,
    DATA_FILENAME,
    DATA_LOGIN,
    DATA_NEWDIR,
    DATA_NEWFILE,
    DATA_NICK,
    DATA_PASSWORD,
    DATA_RESUME,
    DATA_STRING,
    DATA_SUBJECT,
    DATA_UID,
    DATA_XFERID,
    DATA_XFERSIZE,
    HLEncode,
    HLObject,
    HLPacket,
    HTLC_HDR_ACCOUNT_CREATE,
    HTLC_HDR_ACCOUNT_READ,
    HTLC_HDR_ACCOUNT_UPDATE,
    HTLC_HDR_CHAT,
    HTLC_HDR_CHAT_SUBJECT,
    HTLC_HDR_FILE_DELETE,
    HTLC_HDR_FILE_GET,
    HTLC_HDR_FILE_GETINFO,
    HTLC_HDR_FILE_LIST,
    HTLC_HDR_FILE_MKDIR,
    HTLC_HDR_FILE_MOVE,
    HTLC_HDR_FILE_PUT,
    HTLC_HDR_FILE_SETINFO,
    HTLC_HDR_KICK,
    HTLC_HDR_LOGIN,
    HTLC_HDR_USER_INFO,
    HTLS_HDR_BROADCAST,
    HTLS_HDR_CHAT,
    HTLS_HDR_MSG,
    PRIV_CREATE_FOLDERS,
    PRIV_CREATE_USERS,
    PRIV_DELETE_FILES,
    PRIV_DELETE_FOLDERS,
    PRIV_DOWNLOAD_FILES,
    PRIV_KICK_USERS,
    PRIV_MODIFY_USERS,
    PRIV_MOVE_FILES,
    PRIV_READ_CHAT,
    PRIV_READ_NEWS,
    PRIV_READ_USERS,
    PRIV_RENAME_FILES,
    PRIV_SEND_CHAT,
    PRIV_UPLOAD_FILES,
    PRIV_USER_INFO,
    PRIV_VIEW_DROPBOXES,
    STATUS_ADMIN,
)
from shared.HLTypes import HLAccount, HLException, HLResumeData, HLUser
from tests.conftest import FakeServer, make_account, make_user
from tests.irc_harness import irc_server  # noqa: F401  (fixture)


def _pack_dir(*parts):
    body = struct.pack("!HB", len(parts), 0)
    for part in parts:
        raw = part.encode("mac-roman") if isinstance(part, str) else part
        body += struct.pack("!HB", len(raw), 0) + raw
    # parseDir expects trailing byte on last entry via pos += size + 1; match classic layout
    # Layout in parseDir: count(2) + pad(1), then per part: size(2) + bytes(size) + pad(1)
    out = bytearray(struct.pack("!H", len(parts)) + b"\x00")
    for part in parts:
        raw = part.encode("mac-roman") if isinstance(part, str) else part
        out += struct.pack("!H", len(raw)) + raw + b"\x00"
    return bytes(out)


class TestCommandExecutionSecurity:
    def test_shell_exec_blocks_injection_and_traversal(self, tmp_path, monkeypatch):
        import shared.HLUtils as HLUtils
        from shared.HLUtils import shell_exec

        monkeypatch.chdir(tmp_path)
        exec_dir = tmp_path / "support" / "exec"
        exec_dir.mkdir(parents=True)
        monkeypatch.setattr(HLUtils, "EXEC_DIR", str(exec_dir))
        marker = tmp_path / "pwned"
        script = exec_dir / "echo"
        script.write_text("#!/bin/sh\necho ok\n")
        script.chmod(0o755)

        user = make_user(uid=1, account=make_account(login="bob", name="Bob"))
        assert shell_exec(user, f"echo; touch {marker}", "") is None
        assert shell_exec(user, "../echo", "") is None
        assert shell_exec(user, "echo", f"$(touch {marker})") == "ok\n"
        assert not marker.exists()
        assert "_LOGIN" not in os.environ

    def test_dispatch_command_rejects_dotted_module_imports(self, fake_server):
        from server.handlers.ChatHandler import dispatchCommand

        user = make_user(uid=1, account=make_account(login="bob"))
        assert dispatchCommand(fake_server, user, "/os.system", 0) is False
        assert dispatchCommand(fake_server, user, "/../evil", 0) is False


class TestFileHandlerSecurity:
    def _handler(self):
        from server.handlers.FileHandler import FileHandler

        return FileHandler()

    def _file_server(self, tmp_path):
        class ServerWithFiles(FakeServer):
            def __init__(self):
                super().__init__()
                self.xfers = []

                class _FS:
                    def __init__(self, outer):
                        self.outer = outer

                    def addDownload(self, uid, path, offset):
                        from shared.HLTransfer import HLDownload

                        dl = HLDownload(99, path, uid, offset)
                        self.outer.xfers.append(dl)
                        return dl

                    def addUpload(self, uid, path):
                        from shared.HLTransfer import HLUpload

                        ul = HLUpload(100, path, uid)
                        self.outer.xfers.append(ul)
                        return ul

                self.fileserver = _FS(self)

        return ServerWithFiles()

    def test_blocks_traversal_separators_nulls_and_symlinks(self, tmp_path):
        root = tmp_path / "files"
        root.mkdir()
        outside = tmp_path / "secret.txt"
        outside.write_text("top-secret")
        (root / "escape").symlink_to(outside)

        user = make_user(
            uid=1,
            account=make_account(
                login="alice",
                privs=PRIV_DOWNLOAD_FILES | PRIV_DELETE_FILES | PRIV_DELETE_FOLDERS | PRIV_CREATE_FOLDERS,
            ),
        )
        user.account.fileRoot = str(root)
        srv = self._file_server(tmp_path)
        h = self._handler()

        for bad_name in ("../secret.txt", "a/b", "a\\b", "a\x00b", "..", "."):
            pkt = HLPacket(HTLC_HDR_FILE_GET, seq=1)
            pkt.addString(DATA_FILENAME, bad_name)
            with pytest.raises(HLException):
                h.handleFileDownload(srv, user, pkt)

        pkt_dir_trav = HLPacket(HTLC_HDR_FILE_LIST, seq=2)
        pkt_dir_trav.addBinary(DATA_DIR, _pack_dir("..", "files"))
        with pytest.raises(HLException):
            h.handleFileList(srv, user, pkt_dir_trav)

        pkt_symlink = HLPacket(HTLC_HDR_FILE_GET, seq=3)
        pkt_symlink.addString(DATA_FILENAME, "escape")
        with pytest.raises(HLException):
            h.handleFileDownload(srv, user, pkt_symlink)

        pkt_root_del = HLPacket(HTLC_HDR_FILE_DELETE, seq=4)
        pkt_root_del.addString(DATA_FILENAME, "")
        with pytest.raises(HLException):
            h.handleFileDelete(srv, user, pkt_root_del)
        assert root.is_dir()

    def test_dropbox_enforced_on_download_and_getinfo(self, tmp_path):
        root = tmp_path / "files"
        alice_box = root / "Drop Box" / "alice"
        alice_box.mkdir(parents=True)
        # Filename includes "bob" to ensure folder ownership is checked, not just basename.
        (alice_box / "bob_report.txt").write_text("alice-only")

        bob = make_user(
            uid=2,
            account=make_account(login="bob", privs=PRIV_DOWNLOAD_FILES | PRIV_VIEW_DROPBOXES),
        )
        bob.account.fileRoot = str(root)
        srv = self._file_server(tmp_path)
        h = self._handler()

        pkt_dl = HLPacket(HTLC_HDR_FILE_GET, seq=1)
        pkt_dl.addBinary(DATA_DIR, _pack_dir("Drop Box", "alice"))
        pkt_dl.addString(DATA_FILENAME, "bob_report.txt")
        with pytest.raises(HLException):
            h.handleFileDownload(srv, bob, pkt_dl)

        pkt_info = HLPacket(HTLC_HDR_FILE_GETINFO, seq=2)
        pkt_info.addBinary(DATA_DIR, _pack_dir("Drop Box", "alice"))
        pkt_info.addString(DATA_FILENAME, "bob_report.txt")
        with pytest.raises(HLException):
            h.handleFileGetInfo(srv, bob, pkt_info)

    def test_upload_requires_upload_directory_not_filename(self, tmp_path):
        root = tmp_path / "files"
        root.mkdir()
        user = make_user(uid=1, account=make_account(login="bob", privs=PRIV_UPLOAD_FILES))
        user.account.fileRoot = str(root)
        srv = self._file_server(tmp_path)
        h = self._handler()

        pkt = HLPacket(HTLC_HDR_FILE_PUT, seq=1)
        pkt.addString(DATA_FILENAME, "upload_bypass.txt")
        pkt.addInt32(DATA_XFERSIZE, 10)
        with pytest.raises(HLException, match="upload directory"):
            h.handleFileUpload(srv, user, pkt)

    def test_folder_privs_checked_on_delete_move_rename(self, tmp_path):
        root = tmp_path / "files"
        folder = root / "sub"
        dest = root / "dest"
        folder.mkdir(parents=True)
        dest.mkdir()
        user = make_user(
            uid=1,
            account=make_account(login="bob", privs=PRIV_DELETE_FILES | PRIV_MOVE_FILES | PRIV_RENAME_FILES),
        )
        user.account.fileRoot = str(root)
        srv = self._file_server(tmp_path)
        h = self._handler()

        del_pkt = HLPacket(HTLC_HDR_FILE_DELETE, seq=1)
        del_pkt.addString(DATA_FILENAME, "sub")
        with pytest.raises(HLException, match="delete folders"):
            h.handleFileDelete(srv, user, del_pkt)

        move_pkt = HLPacket(HTLC_HDR_FILE_MOVE, seq=2)
        move_pkt.addBinary(DATA_NEWDIR, _pack_dir("dest"))
        move_pkt.addString(DATA_FILENAME, "sub")
        with pytest.raises(HLException, match="move folders"):
            h.handleFileMove(srv, user, move_pkt)

        ren_pkt = HLPacket(HTLC_HDR_FILE_SETINFO, seq=3)
        ren_pkt.addString(DATA_FILENAME, "sub")
        ren_pkt.addString(DATA_NEWFILE, "sub2")
        with pytest.raises(HLException, match="rename folders"):
            h.handleFileSetInfo(srv, user, ren_pkt)

    def test_download_rejects_invalid_resume_offset(self, tmp_path):
        root = tmp_path / "files"
        root.mkdir()
        (root / "tiny.bin").write_bytes(b"1234")
        user = make_user(uid=1, account=make_account(login="bob", privs=PRIV_DOWNLOAD_FILES))
        user.account.fileRoot = str(root)
        srv = self._file_server(tmp_path)
        h = self._handler()

        resume = HLResumeData()
        resume.setForkOffset(int.from_bytes(b"DATA", "big"), 9999)
        pkt = HLPacket(HTLC_HDR_FILE_GET, seq=1)
        pkt.addString(DATA_FILENAME, "tiny.bin")
        pkt.addBinary(DATA_RESUME, resume.flatten())
        with pytest.raises(HLException, match="resume offset"):
            h.handleFileDownload(srv, user, pkt)


class TestAuthorizationAndLinkingSecurity:
    def test_server_linker_does_not_listen_when_disabled(self, monkeypatch):
        import server.HLServerLinkage as linkage

        listened = []
        monkeypatch.setattr(linkage, "ENABLE_SERVER_LINKING", False)
        monkeypatch.setattr(linkage.reactor, "listenTCP", lambda *a, **kw: listened.append(a))
        linkage.HLServerLinker(FakeServer())
        assert listened == []

    def test_0wn_and_news_require_privileges_and_color_strips_admin(self, fake_server):
        from server.handlers.commands import color as color_cmd
        from server.handlers.commands import news as news_cmd

        own_cmd = __import__("server.handlers.commands.0wn", fromlist=["handle"])
        guest = make_user(uid=1, account=make_account(login="guest", privs=0))
        target = make_user(uid=2, account=make_account(login="victim", privs=0))
        fake_server.getUser = lambda uid: target if uid == 2 else None
        fake_server.dispatchPacket = lambda *a: None

        with pytest.raises(HLException):
            own_cmd.handle(fake_server, guest, "2 name pwned", 0)
        with pytest.raises(HLException):
            news_cmd.handle(fake_server, guest, "10", 0)

        color_cmd.handle(fake_server, guest, str(STATUS_ADMIN | 4), 0)
        assert not (guest.status & STATUS_ADMIN)
        assert guest.status == 4
        color_cmd.handle(fake_server, guest, "not-an-int", 0)

    def test_find_hides_dotfiles_and_dropboxes(self, tmp_path, fake_server):
        from server.handlers.commands import find as find_cmd

        root = tmp_path / "files"
        (root / ".hidden_dir").mkdir(parents=True)
        (root / ".hidden_dir" / "secret").write_text("x")
        (root / ".secret_file").write_text("x")
        (root / "Drop Box" / "alice").mkdir(parents=True)
        (root / "Drop Box" / "alice" / "secret_note").write_text("x")
        (root / "public_note").write_text("x")

        guest = make_user(uid=1, account=make_account(login="guest", privs=PRIV_READ_CHAT | PRIV_DOWNLOAD_FILES))
        guest.account.fileRoot = str(root)
        find_cmd.handle(fake_server, guest, "secret", 0)
        msg = fake_server.sent[-1][1].getString(DATA_STRING)
        assert "(none)" in msg

    def test_private_chat_requires_membership(self, irc_server):
        from server.handlers.ChatHandler import ChatHandler

        h = ChatHandler()
        chat = irc_server.server.createChat()
        intruder = make_user(uid=99, account=make_account(login="intruder", privs=PRIV_SEND_CHAT))

        pkt_chat = HLPacket(HTLC_HDR_CHAT, seq=1)
        pkt_chat.addInt32(DATA_CHATID, chat.id)
        pkt_chat.addString(DATA_STRING, "hi")
        with pytest.raises(HLException, match="not in this chat"):
            h.handleChat(irc_server.server, intruder, pkt_chat)

        pkt_subj = HLPacket(HTLC_HDR_CHAT_SUBJECT, seq=2)
        pkt_subj.addInt32(DATA_CHATID, chat.id)
        pkt_subj.addString(DATA_SUBJECT, "pwned")
        with pytest.raises(HLException, match="not in this chat"):
            h.handleChatSubject(irc_server.server, intruder, pkt_subj)

    def test_kick_and_userinfo_reject_unauthenticated_connections(self, irc_server):
        from server.handlers.UserHandler import UserHandler

        lurker = irc_server.hotline_client()
        admin = make_user(uid=99, account=make_account(login="admin", privs=PRIV_KICK_USERS | PRIV_USER_INFO))
        h = UserHandler()

        kick_pkt = HLPacket(HTLC_HDR_KICK, seq=1)
        kick_pkt.addInt32(DATA_UID, lurker.uid)
        kick_pkt.addInt32(DATA_BAN, 0)
        with pytest.raises(HLException, match="Invalid user"):
            h.handleUserKick(irc_server.server, admin, kick_pkt)

        info_pkt = HLPacket(HTLC_HDR_USER_INFO, seq=2)
        info_pkt.addInt32(DATA_UID, lurker.uid)
        with pytest.raises(HLException, match="Invalid user"):
            h.handleUserInfo(irc_server.server, admin, info_pkt)


class TestDatabaseAndCredentialSecurity:
    def test_getDatabase_rejects_code_injection(self):
        from server.HLDatabase import getDatabase

        assert getDatabase("__import__('os').system('id')") is None
        assert getDatabase("Text;1") is None

    def test_failed_login_does_not_log_md5_hashes(self, irc_server, caplog):
        hl = irc_server.hotline_client()
        secret_hash = md5(b"s3cret").hexdigest()
        wrong_hash = md5(b"wrong").hexdigest()
        with caplog.at_level(logging.INFO, logger="phxd"):
            hl.login("tester", "wrong", "hl")
        assert secret_hash not in caplog.text
        assert wrong_hash not in caplog.text

    def test_account_read_does_not_leak_password_hash(self, fake_server, admin_user):
        from server.handlers.AcctHandler import AcctHandler

        secret_hash = md5(b"supersecret").hexdigest()
        fake_server.database.saveAccount(make_account(login="alice", password=secret_hash))
        pkt = HLPacket(HTLC_HDR_ACCOUNT_READ, seq=1)
        pkt.addString(DATA_LOGIN, HLEncode("alice"))
        AcctHandler().handleAccountRead(fake_server, admin_user, pkt)
        _, reply = fake_server.sent[0]
        assert reply.getBinary(DATA_PASSWORD) == b"\x00"

    def test_text_database_and_acct_handler_reject_tab_newline_and_rename_collision(self, tmp_path, fake_server, admin_user):
        from server.database.TextDatabase import TextDatabase
        from server.handlers.AcctHandler import AcctHandler

        db = TextDatabase()
        db.accountsFile = str(tmp_path / "accounts.txt")
        bad = HLAccount(login="evil\t1")
        bad.password, bad.name, bad.privs, bad.fileRoot = "x", "Evil", 0, ""
        assert db.saveAccount(bad) is False

        pkt = HLPacket(HTLC_HDR_ACCOUNT_CREATE, seq=1)
        pkt.addString(DATA_LOGIN, HLEncode("bob\tadmin"))
        pkt.addString(DATA_PASSWORD, HLEncode("pw"))
        pkt.addString(DATA_NICK, "Bob")
        with pytest.raises(HLException):
            AcctHandler().handleAccountCreate(fake_server, admin_user, pkt)

        fake_server.database.saveAccount(make_account(login="alice", password="x"))
        fake_server.database.saveAccount(make_account(login="bob", password="y"))
        from tests.test_accthandler import _build_account_record

        ren_pkt = HLPacket(HTLC_HDR_ACCOUNT_UPDATE, seq=2)
        ren_pkt.addBinary(DATA_STRING, _build_account_record(login="alice", new_login="bob", name="Alice"))
        with pytest.raises(HLException, match="already exists"):
            AcctHandler().handleAccountUpdate(fake_server, admin_user, ren_pkt)
        assert fake_server.database.loadAccount("alice") is not None


class TestIRCFramingAndTransferDoSSecurity:
    def test_irc_crlf_injection_stripped(self, irc_server):
        watcher = irc_server.irc_client()
        watcher.register("watcher")
        watcher.send("PRIVMSG loginserv guest")
        watcher.take()

        pkt_msg = HLPacket(HTLS_HDR_MSG, isIRC=1)
        pkt_msg.server = irc_server.server
        pkt_msg.addNumber(DATA_UID, watcher.uid)
        pkt_msg.addString(DATA_STRING, "hello\r\nJOIN :#evil")
        flat_msg = pkt_msg.flatten(watcher.user).decode("mac-roman")
        assert flat_msg.count("\r\n") == 1

        pkt_bc = HLPacket(HTLS_HDR_BROADCAST, isIRC=1)
        pkt_bc.server = irc_server.server
        pkt_bc.addString(DATA_STRING, "alert\r\nPRIVMSG #public :spoofed")
        flat_bc = pkt_bc.flatten(watcher.user).decode("mac-roman")
        assert flat_bc.count("\r\n") == 1

        pkt_chat = HLPacket(HTLS_HDR_CHAT, isIRC=1)
        pkt_chat.server = irc_server.server
        pkt_chat.addNumber(DATA_UID, 999)
        pkt_chat.addString(DATA_STRING, " x: hi\nQUIT :bye")
        flat_chat = pkt_chat.flatten(watcher.user).decode("mac-roman")
        assert flat_chat.count("\r\n") == 1

        watcher.conn.ircNotice("line1\r\nQUIT :x")
        lines = watcher.take()
        assert len(lines) == 1
        assert "QUIT :x" in lines[0]

    def test_transfer_ids_random_and_single_claim(self, irc_server, tmp_path):
        from tests.irc_harness import FakeAddress, FakeTransport

        f = tmp_path / "files" / "dl.bin"
        f.write_bytes(b"hello world")
        fs = irc_server.server.fileserver
        owner = irc_server.hotline_client()
        owner.login("guest", "", "owner")
        ids = [fs.addDownload(owner.uid, str(f), 0).id for _ in range(3)]
        assert ids != list(range(1, 11))

        xfid = ids[0]
        c1 = fs.buildProtocol(FakeAddress())
        t1 = FakeTransport()
        t1.registerProducer = lambda *a: None
        c1.makeConnection(t1)
        c1.dataReceived(b"HTXF" + struct.pack("!3L", xfid, 0, 0))
        assert not t1.closed

        c2 = fs.buildProtocol(FakeAddress())
        t2 = FakeTransport()
        c2.makeConnection(t2)
        c2.dataReceived(b"HTXF" + struct.pack("!3L", xfid, 0, 0))
        assert t2.closed
        assert fs.findTransfer(xfid) is not None

    def test_buffer_and_packet_size_limits(self, irc_server):
        from shared.HLProtocol import MAX_PACKET_SIZE

        c = irc_server.irc_client()
        c.send_raw(b"A" * 9000)
        assert c.closed

        # An oversized packet header closes the connection.
        hl = irc_server.hotline_client()
        hl.conn.dataReceived(struct.pack("!5L", HTLC_HDR_LOGIN, 1, 0, MAX_PACKET_SIZE + 1, 0))
        assert hl.closed

        # count=1 but body says size=2 (no room for object header)
        bad_obj_pkt = struct.pack("!5LH", HTLC_HDR_LOGIN, 1, 0, 2, 2, 1)
        with pytest.raises(struct.error):
            HLPacket().parse(bad_obj_pkt)

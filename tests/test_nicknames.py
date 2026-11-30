"""Nicknames can't impersonate: account names are reserved, and no two online
users share a nickname.

- Compared by nickKey: case, spaces, punctuation, accents and Mac Roman
  lookalikes are ignored ("Cät Kı11er" is "CatKiller").
- A nickname may not be another account's login or name, online or not.
- A nickname may not be another online user's nickname.
- A user may always use their own account's login or name, in any number of
  sessions.
- Logging in is never refused for this: the nickname is replaced (the
  account's own name for another account's name, a numbered one if taken).
- Changing to such a nickname is refused, and the nickname stays as it was.
- Moderators (who may disconnect users) are exempt, and /0wn can give any name.
"""
from __future__ import annotations

import struct

import pytest

from shared.HLProtocol import (
    DATA_ERROR,
    DATA_ICON,
    DATA_NICK,
    DATA_STRING,
    HLPacket,
    HTLC_HDR_AGREED,
    HTLC_HDR_CHAT,
    HTLC_HDR_USER_CHANGE,
    HTLS_HDR_TASK,
    MAX_NICK_LEN,
    PRIV_KICK_USERS,
    PRIV_READ_CHAT,
    PRIV_SEND_CHAT,
    PRIV_USE_ANY_NAME,
    nickKey,
)
from tests.conftest import make_account
from tests.irc_harness import irc_server, md5hex  # noqa: F401  (fixture)

CHATTER = PRIV_USE_ANY_NAME | PRIV_SEND_CHAT | PRIV_READ_CHAT


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def server(irc_server):
    """The harness server with a "catkiller" account ("Cat'Killer"), offline,
    and a "discord" account ("Discord") that can't choose its nickname."""
    add_account(irc_server, "catkiller", "Cat'Killer", "pw")
    add_account(irc_server, "discord", "Discord", "pw", privs=PRIV_SEND_CHAT | PRIV_READ_CHAT)
    return irc_server


def add_account(srv, login, name, password="", privs=CHATTER):
    srv.database.saveAccount(make_account(login=login, name=name, password=md5hex(password), privs=privs))


def hotline(srv, login="guest", password="", nick="eve"):
    client = srv.hotline_client()
    client.login(login, password, nick)
    assert client.user.isLoggedIn()
    client._read = len(client.transport.data)
    return client


def irc(srv, nick, login="guest", password=""):
    client = srv.irc_client()
    client.register(nick)
    client.send(f"PRIVMSG loginserv {login} {password}".rstrip())
    assert client.user.isLoggedIn()
    return client


def change_nick(client, nick):
    client.send_packet(HTLC_HDR_USER_CHANGE, [(DATA_NICK, nick)])


def errors(client):
    """The error texts of the replies received since the last call."""
    data = client.transport.data[client._read:]
    client._read = len(client.transport.data)
    out, pos = [], 0
    while pos + 20 <= len(data):
        packet = HLPacket()
        size = packet.parse(data[pos:])
        if size <= 0:
            break
        if packet.type == HTLS_HDR_TASK and packet.flags == 1:
            out.append(packet.getString(DATA_ERROR, ""))
        pos += size
    return out


def nicks(srv):
    return sorted(u.nick for u in srv.server.getOrderedUserlist())


# ---------------------------------------------------------------------------
# Comparison: nickKey
# ---------------------------------------------------------------------------


class TestNickKey:
    @pytest.mark.parametrize("variant", [
        "catkiller", "CatKiller", "CATKILLER", "Cat'Killer", "Cat Killer", "cat_killer",
        "Cat-Killer", "  Cat  Killer  ", "Cat.Killer!", "C a t K i l l e r",
    ])
    def test_case_spaces_and_punctuation_are_ignored(self, variant):
        assert nickKey(variant) == nickKey("CatKiller")

    @pytest.mark.parametrize("variant", [
        "Cät Killer", "Càt Kíllér", "ÇatKillër", "Cât Kîllèr", "CÃt KÏller", "Cåt Killer",
    ])
    def test_accents_are_ignored(self, variant):
        assert nickKey(variant) == nickKey("CatKiller")

    @pytest.mark.parametrize("variant", [
        "CatKi11er",   # digit one for l
        "CatKiIler",   # capital i for l
        "CatKlller",   # l for i
        "CATKILLER",   # all capitals (capital I is i, not l)
        "CatKi|ler",   # bar for l
        "CatKı11er",   # dotless i
        "Cät Kı11er",  # all of it
    ])
    def test_lookalikes_are_ignored(self, variant):
        assert nickKey(variant) == nickKey("CatKiller")

    @pytest.mark.parametrize("nick, plain", [
        ("B0b", "bob"), ("Bøb", "bob"), ("BØB", "bob"), ("ﬁsh", "fish"), ("ﬂow", "flow"),
        ("Æthel", "aethel"), ("Œuvre", "oeuvre"), ("Straße", "strasse"), ("µ", "u"),
        ("ƒred", "fred"), ("ªbc", "abc"), ("ºk", "ok"), ("¡x", "ix"),
    ])
    def test_mac_roman_lookalikes(self, nick, plain):
        assert nickKey(nick) == nickKey(plain)

    def test_the_price_of_merging_i_and_l(self):
        # Documented trade-off: these genuinely different names count as one.
        assert nickKey("Bill") == nickKey("Bili")

    @pytest.mark.parametrize("a, b", [
        ("Bob", "Rob"), ("Alice", "Alicia"), ("CatKiller", "CatKillers"), ("Eve", "Eve2"),
        ("Tom", "Tim"), ("Ann", "Anna"),
    ])
    def test_different_names_stay_different(self, a, b):
        assert nickKey(a) != nickKey(b)

    def test_names_without_letters_or_digits_are_compared_as_they_are(self):
        assert nickKey("!!!") == nickKey("!!!")
        assert nickKey("!!!") != nickKey("???")
        assert nickKey("***") == "***"

    def test_control_characters_are_ignored(self):
        assert nickKey("Cat\x00Kil\rler\n") == nickKey("CatKiller")

    def test_bytes_are_mac_roman(self):
        # 0x8A is "ä" in Mac Roman.
        assert nickKey(b"C\x8at") == nickKey("cat")

    def test_every_mac_roman_character_is_handled(self):
        for byte in range(256):
            key = nickKey(bytes([byte]) + b"x")
            assert isinstance(key, str) and key

    def test_utf8_from_irc_is_not_a_lookalike(self):
        # Everything is read as Mac Roman, so a Cyrillic "a" sent as UTF-8
        # arrives as two other characters, not as an "a".
        cyrillic = "Cаt".encode("utf-8").decode("mac-roman")
        assert nickKey(cyrillic) != nickKey("Cat")


# ---------------------------------------------------------------------------
# Hotline: logging in
# ---------------------------------------------------------------------------


class TestHotlineLogin:
    @pytest.mark.parametrize("nick", [
        "Cat'Killer", "catkiller", "CATKILLER", "Cat Killer", "Cät Kı11er", "cat_killer",
    ])
    def test_another_accounts_name_is_replaced_by_your_own(self, server, nick):
        # catkiller isn't online: the name is still theirs.
        assert hotline(server, nick=nick).user.nick == "Guest Account"

    def test_another_accounts_login_is_reserved_too(self, server):
        add_account(server, "zorro", "Diego", "pw")
        assert hotline(server, nick="Zorro").user.nick == "Guest Account"
        assert hotline(server, nick="Diego").user.nick == "Guest Account"

    @pytest.mark.parametrize("nick", ["Cat'Killer", "catkiller", "CATKILLER", "Cat Killer"])
    def test_the_owner_may_use_their_account_name(self, server, nick):
        assert hotline(server, "catkiller", "pw", nick).user.nick == nick

    def test_the_owner_may_use_it_in_several_sessions(self, server):
        first = hotline(server, "catkiller", "pw", "Cat'Killer")
        second = hotline(server, "catkiller", "pw", "Cat'Killer")
        assert first.user.nick == second.user.nick == "Cat'Killer"

    def test_a_nickname_in_use_gets_a_number(self, server):
        assert hotline(server, nick="unnamed").user.nick == "unnamed"
        assert hotline(server, nick="unnamed").user.nick == "unnamed 2"
        assert hotline(server, nick="Unnamed").user.nick == "Unnamed 3"

    def test_the_number_skips_nicknames_in_use(self, server):
        hotline(server, nick="eve")
        hotline(server, nick="eve 2")
        assert hotline(server, nick="EVE").user.nick == "EVE 3"

    def test_numbered_nicknames_stay_within_the_length_limit(self, server):
        long = "x" * MAX_NICK_LEN
        hotline(server, nick=long)
        renamed = hotline(server, nick=long).user.nick
        assert len(renamed) <= MAX_NICK_LEN and renamed.endswith(" 2")
        assert nickKey(renamed) != nickKey(long)

    def test_the_guest_accounts_own_name_can_be_shared(self, server):
        # Guests all may use the guest account's name.
        assert hotline(server, nick="Guest Account").user.nick == "Guest Account"
        assert hotline(server, nick="Guest Account").user.nick == "Guest Account"

    def test_an_account_that_cant_choose_gets_its_own_name(self, server):
        # discord has no "Use Any Name": always "Discord", whatever it asks for.
        assert hotline(server, "discord", "pw", "Cat'Killer").user.nick == "Discord"
        assert hotline(server, "discord", "pw", "anything").user.nick == "Discord"

    def test_agreeing_with_the_original_nickname_keeps_the_new_one(self, server):
        # Clients repeat the nickname they asked for when they agree: no
        # error, and the nickname they were given stays.
        client = hotline(server, nick="CatKiller")
        client.send_packet(HTLC_HDR_AGREED, [(DATA_NICK, "CatKiller")])
        assert errors(client) == []
        assert client.user.nick == "Guest Account"

    def test_a_free_nickname_is_kept(self, server):
        assert hotline(server, nick="Zed").user.nick == "Zed"

    def test_logging_in_is_never_refused_for_a_nickname(self, server):
        for nick in ["Cat'Killer", "Tester", "Discord", "unnamed", "unnamed"]:
            client = hotline(server, nick=nick)
            assert not client.closed

    def test_everyone_online_has_a_different_nickname(self, server):
        for nick in ["eve", "Eve", "EVE", "e v e", "Ève", "eve"]:
            hotline(server, nick=nick)
        keys = [nickKey(n) for n in nicks(server)]
        assert len(keys) == len(set(keys))


# ---------------------------------------------------------------------------
# Hotline: changing nickname
# ---------------------------------------------------------------------------


class TestHotlineChange:
    @pytest.mark.parametrize("nick", ["Cat'Killer", "catkiller", "Cät Kı11er", "Tester", "Discord"])
    def test_another_accounts_name_is_refused(self, server, nick):
        client = hotline(server, nick="eve")
        change_nick(client, nick)
        assert errors(client) == ["That nickname belongs to another account."]
        assert client.user.nick == "eve"

    @pytest.mark.parametrize("nick", ["zed", "ZED", "Z e d", "Zèd"])
    def test_another_online_users_nickname_is_refused(self, server, nick):
        hotline(server, nick="Zed")
        client = hotline(server, nick="eve")
        change_nick(client, nick)
        assert errors(client) == ["That nickname is already in use."]
        assert client.user.nick == "eve"

    def test_other_privileges_dont_matter(self, server):
        # Every privilege but "Disconnect Users" (moderators): held to it too.
        add_account(server, "power", "Power User", "pw", privs=0xFFFFFFFFFFFFFFFF & ~PRIV_KICK_USERS)
        client = hotline(server, "power", "pw", "Po")
        change_nick(client, "CatKiller")
        assert errors(client) == ["That nickname belongs to another account."]
        assert client.user.nick == "Po"

    def test_a_refused_change_isnt_announced(self, server):
        watcher = hotline(server, nick="watcher")
        client = hotline(server, nick="eve")
        before = len(watcher.transport.data)
        change_nick(client, "CatKiller")
        assert watcher.transport.data[before:] == b""

    def test_a_free_nickname_is_allowed(self, server):
        client = hotline(server, nick="eve")
        change_nick(client, "Zed")
        assert errors(client) == []
        assert client.user.nick == "Zed"

    def test_changing_the_case_of_your_own_nickname_is_allowed(self, server):
        client = hotline(server, nick="eve")
        change_nick(client, "EVE")
        assert errors(client) == []
        assert client.user.nick == "EVE"

    def test_the_owner_may_change_to_their_account_name(self, server):
        hotline(server, "catkiller", "pw", "Cat'Killer")   # another session already has it
        client = hotline(server, "catkiller", "pw", "away")
        change_nick(client, "CATKILLER")
        assert errors(client) == []
        assert client.user.nick == "CATKILLER"

    def test_other_changes_are_allowed_when_the_nickname_stays(self, server):
        # Zed was online before an account named Zed existed: their icon can
        # still change, and the nickname is left alone.
        client = hotline(server, nick="Zed")
        add_account(server, "zed", "Zed", "pw")
        client.send_packet(HTLC_HDR_USER_CHANGE, [(DATA_NICK, "Zed"), (DATA_ICON, struct.pack("!H", 200))])
        assert errors(client) == []
        assert client.user.icon == 200 and client.user.nick == "Zed"

    def test_a_nickname_is_free_again_when_its_user_leaves(self, server):
        zed = hotline(server, nick="Zed")
        client = hotline(server, nick="eve")
        zed.conn.connectionLost(None)
        change_nick(client, "Zed")
        assert errors(client) == []
        assert client.user.nick == "Zed"

    def test_a_new_accounts_name_is_reserved_from_then_on(self, server):
        client = hotline(server, nick="eve")
        add_account(server, "yuki", "Yuki", "pw")
        change_nick(client, "yuki")
        assert errors(client) == ["That nickname belongs to another account."]


# ---------------------------------------------------------------------------
# IRC
# ---------------------------------------------------------------------------


class TestIRC:
    def test_registering_with_another_accounts_name_renames_you(self, server):
        client = server.irc_client()
        client.register("CatKiller")
        client.send("PRIVMSG loginserv guest")
        lines = client.take()
        assert client.user.nick == "Guest_Account"
        # Told before the JOIN, so the client knows its new nickname.
        nick_line = next(i for i, l in enumerate(lines) if " NICK :Guest_Account" in l)
        join_line = next(i for i, l in enumerate(lines) if " JOIN :#public" in l)
        assert lines[nick_line].startswith(":CatKiller!") and nick_line < join_line

    def test_registering_with_a_nickname_in_use_gives_a_number(self, server):
        irc(server, "eve")
        second = server.irc_client()
        second.register("eve")
        second.send("PRIVMSG loginserv guest")
        assert second.user.nick == "eve2"
        assert any(l.startswith(":eve!") and l.endswith("NICK :eve2") for l in second.take())

    def test_a_free_nickname_is_not_renamed(self, server):
        client = server.irc_client()
        client.register("zed")
        client.send("PRIVMSG loginserv guest")
        assert client.user.nick == "zed"
        assert not any(" NICK :" in l for l in client.take())

    @pytest.mark.parametrize("nick", ["CatKiller", "Tester", "Discord"])
    def test_nick_to_another_accounts_name_is_refused(self, server, nick):
        client = irc(server, "eve")
        client.take()
        client.send(f"NICK {nick}")
        lines = client.take()
        assert any(" 433 eve " in l and "belongs to another account" in l for l in lines)
        assert client.user.nick == "eve"

    def test_nick_to_an_online_users_nickname_is_refused(self, server):
        hotline(server, nick="Zed")
        client = irc(server, "eve")
        client.take()
        client.send("NICK zed")
        assert any(" 433 eve zed " in l for l in client.take())
        assert client.user.nick == "eve"

    def test_a_refused_nick_isnt_announced(self, server):
        watcher = irc(server, "watcher")
        client = irc(server, "eve")
        watcher.take()
        client.send("NICK CatKiller")
        assert not any("NICK" in l for l in watcher.take())

    def test_nick_to_a_free_nickname_works(self, server):
        client = irc(server, "eve")
        client.take()
        client.send("NICK zed")
        assert client.user.nick == "zed"
        assert any(l.endswith("NICK :zed") for l in client.take())

    def test_the_owner_may_use_their_account_name_over_irc(self, server):
        client = irc(server, "catkiller", "catkiller", "pw")
        assert client.user.nick == "catkiller"

    def test_others_see_a_renamed_irc_user_join_and_leave_under_one_name(self, server):
        # Renamed to "Guest Account" at login: other IRC clients must see the
        # PART under the name they saw JOIN, or they list a ghost forever.
        watcher = irc(server, "watcher")
        watcher.take()
        client = server.irc_client()
        client.register("CatKiller")
        client.send("PRIVMSG loginserv guest")
        joined = [l.split("!", 1)[0][1:] for l in watcher.take() if " JOIN " in l]
        client.conn.connectionLost(None)
        parted = [l.split("!", 1)[0][1:] for l in watcher.take() if " PART " in l]
        assert joined and joined == parted

    def test_a_hotline_name_with_spaces_joins_and_leaves_under_one_name(self, server):
        watcher = irc(server, "watcher")
        watcher.take()
        client = hotline(server, nick="HL Test")
        joined = [l.split("!", 1)[0][1:] for l in watcher.take() if " JOIN " in l]
        client.conn.connectionLost(None)
        parted = [l.split("!", 1)[0][1:] for l in watcher.take() if " PART " in l]
        assert joined and joined == parted

    def test_your_own_entry_in_the_names_list_is_your_nickname(self, server):
        # Listed as "<uid>_<nick>", a client shows itself twice, the copy
        # never updated or removed.
        client = server.irc_client()
        client.register("blah")
        client.send("PRIVMSG loginserv guest")
        names = next(l for l in client.take() if " 353 " in l).split(" :", 1)[1].split()
        assert "blah" in names
        assert f"{client.uid}_blah" not in names

    def test_hotline_and_irc_share_the_same_nicknames(self, server):
        irc(server, "eve")
        assert hotline(server, nick="Eve").user.nick == "Eve 2"
        hotline(server, nick="Zed")
        client = server.irc_client()
        client.register("zed")
        client.send("PRIVMSG loginserv guest")
        assert client.user.nick == "zed2"


# ---------------------------------------------------------------------------
# Moderators and /0wn
# ---------------------------------------------------------------------------


class TestModerators:
    @pytest.fixture
    def moderator(self, server):
        add_account(server, "mod", "Moderator", "pw", privs=CHATTER | PRIV_KICK_USERS)
        return hotline(server, "mod", "pw", "Mo")

    def own(self, moderator, target, name):
        before = len(moderator.transport.data)
        moderator.send_packet(HTLC_HDR_CHAT, [(DATA_STRING, f"/0wn {target.uid} name {name}")])
        return moderator.transport.data[before:]

    def test_a_moderator_may_take_any_nickname(self, server, moderator):
        hotline(server, nick="Zed")
        for nick in ["CatKiller", "Tester", "zed"]:
            change_nick(moderator, nick)
            assert errors(moderator) == []
            assert moderator.user.nick == nick

    def test_a_moderator_keeps_any_nickname_at_login(self, server):
        add_account(server, "mod", "Moderator", "pw", privs=CHATTER | PRIV_KICK_USERS)
        hotline(server, nick="Zed")
        assert hotline(server, "mod", "pw", "CatKiller").user.nick == "CatKiller"
        assert hotline(server, "mod", "pw", "Zed").user.nick == "Zed"

    def test_a_moderator_over_irc_may_take_any_nickname(self, server):
        add_account(server, "mod", "Moderator", "pw", privs=CHATTER | PRIV_KICK_USERS)
        client = irc(server, "mo", "mod", "pw")
        client.take()
        client.send("NICK CatKiller")
        assert client.user.nick == "CatKiller"

    @pytest.mark.parametrize("name", ["CatKiller", "Tester", "Discord", "Newbie"])
    def test_own_can_give_any_name(self, server, moderator, name):
        target = hotline(server, nick="eve")
        self.own(moderator, target, name)
        assert target.user.nick == name

    def test_own_can_give_an_online_users_nickname(self, server, moderator):
        hotline(server, nick="Zed")
        target = hotline(server, nick="eve")
        self.own(moderator, target, "zed")
        assert target.user.nick == "zed"

    def test_the_renamed_user_cant_then_change_to_a_reserved_name(self, server, moderator):
        # /0wn gives a name; it doesn't make the user a moderator.
        target = hotline(server, nick="eve")
        self.own(moderator, target, "Newbie")
        change_nick(target, "CatKiller")
        assert errors(target) == ["That nickname belongs to another account."]
        assert target.user.nick == "Newbie"

    def test_agreed_preserves_icon_when_login_nick_conflicted(self, server):
        hotline(server, nick="Zed")
        client = server.hotline_client()
        client.login("guest", "", "Zed")
        assert client.user.nick == "Zed 2"
        client.send_packet(HTLC_HDR_AGREED, [(DATA_NICK, "Zed"), (DATA_ICON, struct.pack("!H", 412))])
        assert client.user.nick == "Zed 2"
        assert client.user.icon == 412

    def test_free_nick_with_empty_account_name_uses_fallback(self, server):
        add_account(server, "blankname", "", "pw", privs=CHATTER)
        client = irc(server, "CatKiller", "blankname", "pw")
        assert client.user.nick == "blankname"
        hl = hotline(server, "blankname", "pw", "CatKiller")
        assert hl.user.nick == "blankname"

# tests

Pytest suite for phxd. Designed to be fast (the whole suite runs in about ten
seconds).

```
tests/
  test_hlprotocol.py    unit — pure binary protocol manipulation
  test_<handler>.py     unit — handlers driven against fake server/user objects
  irc_harness.py        a real HLServer with fake transports and a fake clock,
                        for Hotline and IRC clients (the irc_server fixture)
  test_irc.py, test_hotline_tls.py, test_tls.py, test_connections.py
                        flows through that server: IRC, TLS, keepalives
  test_security.py      security checks (remote code execution, paths,
                        authorization, DoS)
  test_hardening.py     the rest of the hardening: scripts, uploads and
                        transfers, rate and size limits, logs, passwords,
                        commands, the agreement
  test_nicknames.py     nicknames can't impersonate (reserved account names,
                        no duplicates online, lookalikes)
  test_fuzz.py, test_fuzz_admin.py
                        short fuzzing runs: random and malformed traffic,
                        then every handler with full privileges
```

Possible later layers: driving a real Hotline client (e.g. rusty-hx) against
the server, for the canonical happy paths.

## Running

```sh
# install once
pip install -r requirements-dev.txt

# whole suite
pytest

# one file, verbose
pytest -v tests/test_hlprotocol.py

# everything matching a substring
pytest -k "round_trip"

# with coverage
pytest --cov=shared --cov=server --cov-report=term-missing
```

## Philosophy

**Unit tests** for anything that's pure logic — protocol framing, encode/decode
helpers, bit manipulation. These are the cheap, plentiful tests at the bottom
of the pyramid.

**Integration tests** for handlers + the database layer + Twisted plumbing.
Fewer of these; each one should exercise a real flow end to end against
in-memory fakes.

**E2E tests** against an actual Hotline client (rusty-hx), driving a running
server. Reserved for the canonical happy paths — login, agreement, chat,
account admin — because they're expensive to author and slow to run.

## Wire-format fixtures

The most valuable tests in the suite assert against real hex captured from
a Hotline Connect 1.9.2 client running in QEMU Mac OS 9. See
`TestRealClientWireFormats` at the bottom of `test_hlprotocol.py`. When
adding a parser change, add a captured hex case there — it pins behaviour
against ground truth instead of an idealised spec.

When a packet causes the client to misbehave, copy the hex from the server
log (the `writePacket`/`dataReceived` debug lines) into a new fixture
constant before fixing the bug. That way the regression is locked in.

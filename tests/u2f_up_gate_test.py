import pytest
from unittest.mock import patch, MagicMock

from soft_fido2.ctap import CBORCommand, AuthenticatorAPI
from soft_fido2.ctap.u2fapi import U2FHandler
from soft_fido2.authenticator import Fido2Authenticator
from soft_fido2.platform.message_queues import QueueMessageType

CID    = bytes([1, 2, 3, 4])
GATHER = 'soft_fido2.ctap.cborcmd.CBORCommand.gather_user_presence'


def apdu(ins, p1, data):
    """Extended-length APDU as parsed by U2FHandler.dispatch()."""
    return bytes([0x00, ins, p1, 0x00, 0x00]) + len(data).to_bytes(2, 'big') + data


def sw(rsp):
    return bytes(rsp.response[-2:])


def auth_data(key_handle):
    return bytes(64) + bytes([len(key_handle)]) + key_handle


def dispatch(a):
    return U2FHandler.dispatch(CID, 0x83, a, CBORCommand)


@pytest.fixture(autouse=True)
def clean_cache():
    AuthenticatorAPI._open_keys.clear()
    yield
    AuthenticatorAPI._open_keys.clear()


@pytest.fixture
def fake_crypto():
    """Stub out key derivation / signing so only the gate is under test."""
    with patch('soft_fido2.ctap.u2fapi.KeyUtils'), \
         patch('soft_fido2.ctap.u2fapi.SymmetricKey'), \
         patch('soft_fido2.ctap.api.AuthenticatorAPI._get_hkdf_info', return_value=b''), \
         patch('soft_fido2.ctap.u2fapi.U2FAuthenticator') as auth:
        auth.return_value.register.return_value = b'\x05'
        auth.return_value.authenticate.return_value = b'\x01'
        auth.return_value.cib = None
        yield auth


# --- ungated paths -----------------------------------------------------------

def test_version_not_gated():
    with patch(GATHER) as g:
        rsp = dispatch(apdu(0x03, 0x00, b''))
    g.assert_not_called()
    assert sw(rsp) == b'\x90\x00'


def test_check_only_not_gated():
    kh = Fido2Authenticator.CRED_PREFIX + b'x' * 8
    with patch(GATHER) as g:
        rsp = dispatch(apdu(0x02, 0x07, auth_data(kh)))
    g.assert_not_called()
    assert sw(rsp) == b'\x69\x85'


def test_sign_with_foreign_key_handle_rejected_without_prompt():
    with patch(GATHER) as g:
        rsp = dispatch(apdu(0x02, 0x03, auth_data(b'z' * 16)))
    g.assert_not_called()
    assert sw(rsp) == b'\x6a\x80'


# --- U2F first: fire the gate -------------------------------------------------

def test_register_denied_returns_6985():
    with patch(GATHER, return_value=False) as g:
        rsp = dispatch(apdu(0x01, 0x00, bytes(64)))
    g.assert_called_once()
    assert sw(rsp) == b'\x69\x85'


def test_authenticate_denied_returns_6985():
    kh = Fido2Authenticator.CRED_PREFIX + b'x' * 8
    with patch(GATHER, return_value=False) as g:
        rsp = dispatch(apdu(0x02, 0x03, auth_data(kh)))
    g.assert_called_once()
    assert sw(rsp) == b'\x69\x85'


def test_register_approved_proceeds(fake_crypto):
    with patch(GATHER, return_value=True) as g:
        rsp = dispatch(apdu(0x01, 0x00, bytes(64)))
    g.assert_called_once()
    assert sw(rsp) == b'\x90\x00'


# --- CTAP2 first, then U2F: honour the cached decision -------------------------

@pytest.mark.parametrize('state', ['present', 'verified'])
def test_u2f_after_ctap2_uses_cached_up(state, fake_crypto):
    AuthenticatorAPI.cache_up(CID, state)             # what CTAP2 getInfo / PIN leaves behind
    with patch('soft_fido2.ctap.cborcmd.MessageQueue') as mq:
        rsp = dispatch(apdu(0x01, 0x00, bytes(64)))
    mq.notify_sysapp.put.assert_not_called()          # no prompt
    assert sw(rsp) == b'\x90\x00'


# --- U2F first, then CTAP2: cache is shared ------------------------------------

def test_u2f_populates_cache_for_ctap2(monkeypatch, fake_crypto):
    monkeypatch.setenv('SOFT_FIDO2_SKIP_UP', 'true')  # real gather_user_presence() -> cache_up()
    assert not AuthenticatorAPI.has_cached_up(CID)
    rsp = dispatch(apdu(0x01, 0x00, bytes(64)))
    assert sw(rsp) == b'\x90\x00'
    assert AuthenticatorAPI.has_cached_up(CID)        # CTAP2 _make_cred would now proceed


# --- denial is cached and honoured by every later request on the CID -----------

def test_denial_is_cached_and_not_reprompted():
    with patch('soft_fido2.ctap.cborcmd.MessageQueue') as mq, \
         patch('soft_fido2.ctap.cborcmd.KeepAliveWorker'), \
         patch('soft_fido2.platform.get_biometric_device') as bio:
        bio.return_value.is_available.return_value = False
        mq.notify_auth.qsize.return_value = 1
        mq.notify_auth.get.return_value = QueueMessageType.USER_RESPONSE_REJECT

        first = dispatch(apdu(0x01, 0x00, bytes(64)))      # prompts, user rejects
        prompts_after_first = mq.notify_sysapp.put.call_count
        second = dispatch(apdu(0x01, 0x00, bytes(64)))     # must NOT prompt again

    assert sw(first) == b'\x69\x85'
    assert sw(second) == b'\x69\x85'
    assert mq.notify_sysapp.put.call_count == prompts_after_first
    assert AuthenticatorAPI.get_user_state(CID) == 'denied'


def test_cached_denial_blocks_ctap2_on_same_cid():
    AuthenticatorAPI.cache_up(CID, 'denied')           # what a rejected U2F prompt leaves behind
    assert not AuthenticatorAPI.has_cached_up(CID)     # CTAP2 _make_cred/_get_assertion -> OPERATION_DENIED
    with patch('soft_fido2.ctap.cborcmd.MessageQueue') as mq:
        assert CBORCommand(CID, None, skip_init=True).gather_user_presence() is False
    mq.notify_sysapp.put.assert_not_called()           # answered from cache, no prompt

"""device_risk.activity(): what a visitor did that your server saw, against
the shared fake Touchque API. A card number never leaves your server."""
import pytest

from touchque_device_risk import Config, TouchqueDeviceRisk, parse_device_risk_activity
from touchque_device_risk.exceptions import TouchqueConfigException
from .fake_api import fake_api  # noqa: F401 (fixture)

RID = 'dre_' + 'a' * 22
FLAGGED = 'dre_flaggedaaaaaaaaaaaaaaa'
VISITOR = 'tqv_fakeVisitor00000001'


def _dr(fake_api):
    return TouchqueDeviceRisk(Config(api_key='tq_test_key', api_secret='test_secret', base_url=fake_api.base_url))


def test_a_declined_payment_is_counted_for_the_visitor(fake_api):
    a = _dr(fake_api).activity('payment_attempt', request_id=RID, client_ip='203.0.113.7', outcome='declined',
                               card={'bin': '424242', 'last4': '4242'})
    assert a == {'recorded': True, 'visitorId': VISITOR, 'signals': []}
    assert fake_api.last_device_risk_activity() == {'type': 'payment_attempt', 'requestId': RID, 'clientIp': '203.0.113.7',
                                                    'outcome': 'declined', 'card': {'bin': '424242', 'last4': '4242'}}


def test_a_flagged_visitors_payment_raises_abuse_card_testing(fake_api):
    a = _dr(fake_api).activity('payment_attempt', request_id=FLAGGED, outcome='declined', card={'bin': '42424242', 'last4': '0002'})
    assert a['signals'] == ['abuse_card_testing']


def test_a_probed_path_answers_its_class_and_an_address_alone_has_no_visitor(fake_api):
    a = _dr(fake_api).activity('not_found', client_ip='198.51.100.9', path='/.env')
    assert a == {'recorded': True, 'visitorId': None, 'pathClass': 'secrets', 'signals': []}


def test_only_the_card_bin_and_last4_are_sent(fake_api):
    _dr(fake_api).activity('payment_attempt', visitor_id=VISITOR, card={'bin': '424242', 'last4': '4242', 'brand': 'visa'})
    assert fake_api.last_device_risk_activity()['card'] == {'bin': '424242', 'last4': '4242'}


@pytest.mark.parametrize('card', [
    {'bin': '4242424242424242', 'last4': '4242'},
    {'bin': '424242', 'last4': '4242 4242 4242 4242'},
    {'bin': '424242', 'last4': '4242', 'number': '4242424242424242'},
    {'pan': '4242424242424242'},
    '4242-4242-4242-4242',
    4242424242424242,
])
def test_a_card_number_is_refused_before_anything_is_sent(fake_api, card):
    with pytest.raises(TouchqueConfigException, match='never takes a card number'):
        _dr(fake_api).activity('payment_attempt', request_id=RID, outcome='declined', card=card)
    assert fake_api.calls() == []
    assert fake_api.last_device_risk_activity() == {}


@pytest.mark.parametrize('kwargs', [
    {'type': 'signup', 'client_ip': '203.0.113.7'},
    {'type': 'payment_attempt', 'client_ip': '203.0.113.7', 'outcome': 'maybe'},
    {'type': 'payment_attempt', 'client_ip': '203.0.113.7', 'card': {'bin': '42', 'last4': '4242'}},
    {'type': 'otp_sent', 'client_ip': '203.0.113.7', 'phone': 'call me'},
    {'type': 'not_found', 'client_ip': '203.0.113.7', 'path': '/' + 'a' * 2048},
    {'type': 'login_failed', 'client_ip': '203.0.113.7', 'external_username': 'a' * 256},
    {'type': 'login_failed', 'request_id': '', 'visitor_id': None},
])
def test_bad_input_is_a_clear_error_before_any_request(fake_api, kwargs):
    kwargs = dict(kwargs)
    with pytest.raises(TouchqueConfigException):
        _dr(fake_api).activity(kwargs.pop('type'), **kwargs)
    assert fake_api.calls() == []


def test_the_answer_is_read_carefully():
    assert parse_device_risk_activity({}) == {'recorded': False, 'visitorId': None, 'signals': []}
    assert parse_device_risk_activity({'recorded': True, 'pathClass': 'secrets', 'signals': ['abuse_probing', 3, None]}) == {
        'recorded': True, 'visitorId': None, 'pathClass': 'secrets', 'signals': ['abuse_probing']}
    assert 'pathClass' not in parse_device_risk_activity({'pathClass': 'nope'})

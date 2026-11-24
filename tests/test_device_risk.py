"""Device risk against the shared fake Touchque API: the report goes through
untouched and the answer fails toward asking. Same scenarios as the Node
Device Risk SDK's tests."""
import pytest

from touchque_device_risk import (
    Config, DeviceRiskWebhookEvents, TouchqueAPIException, TouchqueDeviceRisk, parse_device_risk_check,
)
from touchque_device_risk.exceptions import TouchqueConfigException
from .fake_api import fake_api  # noqa: F401 (fixture)

VISITOR = 'tqv_fakeVisitor00000001'


def _dr(fake_api):
    return TouchqueDeviceRisk(Config(api_key='tq_test_key', api_secret='test_secret', base_url=fake_api.base_url))


def test_check_sends_the_report_and_reads_the_answer(fake_api):
    dr = _dr(fake_api)
    r = dr.check('dre_flaggedaaaaaaaaaaaaaaa', event='sign_up', external_username='ayse@acme.com', client_ip='203.0.113.7')
    assert r['report'] == 'ok'
    assert r['visitorId'] == VISITOR and r['caseCode'] == 'DRK-2QX'
    assert r['signals'][0]['enforced'] is False
    assert [s['code'] for s in r['signals']] == ['device_many_accounts']
    assert r['stepUp'] is False and r['wouldStepUp'] is True and r['mode'] == 'shadow'
    assert fake_api.calls()[-1]['body'] == {'requestId': 'dre_flaggedaaaaaaaaaaaaaaa', 'event': 'sign_up',
                                            'externalUsername': 'ayse@acme.com', 'clientIp': '203.0.113.7'}
    calm = dr.check(device_risk='REPORT')
    assert calm['signals'] == [] and calm['wouldStepUp'] is False
    event = dr.get_event('dre_aaaaaaaaaaaaaaaaaaaaaa')
    assert event['visitorId'] == VISITOR and event['verdict']['stepUp'] is False


def test_the_form_field_as_it_came_is_answered_never_raised(fake_api):
    dr = _dr(fake_api)
    for value in (None, '', ['x']):
        r = dr.check(value, event='sign_in', external_username='ayse@acme.com')
        assert r['report'] == 'missing' and r['visitorId'] is None
        assert [s['code'] for s in r['signals']] == ['device_identification_missing']
        assert r['stepUp'] is False and r['wouldStepUp'] is True
    assert dr.check('nope')['report'] == 'unknown'
    assert parse_device_risk_check({'report': 'expired'})['report'] == 'expired'


def test_a_long_request_id_is_capped_and_a_report_goes_whole(fake_api):
    dr = _dr(fake_api)
    dr.check('dre_' + 'a' * 200)
    assert len(fake_api.calls()[-1]['body']['requestId']) == 64
    report = 'A' * 6144
    dr.check(device_risk=report, event='sign_up')
    assert fake_api.calls()[-1]['body'] == {'deviceRisk': report, 'event': 'sign_up'}


def test_get_event_of_an_unknown_identification_is_a_404(fake_api):
    with pytest.raises(TouchqueAPIException) as e:
        _dr(fake_api).get_event('dre_unknownaaaaaaaaaaaaaaa')
    assert e.value.status == 404 and e.value.code == 'not_found'


def test_bad_input_fails_before_any_request(fake_api):
    dr = _dr(fake_api)
    with pytest.raises(TouchqueConfigException):
        dr.check(device_risk='r', event='tracking')
    with pytest.raises(TouchqueConfigException):
        dr.get_event('../users')
    assert fake_api.calls() == []


def test_the_answer_fails_toward_asking():
    assert parse_device_risk_check({})['stepUp'] is True
    assert parse_device_risk_check({'stepUp': False})['stepUp'] is False
    r = parse_device_risk_check({'signals': [{'code': 'device_tampered', 'text': 't'}, None, {'text': 'x'}], 'requires': 'passkey'})
    assert r['signals'] == [{'code': 'device_tampered', 'text': 't', 'strength': 'number_match'}]
    assert r['requires'] == 'passkey' and r['report'] == 'invalid'
    assert r['accountDevice'] is None and r['suspect'] is None


def test_engine_unavailable_comes_through_and_a_normal_answer_has_none():
    down = parse_device_risk_check({'report': 'ok', 'signals': [], 'stepUp': True, 'wouldStepUp': True,
                                    'requires': 'number_match', 'mode': 'enforce', 'engine': 'unavailable'})
    assert down['engine'] == 'unavailable' and down['stepUp'] is True and down['requires'] == 'number_match'
    normal = parse_device_risk_check({'report': 'ok', 'signals': [], 'stepUp': False, 'requires': 'none', 'mode': 'shadow'})
    assert normal['engine'] is None and normal['stepUp'] is False
    assert parse_device_risk_check({'engine': 42})['engine'] is None


def test_the_address_the_counts_and_a_bot_answer_come_through():
    r = parse_device_risk_check({'report': 'ok', 'network': {'type': 'hosting', 'hosting': True}, 'velocity': {'identifications1h': 2},
                                 'bot': {'result': 'suspected', 'reasons': ['pointer_synthetic']}})
    assert r['network']['type'] == 'hosting' and r['velocity']['identifications1h'] == 2 and r['bot']['result'] == 'suspected'
    assert parse_device_risk_check({'network': 'x'})['network'] is None


def test_the_suspect_score_and_the_account_device_come_through():
    suspect = {'score': 42, 'band': 'medium', 'wouldDo': 'number_match', 'mode': 'shadow',
               'reasons': [{'code': 'abuse_card_testing', 'points': 30, 'by': 'site', 'text': 't'}]}
    account_device = {'status': 'known', 'since': '2026-11-01T00:00:00.000Z'}
    r = parse_device_risk_check({'report': 'ok', 'suspect': suspect, 'accountDevice': account_device, 'visitor': {'matchedBy': 'fpc'}})
    assert r['suspect'] == suspect and r['accountDevice'] == account_device and r['visitor']['matchedBy'] == 'fpc'
    junk = parse_device_risk_check({'suspect': 'x', 'accountDevice': [1]})
    assert junk['suspect'] is None and junk['accountDevice'] is None


def test_search_events_pages_with_the_opaque_cursor_and_sends_the_filters(fake_api):
    dr = _dr(fake_api)
    first = dr.search_events(account='ada@example.com', step_up=False, ip='203.0.113.0/24', limit=1)
    assert fake_api.last_device_risk_search() == {'account': 'ada@example.com', 'stepUp': 'false', 'ip': '203.0.113.0/24', 'limit': '1'}
    assert [e['requestId'] for e in first['events']] == ['dre_fakeEvent00000000002'] and first['nextCursor'] is None
    seen, cursor = [], None
    while True:
        page = dr.search_events(limit=1, cursor=cursor)
        seen += [e['requestId'] for e in page['events']]
        cursor = page['nextCursor']
        if not cursor:
            break
    assert seen == ['dre_fakeEvent00000000003', 'dre_fakeEvent00000000002', 'dre_fakeEvent00000000001']
    with pytest.raises(TouchqueConfigException):
        dr.search_events(limit=101)


def test_a_wrong_secret_is_refused_by_the_api(fake_api):
    wrong = TouchqueDeviceRisk(Config(api_key='tq_test_key', api_secret='not_the_secret', base_url=fake_api.base_url))
    with pytest.raises(TouchqueAPIException) as e:
        wrong.check('dre_aaaaaaaaaaaaaaaaaaaaaa')
    assert e.value.status == 401 and e.value.code == 'bad_signature'


def test_the_client_reads_the_environment_and_never_shows_the_secret(monkeypatch):
    monkeypatch.setenv('TQ_API_KEY', 'tq_env')
    monkeypatch.setenv('TQ_API_SECRET', 'very_secret')
    dr = TouchqueDeviceRisk()
    assert dr.config.api_key == 'tq_env'
    assert 'very_secret' not in repr(dr)
    monkeypatch.delenv('TQ_API_KEY')
    with pytest.raises(TouchqueConfigException):
        TouchqueDeviceRisk()


def test_webhook_event_names():
    assert DeviceRiskWebhookEvents.DEVICE_RISK_SIGNAL == 'DEVICE_RISK_SIGNAL'
    assert DeviceRiskWebhookEvents.DEVICE_RISK_ALERT == 'DEVICE_RISK_ALERT'

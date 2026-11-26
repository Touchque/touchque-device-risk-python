"""Device risk against the shared fake Touchque API: the report goes through
untouched and the answer fails toward asking. Same scenarios as the Node
Device Risk SDK's tests."""
from unittest.mock import MagicMock, patch

import pytest

from touchque_device_risk import (
    Config, DEVICE_RISK_NETWORK_KINDS, DeviceRiskWebhookEvents, TouchqueAPIException, TouchqueDeviceRisk, parse_device_risk_check,
)
from touchque_device_risk.exceptions import TouchqueConfigException
from .fake_api import fake_api  # noqa: F401 (fixture)

VISITOR = 'tqv_fakeVisitor00000001'
# A network as a server with the kind of network sends it (a documentation AS number).
NETWORK = {
    'countryCode': 'DE', 'region': 'Berlin', 'city': 'Berlin', 'accuracyKm': 20, 'timeZone': 'Europe/Berlin',
    'asn': 64500, 'asnOrg': 'Example University', 'type': 'isp', 'tor': False, 'hosting': False, 'hostingProvider': None,
    'proxy': False, 'timezoneMismatch': False,
    'kind': 'education', 'kindSource': 'network', 'vpn': False,
    'shared': True, 'sharedVisitors24h': 100, 'sharedAccounts24h': 10, 'lookAlikeMatching': False,
}
# A bot with every AI agent's marks on the page and the input only software sends.
AGENT_BOT = {
    'result': 'detected', 'type': 'ai_agent', 'agent': None, 'input': ['agent_pace'],
    'tools': ['claude_agent', 'comet_agent', 'genspark_agent', 'browser_use', 'stagehand', 'skyvern'],
    'reasons': ['tool_claude_agent', 'tool_comet_agent', 'tool_genspark_agent', 'tool_browser_use', 'tool_stagehand',
                'tool_skyvern', 'agent_pace', 'headless_window', 'emulator', 'cdp', 'cdp_input', 'input_no_focus',
                'insert_text_bulk', 'scripted_click'],
}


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


def test_the_kind_of_network_and_the_shared_fields_come_through():
    assert parse_device_risk_check({'report': 'ok', 'network': NETWORK})['network'] == NETWORK
    vpn = {**NETWORK, 'kind': 'vpn', 'kindSource': 'address', 'vpn': True, 'shared': False, 'sharedVisitors24h': 1,
           'sharedAccounts24h': None, 'lookAlikeMatching': True}
    assert parse_device_risk_check({'network': vpn})['network'] == vpn
    # A kind added in a later minor version comes through as it is.
    assert parse_device_risk_check({'network': {**NETWORK, 'kind': 'satellite'}})['network']['kind'] == 'satellite'
    # Not classified, not counted, or about another address: None, as it came.
    unset = {**NETWORK, **dict.fromkeys(('kind', 'kindSource', 'vpn', 'shared', 'sharedVisitors24h', 'sharedAccounts24h',
                                         'lookAlikeMatching'))}
    assert parse_device_risk_check({'network': unset})['network'] == unset
    # An older server sends none of them and none is made up; its relay and proxy flag still come through.
    older = {'countryCode': 'DE', 'type': 'relay', 'tor': False, 'hosting': False, 'proxy': True, 'timezoneMismatch': None}
    assert parse_device_risk_check({'network': older})['network'] == older


def test_the_network_kinds_are_the_apis_list():
    assert DEVICE_RISK_NETWORK_KINDS == ('residential', 'mobile_carrier', 'education', 'business', 'public_wifi', 'hosting',
                                         'proxy', 'vpn', 'tor', 'relay', 'unknown')


def test_an_ai_agent_on_the_page_comes_through_in_bot():
    assert parse_device_risk_check({'report': 'ok', 'bot': AGENT_BOT})['bot'] == AGENT_BOT


def test_search_events_sends_the_network_kind_and_shared_filters(fake_api):
    dr = _dr(fake_api)
    dr.search_events(kind='sign_up', network_kind='vpn', shared=True)
    assert fake_api.last_device_risk_search() == {'kind': 'sign_up', 'networkKind': 'vpn', 'shared': 'true'}
    page = dr.search_events(network_kind='education', shared=False, limit=2)
    assert fake_api.last_device_risk_search() == {'networkKind': 'education', 'shared': 'false', 'limit': '2'}
    assert isinstance(page['events'], list)
    dr.search_events(network_kind='', shared=None)
    assert fake_api.last_device_risk_search() == {}


def test_search_events_pass_the_new_network_and_bot_fields_through_and_send_a_newer_kind_as_it_is():
    resp = MagicMock(status_code=200, headers={})
    resp.json.return_value = {'events': [{'requestId': 'dre_fakeEvent00000000004', 'network': NETWORK, 'bot': AGENT_BOT}],
                              'nextCursor': None, 'from': '2026-11-19T00:00:00.000Z', 'to': '2026-11-26T00:00:00.000Z'}
    dr = TouchqueDeviceRisk(Config(api_key='tq_test_key', api_secret='test_secret', base_url='https://api.touchque.com'))
    with patch('touchque_device_risk.http_client.requests.get', return_value=resp) as get:
        page = dr.search_events(network_kind='satellite', shared=False)
    assert get.call_args.args[0] == 'https://api.touchque.com/device-risk/events?networkKind=satellite&shared=false'
    assert page['events'][0]['network'] == NETWORK and page['events'][0]['bot'] == AGENT_BOT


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


def test_visitor_mark_is_the_mark_applied_step_up_always_trusted_only_on_a_key_or_sid_match(fake_api):
    dr = _dr(fake_api)
    key_match, trait_match = 'dre_' + 'a' * 22, 'dre_flagged' + 'a' * 15
    v = dr.check(key_match)['visitor']
    assert (v['status'], v['mark']) == ('none', None)
    fake_api.opts(deviceMark='trusted')
    v = dr.check(key_match)['visitor']
    assert (v['status'], v['mark'], v['matchedBy']) == ('trusted', 'trusted', 'key')
    v = dr.check(trait_match)['visitor']
    assert (v['status'], v['mark'], v['matchedBy']) == ('trusted', None, 'traits')
    v = dr.get_event(key_match)['visitor']
    assert (v['status'], v['mark']) == ('trusted', 'trusted')
    fake_api.opts(deviceMark='step_up')
    v = dr.check(trait_match)['visitor']
    assert (v['status'], v['mark']) == ('step_up', 'step_up')


def test_an_unknown_visitor_mark_reads_as_none_and_an_older_answer_has_none():
    assert parse_device_risk_check({'visitor': {'status': 'trusted', 'mark': 'admin'}})['visitor'] == {'status': 'trusted', 'mark': None}
    assert parse_device_risk_check({'visitor': {'status': 'step_up', 'mark': 'step_up'}})['visitor']['mark'] == 'step_up'
    assert 'mark' not in parse_device_risk_check({'visitor': {'status': 'none'}})['visitor']
    assert parse_device_risk_check({'visitor': 'x'})['visitor'] is None

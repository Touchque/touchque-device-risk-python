"""device_risk.bot_check(): one request's address and headers, checked for
bots. requests.post is patched, as in test_http_client.py: each test reads the
exact signed body that would go on the wire. Nothing is sent."""
import hashlib
import hmac
import json
from collections.abc import Mapping
from unittest.mock import MagicMock, patch

import pytest

from touchque_device_risk import (
    Config, DEVICE_RISK_BOT_CATEGORIES, DEVICE_RISK_BOT_CHECK_BLANKED_HEADERS, TouchqueAPIException, TouchqueConfigException, TouchqueDeviceRisk,
    TouchqueFeatureNotInPlanException, parse_device_risk_bot_check,
)

POST = 'touchque_device_risk.http_client.requests.post'
SECRET = 'test_secret'
CHATGPT_USER = 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot'
ANSWER = {
    'bot': {'result': 'detected', 'category': 'ai_assistant', 'provider': 'OpenAI', 'name': 'ChatGPT-User',
            'identity': 'verified', 'verifiedBy': 'ip_list', 'confidence': 'high', 'rule': 'directory.chatgpt_user',
            'reasons': [{'code': 'ua_token', 'text': 'The user agent names ChatGPT-User.'},
                        {'code': 'ip_list', 'text': "The address is in OpenAI's published ChatGPT-User list."}]},
    'network': {'asn': 8075, 'asnOrg': 'MICROSOFT-CORP-MSN-AS-BLOCK', 'countryCode': 'US', 'hosting': True},
    'suggestion': 'allow',
    'rulesVersion': '2026.11.25-1',
}
HOST = [('Host', 'shop.example')]


def _answer(status=200, body=None, headers=None):
    resp = MagicMock()
    resp.status_code = status
    resp.json.return_value = ANSWER if body is None else body
    resp.headers = headers or {}
    return resp


def _dr():
    return TouchqueDeviceRisk(Config(api_key='tq_test_key', api_secret=SECRET))


def _sent(post):
    """The body that went out, checked to be the one that was signed."""
    assert post.call_args.args[0] == 'https://api.touchque.com/device-risk/bot-check'
    data, headers = post.call_args.kwargs['data'], post.call_args.kwargs['headers']
    message = f"POST:/device-risk/bot-check:{headers['x-timestamp']}:{headers['x-nonce']}:{hashlib.sha256(data.encode()).hexdigest()}"
    assert headers['x-signature'] == hmac.new(SECRET.encode(), message.encode(), hashlib.sha256).hexdigest()
    return json.loads(data)


class _MultiHeaders(Mapping):
    """A mapping whose items() repeats a name, like Starlette's Headers."""

    def __init__(self, raw):
        self._raw = raw

    def __getitem__(self, key):
        return next(v for k, v in self._raw if k == key)

    def __iter__(self):
        return iter(dict(self._raw))

    def __len__(self):
        return len(dict(self._raw))

    def items(self):
        return list(self._raw)


@patch(POST, return_value=_answer())
def test_one_request_goes_out_in_the_contract_shape_and_the_answer_comes_back(post):
    r = _dr().bot_check(' 203.0.113.7 ', [('Host', 'shop.example'), ('User-Agent', CHATGPT_USER), ('Accept', '*/*')],
                        method='GET', url='https://ada:pw@shop.example/products/42?utm_source=chatgpt.com#reviews',
                        http_version='HTTP/1.1', tls={'ja4': 't13d1516h2_8daaf6152771_02713d6af862',
                                                      'ciphers': 'TLS_AES_128_GCM_SHA256', 'sni': 'shop.example'})
    assert _sent(post) == {
        'ip': '203.0.113.7',
        'headers': [['Host', 'shop.example'], ['User-Agent', CHATGPT_USER], ['Accept', '*/*']],
        'method': 'GET',
        'url': 'https://shop.example/products/42',
        'httpVersion': '1.1',
        'tls': {'ciphers': 'TLS_AES_128_GCM_SHA256', 'ja4': 't13d1516h2_8daaf6152771_02713d6af862'},
    }
    assert r == ANSWER


@patch(POST, return_value=_answer())
def test_secret_values_never_leave_and_their_names_keep_their_place(post):
    _dr().bot_check('203.0.113.7', [
        ('Host', 'shop.example'), ('Authorization', 'Bearer tok-1'), ('cookie', 'sid=tok-2'), ('User-Agent', 'curl/8.7.1'),
        ('PROXY-AUTHORIZATION', 'Basic tok-3'), (b'x-api-key', b'tok-4'), ('Set-Cookie', 'tok-5'), ('Accept', '*/*'),
    ])
    assert _sent(post)['headers'] == [
        ['Host', 'shop.example'], ['Authorization', ''], ['cookie', ''], ['User-Agent', 'curl/8.7.1'],
        ['PROXY-AUTHORIZATION', ''], ['x-api-key', ''], ['Set-Cookie', ''], ['Accept', '*/*'],
    ]
    assert 'tok-' not in post.call_args.kwargs['data']
    assert DEVICE_RISK_BOT_CHECK_BLANKED_HEADERS == ('authorization', 'cookie', 'proxy-authorization', 'x-api-key', 'set-cookie')
    _dr().bot_check('203.0.113.7', {'Accept': 'text/html', 'Cookie': 'sid=tok-6', 'X-Api-Key': None})  # None: no header
    assert _sent(post)['headers'] == {'Accept': 'text/html', 'Cookie': ''}
    assert 'tok-' not in post.call_args.kwargs['data']


@patch(POST, return_value=_answer())
def test_the_order_and_repeats_are_kept_and_a_mapping_goes_as_an_object(post):
    pairs = [('user-agent', 'Mozilla/5.0'), ('accept', 'text/html'), ('via', '1.1 a'), ('via', '1.1 b'), ('host', 'shop.example')]
    _dr().bot_check('203.0.113.7', iter(pairs))
    assert _sent(post)['headers'] == [list(p) for p in pairs]
    _dr().bot_check('203.0.113.7', _MultiHeaders(pairs))
    assert _sent(post)['headers'] == {'user-agent': 'Mozilla/5.0', 'accept': 'text/html', 'via': '1.1 a, 1.1 b', 'host': 'shop.example'}


@patch(POST, return_value=_answer())
def test_what_the_visitor_sent_is_kept_to_the_limits_and_never_raises(post):
    _dr().bot_check('203.0.113.7', [('X-Long', 'a' * 5000), ('N' * 200, 'v'), ('X-Emoji', '\U0001F600' * 3000)])
    sent = _sent(post)
    headers = sent['headers']
    assert headers[0] == ['X-Long', 'a' * 4096] and headers[1] == ['N' * 128, 'v']
    assert len(headers[2][1].encode('utf-16-le')) == 2 * 4096  # 4096 characters as JavaScript counts them
    assert sent['truncated'] is True  # Touchque is told: a sign in itself
    many = [('X-%d' % i, 'v') for i in range(150)]
    _dr().bot_check('203.0.113.7', many)
    sent = _sent(post)
    assert sent['headers'] == [list(p) for p in many[:100]] and sent['truncated'] is True  # past 100 the rest is left out
    _dr().bot_check('203.0.113.7', many[:100] + [(':path', '/?q=1')])  # exactly 100; a pseudo-header never counts
    assert len(_sent(post)['headers']) == 100 and 'truncated' not in _sent(post)
    _dr().bot_check('203.0.113.7', [('Cookie', 'c' * 5000)])  # a blanked secret is not a cut
    assert 'truncated' not in _sent(post)
    _dr().bot_check('203.0.113.7', [(':method', 'GET'), (':path', '/?email=ada@example.com'), ('accept', ['text/html', '*/*']),
                                    ('content-length', 0), ('x-absent', None)], http_version='spdy/3')
    sent = _sent(post)
    assert sent['headers'] == [['accept', 'text/html, */*'], ['content-length', '0']] and 'httpVersion' not in sent
    assert 'ada@example.com' not in post.call_args.kwargs['data']


@patch(POST, return_value=_answer())
def test_a_body_over_32_kb_shrinks_its_longest_values_and_keeps_the_short_ones_whole(post):
    _dr().bot_check('203.0.113.7', [('Host', 'shop.example'), ('User-Agent', CHATGPT_USER)] +
                    [('X-Pad-%d' % i, 'a' * 4096) for i in range(12)])
    assert len(post.call_args.kwargs['data']) <= 32000
    sent = _sent(post)
    headers = sent['headers']
    assert headers[:2] == [['Host', 'shop.example'], ['User-Agent', CHATGPT_USER]]
    assert len({len(value) for _, value in headers[2:]}) == 1 and 0 < len(headers[2][1]) < 4096
    assert sent['truncated'] is True
    # A url and cipher list made long by escaping (each \u00e9 goes as 6 bytes) leave less room:
    # every name stays, the values shrink, and tls goes before any header.
    names = [('%03d%s' % (i, 'n' * 125), 'v' * 100) for i in range(100)]
    url = 'https://shop.example/' + '\u00e9' * 3000
    _dr().bot_check('203.0.113.7', names, url=url, tls={'ciphers': '\u00e9' * 4096})
    sent = _sent(post)
    assert len(post.call_args.kwargs['data']) <= 32000 and 'tls' not in sent and sent['url'] == url
    assert [name for name, _ in sent['headers']] == [name for name, _ in names] and 0 < len(sent['headers'][0][1]) < 100
    # Only escaping can make the url crowd out the names too: then it goes as well, never an error.
    _dr().bot_check('203.0.113.7', names, url='/' + '\u00e9' * 4095, tls={'ciphers': '\u00e9' * 4096})
    sent = _sent(post)
    assert len(post.call_args.kwargs['data']) <= 32000 and 'url' not in sent and 'tls' not in sent
    assert [name for name, _ in sent['headers']] == [name for name, _ in names]


@patch(POST, return_value=_answer())
def test_a_header_http_does_not_allow_is_left_out_and_an_empty_list_goes_as_one(post):
    _dr().bot_check('203.0.113.7', [('X Bad', '1'), ('Caf\u00e9', '2'), ('X-Nul', 'a\x00b'), ('X-Break', 'a\r\nX-Evil: 1'), ('Accept', '*/*')])
    assert _sent(post) == {'ip': '203.0.113.7', 'headers': [['Accept', '*/*']], 'truncated': True}
    _dr().bot_check('203.0.113.7', [])  # HTTP/1.0 allows a request with no headers at all
    assert _sent(post) == {'ip': '203.0.113.7', 'headers': []}
    _dr().bot_check('203.0.113.7', {})
    assert _sent(post) == {'ip': '203.0.113.7', 'headers': {}}


@pytest.mark.parametrize('given, sent', [
    ('https://Shop.Example:8443/a/b?c=d#e', 'https://Shop.Example:8443/a/b'),
    ('https://203.0.113.7/login', 'https://203.0.113.7/login'),
    ('http://shop.example', 'http://shop.example'),
    ('/sign-in?x=1', '/sign-in'),
    ('wss://shop.example/socket', 'https://shop.example/socket'),  # a WebSocket is the same origin over http(s)
    ('ws://shop.example/socket', 'http://shop.example/socket'),
    # The Host header is the visitor's: one the API could not read goes as the path alone.
    ('https://exa mple.com/login', '/login'), ('https://shop.example.123/login', '/login'),
    ('https://1.2.3.256/login', '/login'), ('https://shop.example:99999/login', '/login'),
    ('https://[2001:db8::1]/login', '/login'), ('https://xn--zz.example/login', '/login'),
    ('https://a:b:c/login', '/login'), ('https://shop%2eexample/login', '/login'),
    # Anything that is not a path or an http(s) URL is left out, and so is one over 4096 characters (never cut).
    ('*', None), ('ftp://shop.example/x', None), ('shop.example/x', None), ('?q=1', None),
    ('https://shop.example/' + 'p' * 4096, None), ('/' + 'p' * 4095, '/' + 'p' * 4095),
])
@patch(POST, return_value=_answer())
def test_the_url_goes_as_the_api_reads_it(post, given, sent):
    _dr().bot_check('203.0.113.7', HOST, url=given)
    assert _sent(post).get('url') == sent


@patch(POST, return_value=_answer())
def test_the_method_and_tls_go_only_as_the_api_reads_them(post):
    for given, sent in (('GET', 'GET'), (' post ', 'post'), ('PROPFIND', 'PROPFIND'), ('M-SEARCH', None), ('M' * 17, None)):
        _dr().bot_check('203.0.113.7', HOST, method=given)
        assert _sent(post).get('method') == sent
    _dr().bot_check('203.0.113.7', HOST, tls={'ciphers': 'c' * 5000, 'ja4': 'j' * 129})
    assert _sent(post)['tls'] == {'ciphers': 'c' * 4096}  # a longer JA4 is not one: left out
    _dr().bot_check('203.0.113.7', HOST, tls={'ja4': 'j' * 129})
    assert 'tls' not in _sent(post)


@pytest.mark.parametrize('kwargs, message', [
    ({'ip': None}, "needs the visitor's ip"),
    ({'ip': '   '}, "needs the visitor's ip"),
    ({'ip': '203.0.113.7:51234'}, "needs the visitor's ip"),
    ({'ip': 'testclient'}, "needs the visitor's ip"),
    ({'headers': None}, 'needs headers'),
    ({'headers': 'User-Agent: curl/8.7.1'}, 'needs headers'),
    ({'headers': [('User-Agent',)]}, 'pairs'),
    ({'headers': [(None, 'curl/8.7.1')]}, 'names must be'),
    ({'headers': [('User-Agent', True)]}, 'values must be strings'),
    ({'method': 7}, 'method'),
    ({'url': 7}, 'url'),
    ({'tls': 'TLS_AES_128_GCM_SHA256'}, 'tls'),
    ({'tls': {'ja4': 7}}, 'tls ja4'),
])
@patch(POST, return_value=_answer())
def test_what_your_code_passes_wrong_is_a_clear_error_before_any_request(post, kwargs, message):
    with pytest.raises(TouchqueConfigException, match=message):
        _dr().bot_check(**{'ip': '203.0.113.7', 'headers': HOST, **kwargs})
    post.assert_not_called()


@pytest.mark.parametrize('given, sent', [
    ('2001:db8::1', '2001:db8::1'), ('::ffff:203.0.113.7', '203.0.113.7'), ('fe80::1%en0', 'fe80::1'),
])
@patch(POST, return_value=_answer())
def test_the_address_goes_as_one_ip(post, given, sent):
    _dr().bot_check(given, HOST)
    assert _sent(post)['ip'] == sent


@pytest.mark.parametrize('given, sent', [('1.0', '1.0'), ('HTTP/1.1', '1.1'), ('HTTP/2.0', '2'), ('h2', '2'), (3, '3'), ('h3', '3')])
@patch(POST, return_value=_answer())
def test_the_http_version_is_sent_as_the_api_names_it(post, given, sent):
    _dr().bot_check('203.0.113.7', HOST, http_version=given)
    assert _sent(post)['httpVersion'] == sent


WSGI_ENVIRON = {
    'REQUEST_METHOD': 'POST', 'SCRIPT_NAME': '', 'PATH_INFO': '/sign-in/caf\xc3\xa9', 'QUERY_STRING': 'email=ada@example.com',
    'SERVER_NAME': 'app-1', 'SERVER_PORT': '8000', 'SERVER_PROTOCOL': 'HTTP/1.0', 'REMOTE_ADDR': '203.0.113.7',
    'wsgi.url_scheme': 'http', 'wsgi.input': object(),
    'HTTP_HOST': 'shop.example', 'CONTENT_LENGTH': '27', 'HTTP_USER_AGENT': 'python-requests/2.32.3',
    'CONTENT_TYPE': 'application/x-www-form-urlencoded', 'HTTP_COOKIE': 'sid=tok-1', 'HTTP_ACCEPT': '*/*',
}


@patch(POST, return_value=_answer())
def test_a_wsgi_environ_goes_in_its_order_without_the_query_or_the_servers_protocol(post):
    _dr().bot_check_wsgi(WSGI_ENVIRON)
    assert _sent(post) == {
        'ip': '203.0.113.7',
        'headers': [['host', 'shop.example'], ['content-length', '27'], ['user-agent', 'python-requests/2.32.3'],
                    ['content-type', 'application/x-www-form-urlencoded'], ['cookie', ''], ['accept', '*/*']],
        'method': 'POST',
        'url': 'http://shop.example/sign-in/caf%C3%A9',
    }
    assert 'ada@example.com' not in post.call_args.kwargs['data'] and 'tok-1' not in post.call_args.kwargs['data']
    _dr().bot_check_wsgi({**WSGI_ENVIRON, 'REQUEST_METHOD': 'GET', 'CONTENT_TYPE': '', 'CONTENT_LENGTH': ''},
                         ip='198.51.100.4', http_version='2')
    sent = _sent(post)
    assert (sent['ip'], sent['httpVersion']) == ('198.51.100.4', '2')
    assert [name for name, _ in sent['headers']] == ['host', 'user-agent', 'cookie', 'accept']


@patch(POST, return_value=_answer())
def test_wsgiref_s_invented_content_type_is_left_out_and_a_missing_address_is_a_clear_error(post):
    _dr().bot_check_wsgi({'SERVER_SOFTWARE': 'WSGIServer/0.2', 'REQUEST_METHOD': 'GET', 'REMOTE_ADDR': '127.0.0.1',
                          'CONTENT_TYPE': 'text/plain', 'HTTP_HOST': 'localhost:8000', 'HTTP_USER_AGENT': 'curl/8.7.1'})
    assert _sent(post)['headers'] == [['host', 'localhost:8000'], ['user-agent', 'curl/8.7.1']]
    post.reset_mock()
    with pytest.raises(TouchqueConfigException, match='pass ip='):
        _dr().bot_check_wsgi({'HTTP_HOST': 'shop.example', 'REMOTE_ADDR': ''})
    with pytest.raises(TouchqueConfigException, match='WSGI environ'):
        _dr().bot_check_wsgi(None)
    post.assert_not_called()


ASGI_SCOPE = {
    'type': 'http', 'asgi': {'version': '3.0'}, 'http_version': '1.1', 'method': 'GET', 'scheme': 'https',
    'path': '/products/42', 'raw_path': b'/products/42', 'query_string': b'utm_source=chatgpt.com', 'root_path': '',
    'headers': [(b'host', b'shop.example'), (b'user-agent', CHATGPT_USER.encode()), (b'accept', b'*/*'),
                (b'authorization', b'Bearer tok-1')],
    'client': ('192.0.2.10', 51234), 'server': ('10.0.0.5', 8000),
}


@patch(POST, return_value=_answer())
def test_an_asgi_scope_goes_in_the_order_received(post):
    r = _dr().bot_check_asgi(ASGI_SCOPE)
    assert _sent(post) == {
        'ip': '192.0.2.10',
        'headers': [['host', 'shop.example'], ['user-agent', CHATGPT_USER], ['accept', '*/*'], ['authorization', '']],
        'method': 'GET',
        'url': 'https://shop.example/products/42',
    }
    assert r['bot']['identity'] == 'verified' and r['suggestion'] == 'allow'
    # The scope's own http_version is never sent; what the edge saw is passed in.
    _dr().bot_check_asgi({**ASGI_SCOPE, 'type': 'websocket', 'scheme': 'wss', 'client': None}, ip='198.51.100.4', http_version='h2')
    sent = _sent(post)
    assert (sent['ip'], sent['httpVersion'], sent['url']) == ('198.51.100.4', '2', 'https://shop.example/products/42')
    post.reset_mock()
    with pytest.raises(TouchqueConfigException, match='pass ip='):
        _dr().bot_check_asgi({**ASGI_SCOPE, 'client': None})
    with pytest.raises(TouchqueConfigException, match='http or websocket scope'):
        _dr().bot_check_asgi({'type': 'lifespan'})
    post.assert_not_called()


def test_the_answer_keeps_what_touchque_adds_later_and_reads_junk_as_none():
    r = parse_device_risk_bot_check({
        'bot': {'result': 'suspected', 'category': 'ai_shopping_agent', 'identity': 'claimed', 'score': 71,
                'reasons': [{'code': 'pace', 'text': 'Pages came faster than a person reads.', 'weight': 3},
                            {'text': 'no code'}, 'junk']},
        'network': {'asn': '8075', 'asnOrg': 7, 'countryCode': 'US', 'hosting': 'yes', 'type': 'hosting'},
        'suggestion': 'slow_down', 'rulesVersion': '2026.12.01-1', 'requestTag': 'abc',
    })
    assert 'ai_shopping_agent' not in DEVICE_RISK_BOT_CATEGORIES and r['bot']['category'] == 'ai_shopping_agent'
    assert (r['bot']['score'], r['requestTag'], r['suggestion']) == (71, 'abc', 'slow_down')
    assert r['bot']['reasons'] == [{'code': 'pace', 'text': 'Pages came faster than a person reads.', 'weight': 3}]
    assert r['bot']['provider'] is None and r['bot']['verifiedBy'] is None
    assert r['network'] == {'asn': None, 'asnOrg': None, 'countryCode': 'US', 'hosting': None, 'type': 'hosting'}
    assert parse_device_risk_bot_check('not json') == {  # cannot tell: never a bot, never a block
        'bot': {'category': None, 'provider': None, 'name': None, 'identity': None, 'verifiedBy': None,
                'confidence': None, 'rule': None, 'result': 'not_detected', 'reasons': []},
        'network': None, 'suggestion': 'allow', 'rulesVersion': None,
    }


@patch(POST)
def test_an_api_error_is_a_typed_exception(post):
    post.return_value = _answer(400, {'error': 'invalid_body', 'code': 'invalid_body', 'message': 'headers must be [name, value] pairs'})
    with pytest.raises(TouchqueAPIException) as e:
        _dr().bot_check('203.0.113.7', HOST)
    assert (e.value.status, e.value.code) == (400, 'invalid_body')
    post.return_value = _answer(429, {'error': 'integration_quota_exceeded', 'retryAfter': 12}, headers={'Retry-After': '12'})
    with pytest.raises(TouchqueAPIException) as e:
        _dr().bot_check('203.0.113.7', HOST)
    assert (e.value.status, e.value.retry_after) == (429, 12)
    post.return_value = _answer(403, {'error': 'feature_not_in_plan', 'feature': 'device_risk'})
    with pytest.raises(TouchqueFeatureNotInPlanException):
        _dr().bot_check('203.0.113.7', HOST)

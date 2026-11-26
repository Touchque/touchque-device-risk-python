"""The bot check: which bot sent one request to your server, and whether that
is proven. It is for the bots that never run a page's JavaScript, so the page
tag never sees them: ChatGPT-User, GPTBot, Meta's crawlers, curl, scripts.

Your server sends the visitor's address and the request's headers; Touchque
decides on its own servers, from the bot operators' own published address
lists and signing keys, its own reverse DNS and its own network data. When a
source is unavailable the answer is "cannot tell": never a guess, never a block.

Touchque never logs or stores header values and keeps nothing from a bot
check beyond short-lived, keyed-hash burst counters. Authorization, Cookie,
Proxy-Authorization, X-Api-Key and Set-Cookie leave your server with empty
values (their names stay, for the order), and the query string never leaves.

What the visitor sent never raises: past the API's limits the first 100
headers are kept, long names and values are cut and the body is fitted to
32 KB, and ``"truncated": true`` tells Touchque so. A bot cannot switch the
check off by sending 101 headers. Only what your code passes wrong (no
address, a wrong shape) is a ``TouchqueConfigException``.
"""
import ipaddress
import json
import re
from collections.abc import Mapping as _MappingABC, Sequence as _SequenceABC
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union, cast
from urllib.parse import quote

from .exceptions import TouchqueConfigException

try:
    from typing import TypedDict
except ImportError:  # Python 3.7: the answers are the same plain dicts, without static field types.
    TypedDict = dict  # type: ignore[assignment,misc]

#: ``bot['result']``: a bot; signs of one, not proof; or no sign of a bot.
DEVICE_RISK_BOT_RESULTS = ('detected', 'suspected', 'not_detected')
#: ``bot['category']``: what kind of bot. Touchque adds categories in minor versions; a new one comes through as it is.
DEVICE_RISK_BOT_CATEGORIES = (
    'ai_agent', 'ai_assistant', 'ai_crawler', 'ai_search', 'search_crawler', 'link_preview', 'seo', 'monitoring',
    'archiver', 'feed_reader', 'security_scanner', 'http_client', 'headless_browser', 'automation',
)
#: ``bot['identity']``: proven, a spoofed name (``unverified``), or a name nobody can check now (``claimed``).
DEVICE_RISK_BOT_IDENTITIES = ('verified', 'unverified', 'claimed')
#: ``bot['verifiedBy']``: what proved a verified identity.
DEVICE_RISK_BOT_VERIFIED_BY = ('signature', 'ip_list', 'reverse_dns', 'asn')
#: ``bot['confidence']``.
DEVICE_RISK_BOT_CONFIDENCES = ('high', 'medium', 'low')
#: ``suggestion``: what Touchque would do, as advice in shadow. Touchque never enforces it.
DEVICE_RISK_BOT_SUGGESTIONS = ('allow', 'block', 'challenge')
#: Headers sent with an empty value (compared without case): the names stay, for the order.
DEVICE_RISK_BOT_CHECK_BLANKED_HEADERS = ('authorization', 'cookie', 'proxy-authorization', 'x-api-key', 'set-cookie')

#: The request's headers: [name, value] pairs in the order received (the order is kept), or a
#: {name: value} mapping (sent as an object: order unknown). Bytes are read as Latin-1.
BotCheckHeaders = Union[Mapping[str, Any], Iterable[Sequence[Any]]]

# The API's limits (a browser sends 10 to 30 headers, a few KB in all). 32 KB is read as
# 32,000 bytes, so the body fits either reading of "KB".
_MAX_HEADERS = 100
_MAX_NAME = 128
_MAX_VALUE = 4096
_MAX_BODY = 32000
# A longer URL is left out, never cut: a signature may cover its path.
_MAX_URL = 4096
_MAX_JA4 = 128
# The methods the API reads (1 to 16 letters); anything else is left out.
_METHOD = re.compile(r'[A-Za-z]{1,16}\Z')
# A header name as HTTP allows it (RFC 9110 token); a line break or NUL is never in a value.
_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
_NOT_IN_VALUE = re.compile('[\r\n\x00]')
_BLANKED = frozenset(DEVICE_RISK_BOT_CHECK_BLANKED_HEADERS)
_HTTP_VERSIONS = {'1.0': '1.0', '1.1': '1.1', '2': '2', '2.0': '2', 'H2': '2', 'H2C': '2', '3': '3', '3.0': '3', 'H3': '3'}
_DOTTED_QUAD = re.compile(r'((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\Z')
_PLAIN_AUTHORITY = re.compile(r'([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.?)(?::(\d{0,5}))?\Z')
# Characters a path keeps as they are when it is percent-encoded again.
_PATH_SAFE = "/:@!$&'()*+,;="


class BotCheckReason(TypedDict):
    """One sign the bot check saw."""
    #: A stable code. Touchque adds codes in minor versions.
    code: str
    #: An English sentence your fraud team can read.
    text: str


class BotCheckBot(TypedDict):
    """Which bot sent the request, and whether that is proven."""
    #: ``detected`` (a bot), ``suspected`` (signs of one, not proof) or ``not_detected`` (also what an
    #: answer that cannot be read says: "cannot tell" is never a bot).
    result: str
    #: What kind of bot (``DEVICE_RISK_BOT_CATEGORIES``: ``ai_assistant``, ``ai_crawler``, ``http_client`` and so on),
    #: or None. A category Touchque adds later comes through as it is: never assume the list is complete.
    category: Optional[str]
    #: Who runs it, e.g. ``OpenAI``; None when nobody can be named.
    provider: Optional[str]
    #: The bot's name, e.g. ``ChatGPT-User``; None when it has none.
    name: Optional[str]
    #: ``verified``: its operator's signature, published addresses or reverse DNS proved it.
    #: ``unverified``: a SPOOFED name. It claims a bot whose operator publishes a way to check, and that check failed.
    #: ``claimed``: a name its operator gives no way to check, or one Touchque cannot check right now.
    #: None when the request claims no bot name.
    identity: Optional[str]
    #: What proved a ``verified`` identity: ``signature``, ``ip_list``, ``reverse_dns`` or ``asn``; otherwise None.
    verifiedBy: Optional[str]
    #: How sure Touchque is: ``high``, ``medium`` or ``low``; or None.
    confidence: Optional[str]
    #: The stable id of the rule that decided, e.g. ``directory.chatgpt_user``, ``http_client.curl`` or
    #: ``browser.chromium_without_client_hints``; None when no rule did.
    rule: Optional[str]
    #: Every sign seen, each with an English sentence. Empty when there was none.
    reasons: List[BotCheckReason]


class BotCheckNetwork(TypedDict):
    """The network the request came from."""
    #: The autonomous system number, e.g. ``8075``; None when unknown.
    asn: Optional[int]
    #: The organization that runs that network; None when unknown.
    asnOrg: Optional[str]
    #: The two-letter country code, e.g. ``US``; None when unknown.
    countryCode: Optional[str]
    #: True for a cloud or hosting network (where scripts and most bots run), False for others, None when unknown.
    hosting: Optional[bool]


class BotCheckResult(TypedDict):
    """The answer of ``bot_check()``. Fields Touchque adds later come through too."""
    #: Which bot sent the request, if any, and whether that is proven.
    bot: BotCheckBot
    #: The network the request came from, or None when Touchque cannot tell.
    network: Optional[BotCheckNetwork]
    #: What Touchque would do, as advice in shadow: Touchque never enforces it, your code decides.
    #: ``allow``: a verified bot, a declared crawler, assistant or other bot it cannot check, or no bot.
    #: ``block``: a spoofed name (identity ``unverified``, or a failed signature).
    #: ``challenge``: an AI agent that only names itself (it acts for a person: ask that person),
    #: undeclared automation (an HTTP client, a headless browser, a browser claim that contradicts
    #: itself) or a suspected bot.
    #: An answer that cannot be read says ``allow``: "cannot tell" never blocks.
    suggestion: str
    #: The version of Touchque's rules that answered, e.g. ``2026.11.25-1``.
    rulesVersion: Optional[str]


def _str_or_none(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def parse_device_risk_bot_check(raw: Any) -> BotCheckResult:
    """Reads a ``POST /device-risk/bot-check`` answer without failing: every
    field comes through, a value Touchque adds later (a new category, a new
    suggestion) is kept as it came, and a field of the wrong type reads as None.
    What it cannot read is "cannot tell": ``not_detected`` and ``allow``, never a block."""
    body = raw if isinstance(raw, dict) else {}
    bot = body.get('bot') if isinstance(body.get('bot'), dict) else {}
    reasons = []
    for r in bot.get('reasons') if isinstance(bot.get('reasons'), list) else []:
        if isinstance(r, dict) and _str_or_none(r.get('code')):
            reasons.append({**r, 'code': r['code'], 'text': r['text'] if isinstance(r.get('text'), str) else ''})
    out: Dict[str, Any] = {
        **body,
        'bot': {
            **bot,
            **{key: _str_or_none(bot.get(key))
               for key in ('category', 'provider', 'name', 'identity', 'verifiedBy', 'confidence', 'rule')},
            'result': _str_or_none(bot.get('result')) or 'not_detected',
            'reasons': reasons,
        },
        'network': None,
        'suggestion': _str_or_none(body.get('suggestion')) or 'allow',
        'rulesVersion': _str_or_none(body.get('rulesVersion')),
    }
    network = body.get('network')
    if isinstance(network, dict):
        asn = network.get('asn')
        out['network'] = {
            **network,
            'asn': asn if isinstance(asn, int) and not isinstance(asn, bool) else None,
            'asnOrg': _str_or_none(network.get('asnOrg')),
            'countryCode': _str_or_none(network.get('countryCode')),
            'hosting': network['hosting'] if isinstance(network.get('hosting'), bool) else None,
        }
    return cast(BotCheckResult, out)


def _cut(text: str, limit: int) -> str:
    """At most ``limit`` characters counted as UTF-16 code units, so it is never
    longer than the limit whether characters are counted as code points or as
    JavaScript counts them."""
    if len(text) <= limit // 2:
        return text
    units = text.encode('utf-16-le', 'surrogatepass')
    if len(units) <= 2 * limit:
        return text
    out = units[:2 * limit].decode('utf-16-le', 'surrogatepass')
    # A cut between the two halves of a pair leaves half a character: drop it.
    return out[:-1] if out and '\ud800' <= out[-1] <= '\udbff' else out


def _text(value: Any) -> Optional[str]:
    """A header name or value as text; bytes (ASGI, raw headers) are read as Latin-1, as HTTP and WSGI read them."""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode('latin-1')
    return None


def _value_text(value: Any) -> Optional[str]:
    """A header value as text: also a number, or a list of values (joined as HTTP joins them)."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, (list, tuple)):
        parts = [_text(v) for v in value]
        return None if None in parts else ', '.join(cast(List[str], parts))
    return _text(value)


def _header_pairs(headers: Any, fn: str) -> Tuple[List[Tuple[str, str]], bool, bool]:
    """At most 100 headers as (name, value) pairs, the five secrets blanked;
    whether their order is the order received (pairs) or unknown (a mapping);
    and whether any was left out (past 100, or one HTTP does not allow: the
    API would refuse the whole check for it)."""
    usage = f'device_risk.{fn}() needs headers: [name, value] pairs in the order received, or a {{name: value}} mapping'
    if isinstance(headers, _MappingABC):
        items, ordered = list(headers.items()), False
    elif headers is None or isinstance(headers, (str, bytes, bytearray)):
        raise TouchqueConfigException(usage)
    else:
        try:
            items, ordered = list(headers), True
        except TypeError:
            raise TouchqueConfigException(usage) from None
    pairs: List[Tuple[str, str]] = []
    dropped = False
    for item in items:
        if isinstance(item, (str, bytes, bytearray)) or not isinstance(item, _SequenceABC) or len(item) != 2:
            raise TouchqueConfigException(f'device_risk.{fn}() headers must be [name, value] pairs')
        name = _text(item[0])
        if not name:
            raise TouchqueConfigException(f'device_risk.{fn}() header names must be non-empty strings')
        if item[1] is None or name.startswith(':'):
            # No value: no header. An HTTP/2 pseudo-header: method and url carry it, and :path has the query.
            continue
        value = _value_text(item[1])
        if value is None:
            raise TouchqueConfigException(f'device_risk.{fn}() header values must be strings')
        if not _TOKEN.match(name) or _NOT_IN_VALUE.search(value):
            dropped = True
            continue
        if name.strip().lower() in _BLANKED:
            value = ''  # never read, never sent
        pairs.append((name, value))
    if not ordered:
        # A multi-value mapping (Starlette's Headers) repeats a name: one field, joined as HTTP joins them.
        joined: Dict[str, str] = {}
        for name, value in pairs:
            earlier = joined.get(name)
            joined[name] = f'{earlier}, {value}' if earlier and value else earlier or value
        pairs = list(joined.items())
    # More is not a browser; the rest is left out, never an error.
    return pairs[:_MAX_HEADERS], ordered, dropped or len(pairs) > _MAX_HEADERS


def _fit_headers(body: Dict[str, Any], pairs: List[Tuple[str, str]], ordered: bool, dropped: bool) -> None:
    """Sets ``body['headers']``: names cut to 128 characters, values to 4096.
    A body still over 32 KB gets its longest values cut to one common length,
    so the few long headers shrink and the short ones stay whole. Names always
    fit; only a url or cipher list made long by escaping can crowd them out, so
    ``tls`` goes first, then ``url``, and the last headers only after that.
    ``body['truncated']`` is True when a header was left out or cut."""
    names = [_cut(name, _MAX_NAME) for name, _ in pairs]
    fields = dict(body)

    def size_with(cap: int, count: int = len(pairs), drop: int = 0) -> int:
        cut = [[name, _cut(value, cap)] for name, (_, value) in zip(names[:count], pairs)]
        truncated = dropped or count < len(pairs) or any(
            len(sent) < len(value) for (_, sent), (_, value) in zip(cut, pairs)) or any(
            len(name) < len(original) for name, (original, _) in zip(names, pairs))
        # The contract's order; drop 1 leaves out tls, 2 also the url.
        left_out = ('tls', 'url')[:drop]
        body.clear()
        body.update({'ip': fields['ip'], 'headers': cut if ordered else dict(cut)})
        body.update({key: fields[key] for key in ('method', 'url', 'httpVersion', 'tls') if key in fields and key not in left_out})
        if truncated:
            body['truncated'] = True
        # Serialized exactly as the HTTP client sends it.
        return len(json.dumps(body, separators=(',', ':')))

    if size_with(_MAX_VALUE) <= _MAX_BODY:
        return
    drop = 0  # 1: without tls, 2: without tls and the url
    while drop < 2 and size_with(0, drop=drop) > _MAX_BODY:
        drop += 1
    low, high = 0, _MAX_VALUE - 1
    while low < high:
        middle = (low + high + 1) // 2
        if size_with(middle, drop=drop) <= _MAX_BODY:
            low = middle
        else:
            high = middle - 1
    count = len(pairs)
    while size_with(low, count, drop) > _MAX_BODY and count:
        low, count = 0, count - 1


def _ip_out(ip: Any, fn: str) -> str:
    """One IPv4 or IPv6 address; an IPv4 visitor seen on a dual-stack socket
    (``::ffff:203.0.113.7``) goes as the IPv4 address, as Touchque's lists write it."""
    address = ip.strip() if isinstance(ip, str) else ''
    # A zone (fe80::1%eth0) means nothing outside your host.
    address = address.split('%', 1)[0]
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        hint = ' (behind a proxy, pass the address your proxy reports)' if fn == 'bot_check' else \
            " (pass ip= when your server does not see the visitor's address)"
        raise TouchqueConfigException(f"device_risk.{fn}() needs the visitor's ip: one IPv4 or IPv6 address{hint}") from None
    mapped = getattr(parsed, 'ipv4_mapped', None)
    return str(mapped) if mapped else address


def _method_out(method: Any, fn: str) -> Optional[str]:
    """The method as the API reads it (1 to 16 letters); anything else is left out."""
    if method is None:
        return None
    if not isinstance(method, str):
        raise TouchqueConfigException(f'device_risk.{fn}() method must be a string')
    method = method.strip()
    return method if _METHOD.match(method) else None


def _plain_host(authority: str) -> bool:
    """A host Touchque reads as it is: letters, digits, dots, hyphens and
    underscores, an IPv4 address, a port up to 65535. Anything else (the Host
    header is the visitor's) goes as the path alone, so an odd Host never makes
    the API refuse the check."""
    m = _PLAIN_AUTHORITY.match(authority)
    if not m or (m.group(2) and int(m.group(2)) > 65535):
        return False
    host = m.group(1)[:-1] if m.group(1).endswith('.') else m.group(1)
    labels = host.split('.')
    if any(label.lower().startswith('xn--') for label in labels):
        return False
    # A name that ends in a number is read as an IPv4 address: it must be one.
    last = labels[-1].lower()
    return not (last.isdigit() or re.match(r'0x[0-9a-f]*\Z', last)) or bool(_DOTTED_QUAD.match(host))


def _url_out(url: Any, fn: str) -> Optional[str]:
    """The host and the path only: the query string, the fragment and any
    user:password never leave your server. A path, or an http(s) URL (ws and
    wss read as http and https); anything else, or one over 4096 characters,
    is left out."""
    if url is None:
        return None
    if not isinstance(url, str):
        raise TouchqueConfigException(f'device_risk.{fn}() url must be a string')
    head = re.split('[?#]', url.strip(), maxsplit=1)[0]
    if head.startswith('/'):
        out = head
    else:
        m = re.match(r'(https?|wss?)://([^/]*)(/.*)?\Z', head, re.IGNORECASE | re.DOTALL)
        if not m:
            return None
        scheme = {'ws': 'http', 'wss': 'https'}.get(m.group(1).lower(), m.group(1).lower())
        authority = m.group(2).rpartition('@')[2]
        path = m.group(3) or ''
        out = f'{scheme}://{authority}{path}' if _plain_host(authority) else (path or '/')
    return out if len(out) <= _MAX_URL else None


def _http_version_out(version: Any) -> Optional[str]:
    """``1.0``, ``1.1``, ``2`` or ``3``; ``HTTP/1.1``, ``HTTP/2.0``, ``h2`` and ``h3`` are read as those.
    Anything else is left out: it may be what the visitor sent."""
    if isinstance(version, (int, float)) and not isinstance(version, bool):
        version = str(version)
    if not isinstance(version, str):
        return None
    key = version.strip().upper()
    return _HTTP_VERSIONS.get(key[5:] if key.startswith('HTTP/') else key)


def _tls_out(tls: Any, fn: str) -> Optional[Dict[str, str]]:
    """``ciphers`` and ``ja4`` only: no other key of the mapping is sent."""
    if tls is None:
        return None
    if not isinstance(tls, _MappingABC):
        raise TouchqueConfigException(f'device_risk.{fn}() tls must be {{"ciphers": ..., "ja4": ...}}')
    out = {}
    for key in ('ciphers', 'ja4'):
        value = tls.get(key)
        if value is None:
            continue
        if not isinstance(value, str):
            raise TouchqueConfigException(f'device_risk.{fn}() tls {key} must be a string')
        value = value.strip()
        if key == 'ciphers' and value:
            out[key] = _cut(value, _MAX_VALUE)  # the list the visitor offered can be long
        elif key == 'ja4' and value and len(value) <= _MAX_JA4:
            out[key] = value  # a longer one is not a JA4: left out
    return out or None


def bot_check_body(fn: str, ip: Any, headers: Any, method: Any = None, url: Any = None,
                   http_version: Any = None, tls: Any = None) -> Dict[str, Any]:
    """The ``POST /device-risk/bot-check`` body, checked before anything is sent."""
    body: Dict[str, Any] = {'ip': _ip_out(ip, fn)}
    pairs, ordered, dropped = _header_pairs(headers, fn)
    body['headers'] = None
    for key, value in (('method', _method_out(method, fn)), ('url', _url_out(url, fn)),
                       ('httpVersion', _http_version_out(http_version)), ('tls', _tls_out(tls, fn))):
        if value is not None:
            body[key] = value
    _fit_headers(body, pairs, ordered, dropped)
    return body


def _environ_str(environ: Mapping[str, Any], key: str) -> str:
    value = environ.get(key)
    return value if isinstance(value, str) else ''


def wsgi_request(environ: Any) -> Dict[str, Any]:
    """The visitor's address, headers (in the environ's order), method and URL from a WSGI environ."""
    if not isinstance(environ, _MappingABC):
        raise TouchqueConfigException('device_risk.bot_check_wsgi() needs the WSGI environ: request.environ (Flask), request.META (Django)')
    # wsgiref (Django's runserver) sets Content-Type: text/plain on a request that sent none.
    invented_type = _environ_str(environ, 'SERVER_SOFTWARE').startswith('WSGIServer/') and not environ.get('CONTENT_LENGTH')
    headers = []
    for key, value in environ.items():
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        if key.startswith('HTTP_') and len(key) > 5:
            name = key[5:]
        elif key in ('CONTENT_TYPE', 'CONTENT_LENGTH') and value:  # '' when the request had none
            if key == 'CONTENT_TYPE' and invented_type and value == 'text/plain':
                continue
            name = key
        else:
            continue
        # The environ keeps no spelling: HTTP_ACCEPT_LANGUAGE goes as accept-language.
        headers.append((name.replace('_', '-').lower(), value))
    url = None
    host = _environ_str(environ, 'HTTP_HOST') or _environ_str(environ, 'SERVER_NAME')
    if host:
        scheme = _environ_str(environ, 'wsgi.url_scheme') or 'http'
        # PEP 3333: the path is the request's bytes, percent-decoded, read as Latin-1.
        path = quote(_environ_str(environ, 'SCRIPT_NAME') + _environ_str(environ, 'PATH_INFO'), safe=_PATH_SAFE,
                     encoding='latin-1', errors='replace')
        url = f'{scheme}://{host}{path or "/"}'
    return {
        'ip': environ.get('REMOTE_ADDR'),
        'headers': headers,
        'method': environ.get('REQUEST_METHOD') if isinstance(environ.get('REQUEST_METHOD'), str) else None,
        'url': url,
    }


def asgi_request(scope: Any) -> Dict[str, Any]:
    """The visitor's address, headers (in the order received), method and URL from an ASGI scope."""
    if not isinstance(scope, _MappingABC) or scope.get('type') not in ('http', 'websocket'):
        raise TouchqueConfigException('device_risk.bot_check_asgi() needs an ASGI http or websocket scope: request.scope (Starlette, FastAPI)')
    headers = list(scope.get('headers') or ())
    client, server = scope.get('client'), scope.get('server')
    url = None
    host = next((_text(pair[1]) for pair in headers if isinstance(pair, (list, tuple)) and len(pair) == 2
                 and (_text(pair[0]) or '').lower() == 'host'), None)
    if not host and isinstance(server, (list, tuple)) and server and isinstance(server[0], str):
        host = server[0]
    if host:
        scheme = scope.get('scheme') if isinstance(scope.get('scheme'), str) and scope.get('scheme') else (
            'ws' if scope.get('type') == 'websocket' else 'http')
        raw_path = scope.get('raw_path')
        if isinstance(raw_path, (bytes, bytearray)):
            # As received, percent-encoding and all; a raw byte outside ASCII is percent-encoded.
            path = quote(bytes(raw_path).split(b'?', 1)[0], safe=_PATH_SAFE + '%')
        else:
            path = quote(scope.get('path') if isinstance(scope.get('path'), str) else '', safe=_PATH_SAFE, errors='replace')
        url = f'{scheme}://{host}{path or "/"}'
    return {
        'ip': client[0] if isinstance(client, (list, tuple)) and client and isinstance(client[0], str) else None,
        'headers': headers,
        'method': scope.get('method') if isinstance(scope.get('method'), str) else None,
        'url': url,
    }

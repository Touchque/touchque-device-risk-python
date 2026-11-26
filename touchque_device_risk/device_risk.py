"""Touchque Device Risk (a paid add-on, off until your workspace turns it on): a
visitor ID for every browser on your sign-up, password-reset, sign-in or
approval page.

The page identifies with ``@touchque/device-risk`` (``identify({ siteKey,
purpose })`` gives ``{ visitorId, requestId, confidence }``) and sends you the
requestId. Never trust the page's copy: read the identification here
(``get_event``) or check it for an account (``check``). Touchque keeps keyed
hashes only, with a key of your workspace alone, and its risk engine decides.

Every signal only ever asks for more: ``stepUp`` means an extra check on this
page (an emailed code, a passkey, a number-matched approval), never a refusal.
For sign-ins approved with Touchque, pass the requestId to ``login.request`` /
``risk.check`` of the ``touchque`` SDK as ``device_risk_request_id`` instead.
Collect it only on these pages and name it in your privacy notice.

With the script tag (device.js), the form arrives with ``touchque_request_id``::

    r = device_risk.check(request.form.get('touchque_request_id'), event='sign_in', external_username=email)

Pass it as it came. Missing, empty, made up or expired, it is still a verdict
(``report``: ``missing``, ``unknown``, ``expired``; the signal
``device_identification_missing``), never an exception: a page without the
tag, or with it blocked, only gets the visitor a step-up.
"""
import re
from typing import Any, Dict, Mapping, Optional

from .bot_check import BotCheckHeaders, BotCheckResult, asgi_request, bot_check_body, parse_device_risk_bot_check, wsgi_request
from .exceptions import TouchqueConfigException
from .http_client import HttpClient

#: The pages a device report may come from.
DEVICE_RISK_EVENTS = ('sign_in', 'sign_up', 'password_reset', 'approval')
#: What the page had sent: ``ok``, ``replayed``, or no usable identification.
DEVICE_RISK_REPORTS = ('ok', 'replayed', 'missing', 'unknown', 'expired', 'invalid')
#: How the visitor was recognised: its device-bound key, its first-party cookie, its stored id, its traits, or a first sight.
DEVICE_RISK_MATCHED_BY = ('key', 'fpc', 'sid', 'traits', 'new')
#: What ``activity()`` reports.
DEVICE_RISK_ACTIVITY_TYPES = ('payment_attempt', 'login_failed', 'not_found', 'forbidden', 'otp_sent', 'code_failed')
#: ``payment_attempt``: what the payment provider answered.
DEVICE_RISK_ACTIVITY_OUTCOMES = ('approved', 'declined', 'error')
#: The classes of a probed path (``not_found`` / ``forbidden``).
DEVICE_RISK_PATH_CLASSES = ('admin', 'wordpress', 'secrets', 'source', 'db_admin', 'debug', 'shell', 'other')
#: The abuse codes an activity can raise. New codes are added in minor versions.
DEVICE_RISK_ABUSE_SIGNALS = (
    'abuse_card_testing', 'abuse_card_shared', 'abuse_login_failures', 'abuse_probing', 'abuse_otp_pumping', 'abuse_code_guessing',
)
#: ``network['kind']``: the kind of network the address is on, and the values of ``search_events(network_kind=)``.
#: An open list: new kinds may be added in minor versions. Absent on older servers.
DEVICE_RISK_NETWORK_KINDS = (
    'residential', 'mobile_carrier', 'education', 'business', 'public_wifi', 'hosting', 'proxy', 'vpn', 'tor', 'relay', 'unknown',
)

_REQUEST_ID = re.compile(r'^dre_[A-Za-z0-9_-]{22}$')
_BIN = re.compile(r'^[0-9]{6,8}$')
_LAST4 = re.compile(r'^[0-9]{4}$')
_PHONE = re.compile(r'^\+?[0-9]{6,15}$')
_DIGITS_SPACES_DASHES = re.compile(r'^[0-9][0-9 -]*$')
_CARD_NUMBER_KEYS = ('number', 'pan', 'cardNumber', 'card_number')


def _dict_or_none(value: Any) -> Optional[Dict[str, Any]]:
    return value if isinstance(value, dict) else None


_VISITOR_MARKS = ('trusted', 'step_up')


def _visitor_of(raw: Any) -> Optional[Dict[str, Any]]:
    """The visitor as it came; a ``mark`` other than ``trusted`` or ``step_up`` reads as None (no mark applied)."""
    if not isinstance(raw, dict):
        return None
    if 'mark' not in raw:
        return raw
    return {**raw, 'mark': raw['mark'] if raw['mark'] in _VISITOR_MARKS else None}


def parse_device_risk_check(raw: Any) -> Dict[str, Any]:
    """Reads a ``POST /device-risk/check`` answer, failing toward asking:
    ``stepUp`` is True unless it says exactly False; junk signals are dropped."""
    body = raw if isinstance(raw, dict) else {}
    signals = []
    for s in body.get('signals') or []:
        if isinstance(s, dict) and isinstance(s.get('code'), str):
            item = {
                'code': s['code'],
                'text': s['text'] if isinstance(s.get('text'), str) else '',
                'strength': s['strength'] if s.get('strength') in ('passkey', 'none') else 'number_match',
            }
            if isinstance(s.get('enforced'), bool):
                item['enforced'] = s['enforced']
            if isinstance(s.get('evidence'), dict):
                item['evidence'] = s['evidence']
            signals.append(item)
    out = {
        'report': body.get('report') if body.get('report') in DEVICE_RISK_REPORTS else 'invalid',
        'requestId': body.get('requestId') if isinstance(body.get('requestId'), str) else None,
        'visitorId': body.get('visitorId') if isinstance(body.get('visitorId'), str) else None,
        'confidence': body.get('confidence') if isinstance(body.get('confidence'), (int, float)) and not isinstance(body.get('confidence'), bool) else None,
        # visitor.matchedBy: key, fpc (the first-party cookie), sid, traits or new. visitor.mark: the mark
        # actually applied (step_up always, trusted only on a key or id match, never by traits), else None;
        # visitor.status stays your admin's mark. Absent from older servers.
        'visitor': _visitor_of(body.get('visitor')),
        'counts': _dict_or_none(body.get('counts')),
        # "network" is passed through as the API answers it: the address as the risk engine saw it (the place,
        # never coordinates; None without an address): countryCode, region, city, accuracyKm, timeZone, asn,
        # asnOrg, type (isp | hosting | tor | relay: Apple's iCloud Private Relay | unknown), tor, hosting,
        # hostingProvider, proxy (on a public proxy list in the last 30 days: context, it counts little; absent on
        # older servers; the proxy list includes IP2Proxy LITE data available from https://lite.ip2location.com),
        # timezoneMismatch and, absent on older servers:
        # - kind (DEVICE_RISK_NETWORK_KINDS, an open list: new values may be added in minor versions), kindSource
        #   (address | network | mixed | network_open | name) and vpn (a VPN company's own address); None when
        #   not classified (an identification from before them);
        # - shared (many browsers used this address on your pages in 24 hours: context only), sharedVisitors24h
        #   and sharedAccounts24h ("at least": 1, 2, 5, 10, 100 or 1000) and lookAlikeMatching (False: this
        #   computer was recognised only by its own key, cookie or stored id); None when not counted, or when
        #   client_ip was another address than the one the browser identified from.
        'network': _dict_or_none(body.get('network')),
        # The visitor's counts: the risk engine's (accounts, sign-ups, countries, stored-id resets) and Touchque's identifications.
        'velocity': _dict_or_none(body.get('velocity')),
        # "bot", one answer to "a bot?", is passed through as the API answers it: result (detected | suspected |
        # not_detected), reasons (detected ones first: webdriver, headless, tool_<name> for each of the tools,
        # agent_verified; then suspected ones: pointer_synthetic, input_synthetic, agent_pace, zero_window,
        # headless_window, emulator, cdp, cdp_input (a mouse press with no pressure), input_no_focus (a click or
        # key into a page that was not in front), insert_text_bulk (text with no key pressed), scripted_click (a
        # form sent with no click or key), agent_unverified, agent_claimed; soft_gpu only next to another sign)
        # and, on servers since 2026-11-24 (absent on older ones): type (ai_agent: an AI agent or bot by its own
        # identity or its marks on the page, or a pause before every step; automation: a driven browser; script:
        # moved or typed like software in a browser that shows no driver; or null), tools (the automation tools
        # and AI agents whose marks were on the page: selenium, playwright, puppeteer, phantomjs, nightmare,
        # headless_chrome and, on servers since 2026-11-25, claude_agent (the Claude app's browser or Claude in
        # Chrome), comet_agent (Perplexity Comet), genspark_agent, browser_use, stagehand, skyvern), agent (null,
        # or provider, name, category ai_agent | ai_crawler | search_crawler, identity verified | unverified |
        # claimed: a Web Bot Auth signature checked against the provider's published keys, or the user agent
        # only) and input (insert_no_keys, uniform_keys, instant_keys, center_press, agent_pace). The AI agents'
        # tools and the reasons cdp_input, input_no_focus, insert_text_bulk and scripted_click come from servers
        # since 2026-11-25 (absent on older ones). New reasons and tools may be added in minor versions.
        'bot': _dict_or_none(body.get('bot')),
        # Once an account is named: did it use this device before? status known | likely | new | first,
        # visitorId (likely: the account's visitor it looks like), since (known: its first identification).
        # None before an account is named, or from an older server.
        'accountDevice': _dict_or_none(body.get('accountDevice')),
        # The suspect score, in shadow (it decides nothing yet): score 0-100, band low | medium | high |
        # critical, wouldDo allow | number_match | passkey | block, mode 'shadow', reasons [{ code, points,
        # by: server | site | page | brand, text }]. None from an older server.
        'suspect': _dict_or_none(body.get('suspect')),
        'signals': signals,
        'stepUp': body.get('stepUp') is not False,
        'wouldStepUp': body.get('wouldStepUp') is True,
        'requires': body.get('requires') if body.get('requires') in ('number_match', 'passkey') else 'none',
        'mode': 'enforce' if body.get('mode') == 'enforce' else 'shadow',
        # The engine's state for this check; 'unavailable' when the risk engine could not be reached and the verdict is a safe default.
        'engine': body.get('engine') if isinstance(body.get('engine'), str) else None,
    }
    if isinstance(body.get('caseCode'), str):
        out['caseCode'] = body['caseCode']
    return out


def parse_device_risk_activity(raw: Any) -> Dict[str, Any]:
    """Reads a ``POST /device-risk/activity`` answer: ``recorded`` only when it
    says exactly True, ``pathClass`` only when it is a known class, every
    string signal (new codes are added in minor versions)."""
    body = raw if isinstance(raw, dict) else {}
    out: Dict[str, Any] = {
        'recorded': body.get('recorded') is True,
        'visitorId': body.get('visitorId') if isinstance(body.get('visitorId'), str) else None,
    }
    if body.get('pathClass') in DEVICE_RISK_PATH_CLASSES:
        out['pathClass'] = body['pathClass']
    out['signals'] = [s for s in (body.get('signals') if isinstance(body.get('signals'), list) else []) if isinstance(s, str) and s]
    return out


def _looks_like_card_number(value: Any) -> bool:
    """12 or more digits, spaces and dashes aside: a card number, never sent."""
    return (isinstance(value, str) and bool(_DIGITS_SPACES_DASHES.match(value.strip()))
            and sum(ch.isdigit() for ch in value) >= 12)


def _card_value(card: Any) -> Dict[str, str]:
    """Checks a card before anything is sent: ``{'bin', 'last4'}`` only, never
    the card number. Returns exactly those two keys, so no other field of the
    mapping leaves your server."""
    if not isinstance(card, Mapping):
        if _looks_like_card_number(card) or (isinstance(card, int) and not isinstance(card, bool) and len(str(abs(card))) >= 12):
            raise TouchqueConfigException('device_risk.activity() never takes a card number: send card as {"bin", "last4"}')
        raise TouchqueConfigException('device_risk.activity() card must be {"bin": 6 to 8 digits, "last4": 4 digits}')
    if any(card.get(k) is not None for k in _CARD_NUMBER_KEYS) or _looks_like_card_number(card.get('bin')) \
            or _looks_like_card_number(card.get('last4')):
        raise TouchqueConfigException('device_risk.activity() never takes a card number: send card as {"bin", "last4"}')
    bin_, last4 = card.get('bin'), card.get('last4')
    if not isinstance(bin_, str) or not _BIN.match(bin_) or not isinstance(last4, str) or not _LAST4.match(last4):
        raise TouchqueConfigException('device_risk.activity() card must be {"bin": 6 to 8 digits, "last4": 4 digits}')
    return {'bin': bin_, 'last4': last4}


class DeviceRisk:
    def __init__(self, http: HttpClient):
        self._http = http

    def check(
        self,
        request_id: Any = None,
        event: str = 'sign_in',
        external_username: Optional[str] = None,
        client_ip: Optional[str] = None,
        device_risk: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Checks the page's identification for an account: binds it (one
        account per identification, 15 minutes) and asks the risk engine. Pass
        the form field as it came: None, empty or made up is still a verdict
        (``report``: ``missing``, ``unknown``), never an exception. 409
        ``device_risk_off`` until your workspace turns Device risk on.

        :param request_id: the ``touchque_request_id`` form field (the script tag), or ``identify()``'s requestId.
        :param event: ``sign_in``, ``sign_up``, ``password_reset`` or ``approval``.
        :param external_username: the account the page is for, when there is one.
        :param client_ip: the end user's address (default: where the browser identified from).
        :param device_risk: instead of request_id, the page's report (``collect()``).

        The answer's ``network`` and ``bot`` come as the API sends them. On
        servers that send them, ``network['kind']`` (``DEVICE_RISK_NETWORK_KINDS``)
        is the kind of network the address is on and ``network['shared']``
        whether many browsers used it on your pages in 24 hours; ``bot['tools']``
        names the automation tools and AI agents (``claude_agent``,
        ``comet_agent``...) whose marks were on the page.

        Example::

            r = device_risk.check(request.form.get('touchque_request_id'), event='sign_up', external_username=email, client_ip=ip)
            if r['stepUp']:
                ask_for_email_code()   # never refuse on it alone
        """
        if event not in DEVICE_RISK_EVENTS:
            raise TouchqueConfigException(f"device_risk.check() event must be one of {', '.join(DEVICE_RISK_EVENTS)}")
        payload: Dict[str, Any] = {}
        if isinstance(request_id, str) and request_id:
            payload['requestId'] = request_id[:64]
        elif isinstance(device_risk, str) and device_risk:
            payload['deviceRisk'] = device_risk
        payload['event'] = event
        if external_username:
            payload['externalUsername'] = external_username
        if client_ip:
            payload['clientIp'] = client_ip
        return parse_device_risk_check(self._http.post('/device-risk/check', payload))

    def search_events(self, from_: Optional[str] = None, to: Optional[str] = None, signal: Optional[str] = None,
                      step_up: Optional[bool] = None, kind: Optional[str] = None, origin: Optional[str] = None,
                      ip: Optional[str] = None, account: Optional[str] = None, visitor_id: Optional[str] = None,
                      request_id: Optional[str] = None, cursor: Optional[str] = None, limit: Optional[int] = None,
                      *, network_kind: Optional[str] = None, shared: Optional[bool] = None) -> Dict[str, Any]:
        """Your workspace's identifications, newest first, one page at a time:
        a date range (``from_``/``to``: ``YYYY-MM-DD`` or ISO times; 7 days by
        default, at most 90, within your retention) and any of the filters.
        ``ip`` is an address or a CIDR range and is never returned. Pass
        ``nextCursor`` back as ``cursor`` until it is ``None``; do not page by
        moving the dates. A search that would read too much is a 422
        ``search_too_broad``: narrow the range or add a filter.

        ``network_kind`` (one of ``DEVICE_RISK_NETWORK_KINDS``, sent as
        ``networkKind``) matches only identifications classified since the
        kind of network exists: older ones never match. ``shared=True`` finds
        the identifications whose own address was shared (many browsers on
        your pages in 24 hours), ``shared=False`` the ones counted and not
        shared; one that was not counted matches neither. Older servers
        ignore both.

        Returns ``{ events, nextCursor, from, to }``; each event may carry
        ``suspect`` (the suspect score, shadow) and ``network`` (with
        ``kind`` and ``shared`` from servers that send them).

        Example::

            cursor = None
            while True:
                page = device_risk.search_events(signal='device_tampered', cursor=cursor)
                for e in page['events']:
                    print(e['at'], e['visitorId'], e['caseCode'])
                cursor = page['nextCursor']
                if not cursor:
                    break
        """
        if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100):
            raise TouchqueConfigException('device_risk.search_events() limit must be 1 to 100')
        params: Dict[str, Any] = {}
        for key, value in (('from', from_), ('to', to), ('signal', signal), ('kind', kind), ('origin', origin), ('ip', ip),
                           ('account', account), ('visitorId', visitor_id), ('requestId', request_id),
                           ('networkKind', network_kind), ('cursor', cursor)):
            if isinstance(value, str) and value:
                params[key] = value
        if isinstance(step_up, bool):
            params['stepUp'] = 'true' if step_up else 'false'
        if isinstance(shared, bool):
            params['shared'] = 'true' if shared else 'false'
        if limit is not None:
            params['limit'] = limit
        raw = self._http.get('/device-risk/events', params) or {}
        cursor_out = raw.get('nextCursor')
        return {
            'events': raw.get('events') if isinstance(raw.get('events'), list) else [],
            'nextCursor': cursor_out if isinstance(cursor_out, str) and cursor_out else None,
            'from': raw.get('from') or '',
            'to': raw.get('to') or '',
        }

    def get_event(self, request_id: str) -> Dict[str, Any]:
        """The trusted identification behind a request_id: the visitor, how sure,
        what the page showed, the risk engine's verdict, ``network`` and
        ``bot`` (the same shape as in ``check``'s answer), ``accountDevice`` and
        ``suspect`` (from servers that send them). Read-only.
        ``visitor['mark']`` is the mark actually applied (see ``check``)."""
        if not isinstance(request_id, str) or not _REQUEST_ID.match(request_id):
            raise TouchqueConfigException('device_risk.get_event() needs a request_id (dre_...)')
        return self._http.get(f'/device-risk/events/{request_id}')

    def activity(
        self,
        type: str,
        *,
        request_id: Any = None,
        visitor_id: Optional[str] = None,
        client_ip: Optional[str] = None,
        external_username: Optional[str] = None,
        outcome: Optional[str] = None,
        card: Optional[Mapping[str, str]] = None,
        phone: Optional[str] = None,
        path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Reports what a visitor did that your server saw: a card payment, a
        failed sign-in, a probed path, an SMS code sent, a wrong coupon code.
        Touchque counts it per visitor and per network over an hour (a card on
        several accounts: a day) and answers the abuse codes it raised; for 24
        hours the visitor's next identifications and checks carry them and the
        suspect score weighs them (shadow: they decide nothing on their own).

        :param type: ``payment_attempt``, ``login_failed``, ``not_found``, ``forbidden``, ``otp_sent`` or ``code_failed``.
        :param request_id: the page's identification (the ``touchque_request_id`` field as it came).
        :param visitor_id: or the visitor (``tqv_...``).
        :param client_ip: the visitor's address (its network is counted); required when neither id is known.
        :param external_username: the account it was for (at most 255 characters).
        :param outcome: ``payment_attempt``: ``approved``, ``declined`` or ``error``.
        :param card: ``payment_attempt``: ``{'bin': 6 to 8 digits, 'last4': 4 digits}``. A card
            number is refused here, before anything is sent.
        :param phone: ``otp_sent``: the number the code went to (``+`` and 6 to 15 digits).
        :param path: ``not_found`` / ``forbidden``: the path asked for (only its class is counted).

        Returns ``{ recorded, visitorId, pathClass?, signals }``.

        Example::

            a = device_risk.activity('payment_attempt', request_id=form.get('touchque_request_id'),
                                     client_ip=ip, outcome='declined', card={'bin': '424242', 'last4': '4242'})
            if 'abuse_card_testing' in a['signals']:
                stop_taking_cards()   # your call
        """
        if type not in DEVICE_RISK_ACTIVITY_TYPES:
            raise TouchqueConfigException(f"device_risk.activity() type must be one of {', '.join(DEVICE_RISK_ACTIVITY_TYPES)}")
        card_out = _card_value(card) if card is not None else None
        if outcome is not None and outcome not in DEVICE_RISK_ACTIVITY_OUTCOMES:
            raise TouchqueConfigException(f"device_risk.activity() outcome must be one of {', '.join(DEVICE_RISK_ACTIVITY_OUTCOMES)}")
        if phone is not None and (not isinstance(phone, str) or not _PHONE.match(phone)):
            raise TouchqueConfigException('device_risk.activity() phone must be + and 6 to 15 digits')
        if path is not None and (not isinstance(path, str) or len(path) > 2048):
            raise TouchqueConfigException('device_risk.activity() path must be a string of at most 2048 characters')
        if external_username is not None and (not isinstance(external_username, str) or len(external_username) > 255):
            raise TouchqueConfigException('device_risk.activity() external_username must be a string of at most 255 characters')
        rid = request_id[:64] if isinstance(request_id, str) and request_id else None
        vid = visitor_id if isinstance(visitor_id, str) and visitor_id else None
        ip = client_ip if isinstance(client_ip, str) and client_ip else None
        if not rid and not vid and not ip:
            raise TouchqueConfigException('device_risk.activity() needs the visitor: request_id, visitor_id or client_ip')
        payload: Dict[str, Any] = {'type': type}
        for key, value in (('requestId', rid), ('visitorId', vid), ('clientIp', ip), ('externalUsername', external_username),
                           ('outcome', outcome), ('card', card_out), ('phone', phone), ('path', path)):
            if value:
                payload[key] = value
        return parse_device_risk_activity(self._http.post('/device-risk/activity', payload))

    def bot_check(
        self,
        ip: str,
        headers: BotCheckHeaders,
        method: Optional[str] = None,
        url: Optional[str] = None,
        http_version: Optional[str] = None,
        tls: Optional[Mapping[str, str]] = None,
    ) -> BotCheckResult:
        """Checks one request to your server for bots, for the ones that never
        run a page's JavaScript (ChatGPT-User, GPTBot, Meta's crawlers, curl,
        scripts): which bot it is, whether that identity is proven, and what
        Touchque would do. Touchque answers from its own data and never logs or
        stores header values; when it cannot check something the answer says
        so, never a guess. Its own budget per workspace (429 past it).

        What the visitor sent never raises: past 100 headers the rest is left
        out, a name is cut to 128 characters, a value to 4096, a body over 32 KB
        has its longest values cut, and ``"truncated": true`` tells Touchque so.
        Only what your code passes wrong (no address, a wrong shape) raises
        ``TouchqueConfigException``.

        :param ip: the visitor's IPv4 or IPv6 address, as your server saw it (required).
        :param headers: the request's headers as [name, value] pairs in the order received (the order is
            kept; ``[]`` for a request that had none), or a {name: value} mapping (sent as an object:
            order unknown). A header whose value is None is left out. Authorization, Cookie,
            Proxy-Authorization, X-Api-Key and Set-Cookie are sent with empty values.
        :param method: the request's method, e.g. ``GET`` (one that is not 1 to 16 letters is left out).
        :param url: the URL asked for, or its path. Only the host and the path are sent: never the query string.
        :param http_version: only when your edge tells you the visitor's HTTP version: ``1.0``, ``1.1``,
            ``2`` or ``3`` (``HTTP/1.1``, ``h2`` read as those; anything else is left out). Never your
            server's own protocol: behind a proxy that is the proxy's connection.
        :param tls: what your edge saw of the visitor's TLS: ``{'ciphers': ..., 'ja4': ...}``; no other key is sent.

        Returns ``{ bot, network, suggestion, rulesVersion }``. ``bot['identity']`` ``unverified`` is a
        spoofed name: the request claims a bot whose operator publishes a way to check it, and the check
        failed. ``suggestion`` (``allow``, ``block``, ``challenge``) is advice in shadow: Touchque never
        enforces it, your code decides. A category or field Touchque adds later comes through as it is.

        Example::

            r = device_risk.bot_check(ip, list(request.headers.items()), method=request.method, url=request.url)
            if r['bot']['identity'] == 'unverified':
                log.warning('Spoofed bot: %s (%s)', r['bot']['name'], r['bot']['rule'])
        """
        return self._bot_check('bot_check', ip, headers, method, url, http_version, tls)

    def bot_check_wsgi(
        self,
        environ: Mapping[str, Any],
        *,
        ip: Optional[str] = None,
        http_version: Optional[str] = None,
        tls: Optional[Mapping[str, str]] = None,
    ) -> BotCheckResult:
        """``bot_check()`` for the request behind a WSGI environ: Flask's
        ``request.environ``, Django's ``request.META``. The headers go in the
        environ's order (the order received, on the usual servers), named in
        lower case (the environ keeps no spelling); the address is
        ``REMOTE_ADDR``, the URL the host and path. The server's own protocol
        is not sent: behind a proxy it is the proxy's, not the visitor's.

        :param environ: the WSGI environ.
        :param ip: the visitor's address when ``REMOTE_ADDR`` is your proxy's (as your proxy reports it).
        :param http_version: what your edge saw (``1.0``, ``1.1``, ``2``, ``3``), when it tells you.
        :param tls: what your edge saw: ``{'ciphers': ..., 'ja4': ...}``.

        Example::

            r = device_risk.bot_check_wsgi(request.environ)   # Django: request.META
        """
        r = wsgi_request(environ)
        return self._bot_check('bot_check_wsgi', ip if ip is not None else r['ip'], r['headers'], r['method'], r['url'],
                               http_version, tls)

    def bot_check_asgi(
        self,
        scope: Mapping[str, Any],
        *,
        ip: Optional[str] = None,
        http_version: Optional[str] = None,
        tls: Optional[Mapping[str, str]] = None,
    ) -> BotCheckResult:
        """``bot_check()`` for the request behind an ASGI scope: Starlette's or
        FastAPI's ``request.scope`` (http or websocket). The headers go in the
        order received; the address is the scope's ``client``, the URL the
        host and path. The scope's ``http_version`` is not sent: behind a
        proxy it is the proxy's, not the visitor's. The call blocks: from an
        ``async def`` endpoint, run it in a thread
        (``await run_in_threadpool(device_risk.bot_check_asgi, request.scope)``).

        :param scope: the ASGI scope.
        :param ip: the visitor's address when the scope's client is your proxy's.
        :param http_version: what your edge saw (``1.0``, ``1.1``, ``2``, ``3``), when it tells you.
        :param tls: what your edge saw: ``{'ciphers': ..., 'ja4': ...}``.
        """
        r = asgi_request(scope)
        return self._bot_check('bot_check_asgi', ip if ip is not None else r['ip'], r['headers'], r['method'], r['url'],
                               http_version, tls)

    def _bot_check(self, fn: str, ip: Any, headers: Any, method: Any, url: Any, http_version: Any, tls: Any) -> BotCheckResult:
        body = bot_check_body(fn, ip, headers, method, url, http_version, tls)
        return parse_device_risk_bot_check(self._http.post('/device-risk/bot-check', body))

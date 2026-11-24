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

_REQUEST_ID = re.compile(r'^dre_[A-Za-z0-9_-]{22}$')
_BIN = re.compile(r'^[0-9]{6,8}$')
_LAST4 = re.compile(r'^[0-9]{4}$')
_PHONE = re.compile(r'^\+?[0-9]{6,15}$')
_DIGITS_SPACES_DASHES = re.compile(r'^[0-9][0-9 -]*$')
_CARD_NUMBER_KEYS = ('number', 'pan', 'cardNumber', 'card_number')


def _dict_or_none(value: Any) -> Optional[Dict[str, Any]]:
    return value if isinstance(value, dict) else None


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
        # visitor.matchedBy: key, fpc (the first-party cookie), sid, traits or new.
        'visitor': _dict_or_none(body.get('visitor')),
        'counts': _dict_or_none(body.get('counts')),
        # The address (never coordinates), the visitor's counts, one answer to "a bot?" (detected | suspected | not_detected).
        'network': _dict_or_none(body.get('network')),
        'velocity': _dict_or_none(body.get('velocity')),
        # "bot" is passed through as the API answers it: result (detected | suspected | not_detected), reasons
        # (detected ones first, then suspected: webdriver, headless, pointer_synthetic, zero_window, soft_gpu,
        # tool_<name>, agent_verified, input_synthetic, agent_pace, cdp, agent_unverified, agent_claimed) and,
        # on servers since 2026-11-24 (absent on older ones): type (ai_agent: an AI agent or bot by its own
        # identity, or a pause before every step; automation: a driven browser; script: moved or typed like
        # software in a browser that shows no driver; or null), tools (automation tools whose marks were on
        # the page: selenium, playwright, puppeteer, phantomjs, nightmare, headless_chrome), agent (null, or
        # provider, name, category ai_agent | ai_crawler | search_crawler, identity verified | unverified |
        # claimed: a Web Bot Auth signature checked against the provider's published keys, or the user agent
        # only) and input (insert_no_keys, uniform_keys, instant_keys, center_press, agent_pace).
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
                      request_id: Optional[str] = None, cursor: Optional[str] = None, limit: Optional[int] = None) -> Dict[str, Any]:
        """Your workspace's identifications, newest first, one page at a time:
        a date range (``from_``/``to``: ``YYYY-MM-DD`` or ISO times; 7 days by
        default, at most 90, within your retention) and any of the filters.
        ``ip`` is an address or a CIDR range and is never returned. Pass
        ``nextCursor`` back as ``cursor`` until it is ``None``; do not page by
        moving the dates. A search that would read too much is a 422
        ``search_too_broad``: narrow the range or add a filter.

        Returns ``{ events, nextCursor, from, to }``; each event may carry
        ``suspect`` (the suspect score, shadow).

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
                           ('account', account), ('visitorId', visitor_id), ('requestId', request_id), ('cursor', cursor)):
            if isinstance(value, str) and value:
                params[key] = value
        if isinstance(step_up, bool):
            params['stepUp'] = 'true' if step_up else 'false'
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
        what the page showed, the risk engine's verdict, ``accountDevice`` and
        ``suspect`` (from servers that send them). Read-only."""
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

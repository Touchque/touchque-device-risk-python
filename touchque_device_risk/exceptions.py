"""Exceptions: the same names and behaviour as in the ``touchque`` SDK, so code
that already catches Touchque exceptions reads these the same way."""
from typing import Optional, Dict, Any


class TouchqueException(Exception):
    def __init__(self, message: str, data: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.data = data


class TouchqueAPIException(TouchqueException):
    """Raised when the API returns an error response (status >= 400)."""

    def __init__(
        self,
        message: str,
        status: Optional[int] = None,
        code: Optional[str] = None,
        reason: Optional[str] = None,
        attempts_left: Optional[int] = None,
        retry_after: Optional[int] = None,
        data: Optional[Dict[str, Any]] = None,
        case_code: Optional[str] = None,
        request_id: Optional[str] = None,
    ):
        super().__init__(message, data=data)
        #: HTTP status code (e.g. 404, 409, 429).
        self.status = status
        #: Machine-readable error code (e.g. "device_risk_off", "card_number_not_allowed").
        self.code = code
        #: Why, when the API says it.
        self.reason = reason
        #: Kept for parity with the ``touchque`` SDK; None for Device risk calls.
        self.attempts_left = attempts_left
        #: Seconds to wait before retrying (429).
        self.retry_after = retry_after
        #: The code to show the user ("Tell support: 7K2-P9Q-XMB"): a refusal's "Why?"
        #: case code (``K7P-2QX``), or a 5xx answer's error code (9 characters,
        #: XXX-XXX-XXX); your team opens it in the dashboard. ``None`` when the answer
        #: has none.
        self.case_code = case_code
        #: The call's ``X-Request-Id`` (Touchque's answer header, else a 5xx body's, else
        #: the one sent): log it; your team can search it in the dashboard.
        self.request_id = request_id


class TouchqueFeatureException(TouchqueAPIException):
    """The organization behind your workspace cannot use this feature here (HTTP 403).

    ``reason``:

    - ``not_in_plan`` -- not in its plan (``feature_not_in_plan``): Touchque
      turns modules on, so ask Touchque support (support.touchque.com);
    - ``read_only`` -- being turned off (``feature_read_only``): reads still work
      for 14 days, changes are refused;
    - ``off`` -- switched off on this Touchque deployment (``feature_off``).

    ``feature`` is the catalog id (``device_risk``). A subclass of
    TouchqueAPIException, so existing ``except`` blocks still catch it; catch
    one of the three subclasses to tell them apart.
    """

    reason_code = ''

    def __init__(self, message: str, **kwargs: Any):
        super().__init__(message, **kwargs)
        data = self.data or {}
        #: The catalog id of the feature (``device_risk``), or None.
        self.feature: Optional[str] = data.get('feature') if isinstance(data.get('feature'), str) else None
        #: ``not_in_plan``, ``read_only`` or ``off``.
        self.feature_reason = self.reason_code


class TouchqueFeatureNotInPlanException(TouchqueFeatureException):
    """``feature_not_in_plan``: the feature is not in the organization's plan."""
    reason_code = 'not_in_plan'


class TouchqueFeatureReadOnlyException(TouchqueFeatureException):
    """``feature_read_only``: the feature is being turned off; reads work, changes are refused."""
    reason_code = 'read_only'


class TouchqueFeatureOffException(TouchqueFeatureException):
    """``feature_off``: the feature is switched off on this Touchque deployment."""
    reason_code = 'off'


_FEATURE_ERRORS = {
    'feature_not_in_plan': TouchqueFeatureNotInPlanException,
    'feature_read_only': TouchqueFeatureReadOnlyException,
    'feature_off': TouchqueFeatureOffException,
}


def api_exception(message: str, **kwargs: Any) -> TouchqueAPIException:
    """The exception for an error answer: a feature exception for the three feature codes, else TouchqueAPIException."""
    data = kwargs.get('data') or {}
    cls = _FEATURE_ERRORS.get(data.get('error')) if isinstance(data, dict) else None
    return (cls or TouchqueAPIException)(message, **kwargs)


class TouchqueNetworkException(TouchqueException):
    """Raised when the request never reached the API (DNS, connection, timeout)."""

    def __init__(self, message: str, data: Optional[Dict[str, Any]] = None, request_id: Optional[str] = None):
        super().__init__(message, data=data)
        #: The ``X-Request-Id`` the SDK sent: log it.
        self.request_id = request_id


class TouchqueConfigException(TouchqueException):
    """Raised when configuration is invalid or a call's input is a bug in your
    code (a wrong event, a card number), before any request is sent."""
    pass

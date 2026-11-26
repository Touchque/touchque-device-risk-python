"""Touchque Device Risk: the Python server SDK.

    from touchque_device_risk import TouchqueDeviceRisk

    device_risk = TouchqueDeviceRisk()   # TQ_API_KEY, TQ_API_SECRET from the environment
    r = device_risk.check(form.get('touchque_request_id'), event='sign_up', external_username=email, client_ip=ip)
    if r['stepUp']:
        ask_for_email_code()   # never refuse on it alone

The browser side is ``@touchque/device-risk`` (the script tag or identify()).
"""
from .bot_check import (
    BotCheckBot,
    BotCheckNetwork,
    BotCheckReason,
    BotCheckResult,
    DEVICE_RISK_BOT_CATEGORIES,
    DEVICE_RISK_BOT_CHECK_BLANKED_HEADERS,
    DEVICE_RISK_BOT_CONFIDENCES,
    DEVICE_RISK_BOT_IDENTITIES,
    DEVICE_RISK_BOT_RESULTS,
    DEVICE_RISK_BOT_SUGGESTIONS,
    DEVICE_RISK_BOT_VERIFIED_BY,
    parse_device_risk_bot_check,
)
from .config import Config, DEFAULT_BASE_URL
from .client import TouchqueDeviceRisk
from .device_risk import (
    DeviceRisk,
    DEVICE_RISK_ABUSE_SIGNALS,
    DEVICE_RISK_ACTIVITY_OUTCOMES,
    DEVICE_RISK_ACTIVITY_TYPES,
    DEVICE_RISK_EVENTS,
    DEVICE_RISK_MATCHED_BY,
    DEVICE_RISK_NETWORK_KINDS,
    DEVICE_RISK_PATH_CLASSES,
    DEVICE_RISK_REPORTS,
    parse_device_risk_activity,
    parse_device_risk_check,
)
from .exceptions import (
    TouchqueException,
    TouchqueAPIException,
    TouchqueFeatureException,
    TouchqueFeatureNotInPlanException,
    TouchqueFeatureReadOnlyException,
    TouchqueFeatureOffException,
    TouchqueNetworkException,
    TouchqueConfigException,
)
from .http_client import SDK_VERSION
from .webhook import DeviceRiskWebhookEvents

__version__ = SDK_VERSION

__all__ = [
    'TouchqueDeviceRisk',
    'DeviceRisk',
    'Config',
    'DEFAULT_BASE_URL',
    'DEVICE_RISK_EVENTS',
    'DEVICE_RISK_REPORTS',
    'DEVICE_RISK_MATCHED_BY',
    'DEVICE_RISK_NETWORK_KINDS',
    'DEVICE_RISK_ACTIVITY_TYPES',
    'DEVICE_RISK_ACTIVITY_OUTCOMES',
    'DEVICE_RISK_PATH_CLASSES',
    'DEVICE_RISK_ABUSE_SIGNALS',
    'DEVICE_RISK_BOT_RESULTS',
    'DEVICE_RISK_BOT_CATEGORIES',
    'DEVICE_RISK_BOT_IDENTITIES',
    'DEVICE_RISK_BOT_VERIFIED_BY',
    'DEVICE_RISK_BOT_CONFIDENCES',
    'DEVICE_RISK_BOT_SUGGESTIONS',
    'DEVICE_RISK_BOT_CHECK_BLANKED_HEADERS',
    'BotCheckResult',
    'BotCheckBot',
    'BotCheckNetwork',
    'BotCheckReason',
    'parse_device_risk_check',
    'parse_device_risk_activity',
    'parse_device_risk_bot_check',
    'DeviceRiskWebhookEvents',
    'TouchqueException',
    'TouchqueAPIException',
    'TouchqueFeatureException',
    'TouchqueFeatureNotInPlanException',
    'TouchqueFeatureReadOnlyException',
    'TouchqueFeatureOffException',
    'TouchqueNetworkException',
    'TouchqueConfigException',
    '__version__',
]

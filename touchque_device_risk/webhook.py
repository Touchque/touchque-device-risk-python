"""Device risk webhook event names."""


class DeviceRiskWebhookEvents:
    """``event`` values of Touchque's event webhooks that are about Device risk
    (same ``callbackUrl`` as your other Touchque webhooks). Verify the
    webhook's signature with the ``touchque`` SDK first. Ignore types you do
    not know."""
    #: An identification or a check raised a signal that asks for more (enforced or in shadow). Never a trait.
    DEVICE_RISK_SIGNAL = 'DEVICE_RISK_SIGNAL'
    #: An alert rule of the workspace went off (a sign-up burst, many accounts, a tampered-browser spike).
    DEVICE_RISK_ALERT = 'DEVICE_RISK_ALERT'

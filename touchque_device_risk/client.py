from typing import Optional

from .config import Config
from .device_risk import DeviceRisk
from .http_client import HttpClient


class TouchqueDeviceRisk(DeviceRisk):
    """
    The Touchque Device Risk client: ``check``, ``get_event``,
    ``search_events``, ``activity`` and ``bot_check`` (with ``bot_check_wsgi``
    and ``bot_check_asgi``), signed with your Touchque API key and secret (the
    same key your other Touchque SDKs use).

        # .env: TQ_API_KEY=tq_...  TQ_API_SECRET=...
        device_risk = TouchqueDeviceRisk()                                    # from the environment
        device_risk = TouchqueDeviceRisk(Config(api_key=..., api_secret=...))  # explicit
    """

    def __init__(self, config: Optional[Config] = None):
        self.config = config or Config()
        super().__init__(HttpClient(self.config))

    def __repr__(self) -> str:
        return f'TouchqueDeviceRisk({self.config!r})'

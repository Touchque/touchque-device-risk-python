"""A feature the workspace's organization cannot use comes back as a typed
exception with the feature's id, still a TouchqueAPIException. Same
scenarios as the Node SDK, against the shared fake Touchque API."""
import pytest

from touchque_device_risk import (
    Config, TouchqueAPIException, TouchqueDeviceRisk, TouchqueFeatureException, TouchqueFeatureNotInPlanException,
    TouchqueFeatureOffException, TouchqueFeatureReadOnlyException,
)
from .fake_api import fake_api  # noqa: F401 (fixture)


@pytest.fixture
def dr(fake_api):
    return TouchqueDeviceRisk(Config(api_key='tq_test_key', api_secret='test_secret', base_url=fake_api.base_url))


@pytest.mark.parametrize('code,cls,reason', [
    ('feature_not_in_plan', TouchqueFeatureNotInPlanException, 'not_in_plan'),
    ('feature_read_only', TouchqueFeatureReadOnlyException, 'read_only'),
    ('feature_off', TouchqueFeatureOffException, 'off'),
])
def test_each_feature_refusal_has_its_own_exception(dr, fake_api, code, cls, reason):
    fake_api.opts(featureRefused=code, feature='device_risk')
    with pytest.raises(cls) as e:
        dr.check('dre_' + 'a' * 22)
    assert isinstance(e.value, TouchqueFeatureException) and isinstance(e.value, TouchqueAPIException)
    assert e.value.status == 403 and e.value.feature == 'device_risk' and e.value.feature_reason == reason


def test_other_refusals_stay_plain_api_exceptions(dr):
    with pytest.raises(TouchqueAPIException) as e:
        dr.get_event('dre_unknownaaaaaaaaaaaaaaa')
    assert e.value.status == 404 and not isinstance(e.value, TouchqueFeatureException)

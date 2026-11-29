"""Unit tests for TrustManager permanent, temporary, expired, and restricted states."""

from datetime import timedelta

import pytest

from usb_guardian.database.models import TrustedDeviceRecord
from usb_guardian.utils.constants import (
    TRUST_BLOCKED,
    TRUST_RESTRICTED,
    TRUST_TEMPORARY,
    TRUST_TRUSTED,
    TRUST_UNKNOWN,
)
from usb_guardian.utils.helpers import utc_now


def test_unknown_by_default_and_permanent_trust_lifecycle(core_stack):
    dev_mgr = core_stack["dev_mgr"]
    trust_mgr = core_stack["trust_mgr"]

    device, *_ = dev_mgr.register_raw_device(
        {
            "vendor_id": "0951",
            "product_id": "1666",
            "manufacturer": "Kingston",
            "product": "DataTraveler",
            "serial": "KT1122334455",
        }
    )

    assert trust_mgr.evaluate_trust(device.fingerprint).state == TRUST_UNKNOWN

    trust_mgr.grant_permanent_trust(device, label="Admin Drive")
    assert trust_mgr.evaluate_trust(device.fingerprint).state == TRUST_TRUSTED

    trust_mgr.revoke_trust(device.fingerprint)
    assert trust_mgr.evaluate_trust(device.fingerprint).state == TRUST_UNKNOWN


def test_missing_serial_cannot_receive_permanent_trust(core_stack):
    dev_mgr = core_stack["dev_mgr"]
    trust_mgr = core_stack["trust_mgr"]

    device, *_ = dev_mgr.register_raw_device(
        {
            "vendor_id": "058f",
            "product_id": "6387",
            "serial": "",
            "bus_port": "1-3",
        }
    )

    with pytest.raises(ValueError, match="complete hardware identity"):
        trust_mgr.grant_permanent_trust(device)

    # Temporary bounded trust is still explicitly available if policy permits
    temp = trust_mgr.grant_temporary_trust(device, duration_minutes=15)
    assert temp.authorization_type == "temporary"
    assert trust_mgr.evaluate_trust(device.fingerprint).state == TRUST_TEMPORARY


def test_expired_temporary_trust_reverts_to_unknown(core_stack):
    repo = core_stack["repo"]
    dev_mgr = core_stack["dev_mgr"]
    trust_mgr = core_stack["trust_mgr"]

    device, *_ = dev_mgr.register_raw_device(
        {
            "vendor_id": "0781",
            "product_id": "5581",
            "serial": "SN9988776655",
        }
    )

    past_iso = (utc_now() - timedelta(minutes=5)).isoformat(timespec="seconds")
    repo.upsert_trusted_device(
        TrustedDeviceRecord(
            fingerprint=device.fingerprint,
            label="Expired Temp",
            authorization_type="temporary",
            expires_at=past_iso,
            active=True,
        )
    )

    eval_res = trust_mgr.evaluate_trust(device.fingerprint)
    assert eval_res.state == TRUST_UNKNOWN
    assert eval_res.expired is True


def test_blocking_and_malware_restriction_override_trust(core_stack):
    dev_mgr = core_stack["dev_mgr"]
    trust_mgr = core_stack["trust_mgr"]

    device, *_ = dev_mgr.register_raw_device(
        {
            "vendor_id": "0781",
            "product_id": "5591",
            "serial": "SN5544332211",
        }
    )
    trust_mgr.grant_permanent_trust(device)
    trust_mgr.restrict_trusted_device(device.fingerprint, "EICAR detected")
    assert trust_mgr.evaluate_trust(device.fingerprint).state == TRUST_RESTRICTED

    trust_mgr.block_device(device.fingerprint, reason="Confirmed compromised")
    assert trust_mgr.evaluate_trust(device.fingerprint).state == TRUST_BLOCKED

    # Unblocking returns device to unknown Default Deny, NOT trusted!
    trust_mgr.unblock_device(device.fingerprint)
    assert trust_mgr.evaluate_trust(device.fingerprint).state == TRUST_UNKNOWN

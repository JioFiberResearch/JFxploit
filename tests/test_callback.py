import httpx
import pytest

from jfxploit.core.callback import CallbackServer


def test_callback_serves_payload_and_records_beacon():
    with CallbackServer(advertise_host="127.0.0.1", bind_host="127.0.0.1") as callback:
        callback.set_payload(b"#!/bin/sh\necho test\n")
        response = httpx.get(callback.payload_url, timeout=3, trust_env=False)
        assert response.status_code == 200
        assert response.content == b"#!/bin/sh\necho test\n"
        assert callback.wait_for_payload(2)
        beacon = httpx.get(callback.beacon_url, timeout=3, trust_env=False)
        assert beacon.status_code == 200
        assert callback.wait_for_beacon(2)


def test_callback_rejects_unsafe_advertise_host():
    with pytest.raises(ValueError):
        CallbackServer(advertise_host="evil host' --option", bind_host="127.0.0.1")

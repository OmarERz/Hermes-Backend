"""Shared HTTP plumbing for the vulnerability sources."""

from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest

from core.vulndata.http import JsonSource, RateLimiter, SourceRefusedError, SourceUnavailableError, Throttle

URL = "https://source.test/api"


def scripted(*steps: Callable[[httpx.Request], httpx.Response]) -> tuple[httpx.Client, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return steps[len(seen) - 1](request)

    return httpx.Client(transport=httpx.MockTransport(handler)), seen


def ok(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"ok": True})


def status(code: int, **headers: str) -> Callable[[httpx.Request], httpx.Response]:
    return lambda _request: httpx.Response(code, headers=headers)


def test_get_and_post_return_json_and_send_params_headers_and_timeout() -> None:
    client, seen = scripted(ok, ok)
    source = JsonSource(http=client, timeout=7.0)
    assert source.get(URL, params={"a": 1}, headers={"apiKey": "k"}) == {"ok": True}
    assert source.post(URL, {"q": 1}) == {"ok": True}
    assert seen[0].url.params["a"] == "1" and seen[0].headers["apiKey"] == "k"
    assert seen[0].extensions["timeout"]["connect"] == 7.0
    assert seen[1].method == "POST" and seen[1].content == b'{"q":1}'


def test_retries_transport_errors_and_retryable_statuses_with_backoff() -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down", request=request)

    client, seen = scripted(boom, status(503), status(429, **{"Retry-After": "5"}), ok)
    sleeps: list[float] = []
    source = JsonSource(http=client, max_attempts=4, backoff_seconds=1.0, sleep=sleeps.append)
    assert source.get(URL) == {"ok": True}
    assert len(seen) == 4
    assert sleeps == [1.0, 2.0, 5.0]


@pytest.mark.parametrize(
    "retry_after",
    ["0", "0.0", "0.5", "Wed, 21 Oct 2015 07:28:00 GMT", "soon"],
)
def test_a_short_or_unreadable_retry_after_still_waits_the_backoff(retry_after: str) -> None:
    """F20 P3-1: NVD's 429 was retried three times in 150 ms. A `Retry-After` of 0 (or less than the backoff) must not
    cut the pause short: each retry waits the larger of the two."""
    client, seen = scripted(*([status(429, **{"Retry-After": retry_after})] * 2), ok)
    sleeps: list[float] = []
    source = JsonSource(http=client, backoff_seconds=1.0, sleep=sleeps.append)
    assert source.get(URL) == {"ok": True}
    assert len(seen) == 3
    assert sleeps == [1.0, 2.0]


def test_a_retry_after_longer_than_the_backoff_wins_up_to_the_ceiling() -> None:
    client, _ = scripted(status(503, **{"Retry-After": "7"}), status(503, **{"Retry-After": "600"}), ok)
    sleeps: list[float] = []
    JsonSource(http=client, backoff_seconds=1.0, sleep=sleeps.append).get(URL)
    assert sleeps == [7.0, 60.0]


NVD_LIKE = Throttle(statuses=frozenset({429}), window=30.0, attempts=6)


def test_a_throttled_answer_waits_out_the_window_with_more_attempts() -> None:
    """A rate-limit answer waits at least the source's window (other clients on the same address count too) and the
    request gets `attempts` tries in all instead of `max_attempts`."""
    client, seen = scripted(*([status(429, **{"Retry-After": "0"})] * 5), ok)
    sleeps: list[float] = []
    source = JsonSource(http=client, backoff_seconds=6.0, throttle=NVD_LIKE, sleep=sleeps.append)
    assert source.get(URL) == {"ok": True}
    assert len(seen) == 6
    assert sleeps == [30.0, 30.0, 30.0, 48.0, 60.0]  # the window, then the growing backoff, capped at 60 s


def test_a_throttled_request_gives_up_after_its_bounded_attempts() -> None:
    client, seen = scripted(*([status(429)] * 7))
    sleeps: list[float] = []
    source = JsonSource(http=client, backoff_seconds=6.0, throttle=NVD_LIKE, sleep=sleeps.append)
    with pytest.raises(SourceUnavailableError, match="HTTP 429 after 6 attempts"):
        source.get(URL)
    assert len(seen) == 6 and source.sent == 6
    assert sum(sleeps) == 198.0  # the longest a request can wait before the refresh moves on


def test_other_failures_of_a_throttled_source_keep_the_ordinary_attempts() -> None:
    client, seen = scripted(status(429), status(503), status(503), ok)
    sleeps: list[float] = []
    source = JsonSource(http=client, backoff_seconds=6.0, throttle=NVD_LIKE, sleep=sleeps.append)
    with pytest.raises(SourceUnavailableError, match="HTTP 503 after 3 attempts"):
        source.get(URL)
    assert len(seen) == 3
    assert sleeps == [30.0, 12.0]


def test_the_attempt_limit_counts_the_throttled_attempts() -> None:
    assert JsonSource().attempt_limit == 3
    assert JsonSource(max_attempts=4).attempt_limit == 4
    assert JsonSource(throttle=NVD_LIKE).attempt_limit == 6
    assert JsonSource(max_attempts=8, throttle=NVD_LIKE).attempt_limit == 8


def test_gives_up_with_a_message_that_has_no_url_or_key() -> None:
    client, _ = scripted(status(500), status(500))
    source = JsonSource(http=client, max_attempts=2, sleep=lambda _s: None)
    with pytest.raises(SourceUnavailableError, match="HTTP 500 after 2 attempts") as raised:
        source.get(URL, params={"apiKey": "secret-key"})
    assert "secret-key" not in str(raised.value) and "source.test" not in str(raised.value)


def test_non_retryable_status_is_refused_at_once() -> None:
    client, seen = scripted(status(404))
    with pytest.raises(SourceRefusedError) as raised:
        JsonSource(http=client).get(URL)
    assert raised.value.status == 404 and len(seen) == 1


def test_retryable_set_is_configurable() -> None:
    client, seen = scripted(status(403), ok)
    source = JsonSource(http=client, retryable=frozenset({403}), sleep=lambda _s: None)
    assert source.get(URL) == {"ok": True} and len(seen) == 2


def test_bad_json_is_unavailable() -> None:
    client, _ = scripted(lambda _r: httpx.Response(200, text="<html>"))
    with pytest.raises(SourceUnavailableError, match="JSON"):
        JsonSource(http=client).get(URL)


def test_oversized_answer_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("core.vulndata.http.MAX_BODY_BYTES", 5)
    client, _ = scripted(ok)
    with pytest.raises(SourceUnavailableError, match="too large"):
        JsonSource(http=client).get(URL)


def test_default_client_is_created_and_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = scripted(ok)
    monkeypatch.setattr(httpx, "Client", lambda **_kw: client)
    assert JsonSource().get(URL) == {"ok": True}
    assert client.is_closed


def test_rate_limiter_waits_for_the_window_to_free_up() -> None:
    now = [0.0]
    slept: list[float] = []

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    limiter = RateLimiter(max_calls=2, period=30.0, clock=lambda: now[0], sleep=sleep)
    limiter.acquire()
    now[0] = 10.0
    limiter.acquire()
    limiter.acquire()  # third call inside the window: waits until the first one is 30 s old
    assert slept == [20.0]
    now[0] = 100.0
    limiter.acquire()
    assert slept == [20.0]


def test_limiter_is_applied_before_every_attempt() -> None:
    client, _ = scripted(status(503), ok)
    calls: list[int] = []
    limiter = RateLimiter(max_calls=100, period=1.0)
    object.__setattr__(limiter, "acquire", lambda: calls.append(1))
    JsonSource(http=client, limiter=limiter, sleep=lambda _s: None).get(URL)
    assert len(calls) == 2


def test_get_bytes_returns_the_raw_body_with_retries() -> None:
    client, seen = scripted(status(503), lambda _r: httpx.Response(200, content=b"\x1f\x8bdata"))
    assert JsonSource(http=client, sleep=lambda _s: None).get_bytes(URL) == b"\x1f\x8bdata"
    assert len(seen) == 2


def test_get_bytes_refuses_oversized_bodies(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("core.vulndata.http.MAX_BODY_BYTES", 2)
    client, _ = scripted(lambda _r: httpx.Response(200, content=b"abc"))
    with pytest.raises(SourceUnavailableError, match="too large"):
        JsonSource(http=client).get_bytes(URL)


def test_a_same_origin_redirect_is_followed() -> None:
    """The EPSS daily file answers `current` with a relative 302 to the dated file (found in the F13.3 e2e run)."""
    client, seen = scripted(
        status(302, Location="epss_scores-2026-11-22.csv.gz"),
        lambda _r: httpx.Response(200, content=b"\x1f\x8bdata"),
    )
    url = "https://epss.example.test/epss_scores-current.csv.gz"
    assert JsonSource(http=client, sleep=lambda _s: None).get_bytes(url) == b"\x1f\x8bdata"
    assert [str(r.url) for r in seen] == [url, "https://epss.example.test/epss_scores-2026-11-22.csv.gz"]


@pytest.mark.parametrize(
    "location",
    ["https://elsewhere.test/file", "http://source.test/api/plain", "https://source.test:8443/api/other", ""],
)
def test_a_redirect_to_another_origin_or_without_location_is_refused(location: str) -> None:
    headers = {"Location": location} if location else {}
    client, seen = scripted(status(302, **headers), ok)
    with pytest.raises(SourceRefusedError, match="302"):
        JsonSource(http=client, sleep=lambda _s: None).get_bytes(URL)
    assert len(seen) == 1  # never sent anywhere else


def test_redirect_loops_and_non_get_redirects_are_refused() -> None:
    client, seen = scripted(*([status(301, Location="/api")] * 5))
    with pytest.raises(SourceRefusedError, match="301"):
        JsonSource(http=client, sleep=lambda _s: None).get(URL)
    assert len(seen) == 4  # the first request and at most 3 redirects
    post_client, _ = scripted(status(307, Location="/api/other"), ok)
    with pytest.raises(SourceRefusedError, match="307"):
        JsonSource(http=post_client, sleep=lambda _s: None).post(URL, {"a": 1})

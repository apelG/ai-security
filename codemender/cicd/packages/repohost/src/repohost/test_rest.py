# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0001

"""Unit tests for repohost.rest shared HTTP helpers."""

import datetime
import json
import unittest
from unittest.mock import MagicMock

import requests

from repohost.models import (
    RepoHostAuthError,
    RepoHostError,
    RepoHostRateLimitError,
)
from repohost.rest import (
    check_response,
    get_pages,
    parse_json,
    parse_utc_timestamp,
    validate_https_base_url,
)


def _mock_response(
    json_body=None, status_code=200, links=None, text=None, headers=None
):
  response = MagicMock(spec=requests.Response)
  response.status_code = status_code
  response.json.return_value = json_body
  response.links = links if links is not None else {}
  response.headers = headers if headers is not None else {}
  response.text = (
      text
      if text is not None
      else (json.dumps(json_body) if json_body is not None else "")
  )
  return response


class TestRepoHostRest(unittest.TestCase):
  """Unit tests for pagination, error mapping, and secret scrubbing in rest."""

  def setUp(self):
    self.mock_session = MagicMock(spec=requests.Session)
    self.api_url = "https://gitlab.example.com/api/v4"
    self.headers = {
        "Accept": "application/json",
        "PRIVATE-TOKEN": "glpat-secret-token-123",
    }
    self.tokens = ("glpat-secret-token-123", "ci-job-token-secret-999", "")

  def test_get_pages_follows_same_origin_links_and_link_header(self):
    first_url = (
        "https://gitlab.example.com/api/v4/projects/12345"
        "/merge_requests/42/notes"
    )
    second_url = (
        "https://gitlab.example.com:443/api/v4/projects/12345"
        "/merge_requests/42/notes?page=2"
    )
    third_url = (
        "HTTPS://GitLab.Example.COM/api/v4/projects/12345"
        "/merge_requests/42/notes?page=3"
    )
    self.mock_session.get.side_effect = [
        _mock_response(
            [{"id": 1}],
            links={"next": {"url": second_url}},
        ),
        _mock_response(
            [{"id": 2}],
            headers={
                "Link": (
                    f'<{first_url}>; rel="prev", <{third_url}>; rel="next"'
                )
            },
        ),
        _mock_response([{"id": 3}]),
    ]
    results = get_pages(
        self.mock_session,
        first_url,
        "MR notes",
        api_url=self.api_url,
        headers=self.headers,
        tokens=self.tokens,
        host_name="GitLab",
    )
    self.assertEqual(results, [{"id": 1}, {"id": 2}, {"id": 3}])
    requested_urls = [
        call_args.args[0]
        for call_args in self.mock_session.get.call_args_list
    ]
    self.assertEqual(requested_urls, [first_url, second_url, third_url])
    for call_args in self.mock_session.get.call_args_list:
      self.assertFalse(call_args.kwargs.get("allow_redirects"))

  def test_get_pages_enforces_maximum_page_limit(self):
    url = "https://gitlab.example.com/api/v4/projects/12345/notes"
    self.mock_session.get.return_value = _mock_response(
        [{"id": 1}],
        links={"next": {"url": f"{url}?page=2"}},
    )
    with self.assertRaises(RepoHostError) as error_context:
      get_pages(
          self.mock_session,
          url,
          "MR notes with glpat-secret-token-123",
          api_url=self.api_url,
          headers=self.headers,
          tokens=self.tokens,
          host_name="GitLab",
          max_pages=2,
      )
    self.assertEqual(self.mock_session.get.call_count, 2)
    self.assertIn("limit", str(error_context.exception).lower())
    self.assertNotIn("glpat-secret-token-123", str(error_context.exception))

  def test_get_pages_rejects_cross_origin_urls_and_scrubs_secrets(self):
    cross_origin_urls = [
        (
            "https://evil.example.com/api/v4/projects/12345/notes"
            "?private_token=glpat-secret-token-123"
        ),
        "http://gitlab.example.com/api/v4/projects/12345/notes?page=2",
        "https://gitlab.example.com:8443/api/v4/projects/12345/notes?page=2",
        "https://gitlab.example.com:badport/api/v4/projects/12345/notes?page=2",
        "/api/v4/projects/12345/notes?page=2",
    ]
    for bad_url in cross_origin_urls:
      with self.subTest(bad_url=bad_url):
        self.mock_session.get.reset_mock()
        self.mock_session.get.return_value = _mock_response(
            [{"id": 1}],
            links={"next": {"url": bad_url}},
        )
        with self.assertRaises(RepoHostError) as error_context:
          get_pages(
              self.mock_session,
              "https://gitlab.example.com/api/v4/projects/12345/notes",
              "MR notes",
              api_url=self.api_url,
              headers=self.headers,
              tokens=self.tokens,
              host_name="GitLab",
          )
        error_message = str(error_context.exception)
        self.assertIn("origin", error_message.lower())
        self.assertNotIn("glpat-secret-token-123", error_message)
        self.assertEqual(self.mock_session.get.call_count, 1)

    # Initial URL is also checked before making any HTTP call.
    self.mock_session.get.reset_mock()
    with self.assertRaises(RepoHostError):
      get_pages(
          self.mock_session,
          "https://evil.example.com/api/v4/projects/12345/notes",
          "MR notes",
          api_url=self.api_url,
          headers=self.headers,
          tokens=self.tokens,
          host_name="GitLab",
      )
    self.assertEqual(self.mock_session.get.call_count, 0)

  def test_error_mapping_and_secret_scrubbing(self):
    error_cases = [
        (
            "401_unauthorized",
            _mock_response(
                status_code=401,
                text=(
                    "Unauthorized token glpat-secret-token-123 or "
                    "ci-job-token-secret-999"
                ),
            ),
            RepoHostAuthError,
        ),
        (
            "403_forbidden_with_remaining_quota",
            _mock_response(
                status_code=403,
                text="403 Forbidden",
                headers={"RateLimit-Remaining": "5"},
            ),
            RepoHostAuthError,
        ),
        (
            "429_too_many_requests",
            _mock_response(status_code=429, text="Too Many Requests"),
            RepoHostRateLimitError,
        ),
        (
            "403_ratelimit_header_zero",
            _mock_response(
                status_code=403,
                text="Forbidden",
                headers={"RateLimit-Remaining": "0"},
            ),
            RepoHostRateLimitError,
        ),
        (
            "403_x_ratelimit_header_zero",
            _mock_response(
                status_code=403,
                text="Forbidden",
                headers={"X-RateLimit-Remaining": "0"},
            ),
            RepoHostRateLimitError,
        ),
        (
            "403_abuse_detection_body",
            _mock_response(
                status_code=403,
                text="You have triggered an abuse detection mechanism.",
            ),
            RepoHostRateLimitError,
        ),
        (
            "404_not_found",
            _mock_response(status_code=404, text="404 Not Found"),
            RepoHostError,
        ),
        (
            "302_redirect_rejected",
            _mock_response(
                status_code=302,
                text="Redirecting with glpat-secret-token-123",
            ),
            RepoHostError,
        ),
        (
            "500_server_error",
            _mock_response(
                status_code=500,
                text="Server error with glpat-secret-token-123",
            ),
            RepoHostError,
        ),
    ]
    for case_name, response, expected_exception_type in error_cases:
      with self.subTest(case_name=case_name):
        with self.assertRaises(expected_exception_type) as error_context:
          check_response(
              response,
              "request with ci-job-token-secret-999",
              self.tokens,
              host_name="GitLab",
          )
        self.assertIs(type(error_context.exception), expected_exception_type)
        error_message = str(error_context.exception)
        self.assertNotIn("glpat-secret-token-123", error_message)
        self.assertNotIn("ci-job-token-secret-999", error_message)
        self.assertIn("[REDACTED]", error_message)

  def test_request_exception_scrubs_secrets(self):
    connection_error = requests.ConnectionError(
        "HTTPSConnectionPool failed: glpat-secret-token-123 / "
        "ci-job-token-secret-999"
    )
    self.mock_session.get.side_effect = connection_error
    with self.assertRaises(RepoHostError) as error_context:
      get_pages(
          self.mock_session,
          "https://gitlab.example.com/api/v4/projects/12345/notes",
          "notes",
          api_url=self.api_url,
          headers=self.headers,
          tokens=self.tokens,
          host_name="GitLab",
      )
    self.assertIs(error_context.exception.__cause__, connection_error)
    error_message = str(error_context.exception)
    self.assertNotIn("glpat-secret-token-123", error_message)
    self.assertNotIn("ci-job-token-secret-999", error_message)
    self.assertIn("[REDACTED]", error_message)

  def test_parse_json_invalid_json_scrubs_secrets(self):
    html_response = _mock_response(
        status_code=200,
        text="<html>Sign in glpat-secret-token-123</html>",
    )
    decode_error = json.JSONDecodeError(
        "Expecting value", html_response.text, 0
    )
    html_response.json.side_effect = decode_error
    with self.assertRaises(RepoHostError) as error_context:
      parse_json(html_response, "test json", self.tokens)
    self.assertIs(error_context.exception.__cause__, decode_error)
    error_message = str(error_context.exception)
    self.assertNotIn("glpat-secret-token-123", error_message)
    self.assertIn("[REDACTED]", error_message)

  def test_parse_utc_timestamp_normalizes_iso_and_datetime_values(self):
    expected = datetime.datetime(
        2026, 11, 18, 10, 0, 0, tzinfo=datetime.timezone.utc
    )
    expected_ms = datetime.datetime(
        2026, 11, 18, 10, 0, 0, 123000, tzinfo=datetime.timezone.utc
    )
    offset_tz = datetime.timezone(datetime.timedelta(hours=5, minutes=30))
    valid_cases = [
        ("utc_Z", "2026-11-18T10:00:00Z", expected),
        ("utc_lowercase_z", "  2026-11-18T10:00:00z  ", expected),
        ("utc_ms_Z", "2026-11-18T10:00:00.123Z", expected_ms),
        ("offset_string", "2026-11-18T15:30:00+05:30", expected),
        ("naive_string", "2026-11-18T10:00:00", expected),
        ("utc_datetime", expected, expected),
        (
            "offset_datetime",
            datetime.datetime(2026, 11, 18, 15, 30, 0, tzinfo=offset_tz),
            expected,
        ),
        (
            "naive_datetime",
            datetime.datetime(2026, 11, 18, 10, 0, 0),
            expected,
        ),
    ]
    for label, raw_value, want in valid_cases:
      with self.subTest(label=label):
        parsed = parse_utc_timestamp(raw_value)
        self.assertEqual(parsed, want)
        assert parsed is not None
        self.assertEqual(parsed.tzinfo, datetime.timezone.utc)

    for invalid in (None, "", "   ", "not-a-timestamp", 12345, ["2026-01-01"]):
      with self.subTest(invalid=invalid):
        self.assertIsNone(parse_utc_timestamp(invalid))

  def test_validate_https_base_url(self):
    self.assertEqual(
        validate_https_base_url("https://ghes.example.com/"),
        "https://ghes.example.com",
    )
    self.assertEqual(
        validate_https_base_url("  https://ghes.example.com:8443/api/v3/// "),
        "https://ghes.example.com:8443/api/v3",
    )
    invalid_cases = [
        "",
        "   ",
        " / ",
        "http://ghes.example.com",
        "ghes.example.com",
        "https://",
        "https://user:secret@ghes.example.com",
        "https://user@ghes.example.com",
        "https://ghes.example.com?x=1",
        "https://ghes.example.com#frag",
        "https://ghes.example.com;p=1",
        "https://ghes.example.com:badport",
        "https://ghes.example.com\nX-Injected: 1",
    ]
    for bad_url in invalid_cases:
      with self.subTest(bad_url=bad_url):
        with self.assertRaises(ValueError) as ctx:
          validate_https_base_url(bad_url, label="GITHUB_API_URL")
        self.assertNotIn("secret", str(ctx.exception))


if __name__ == "__main__":
  unittest.main()

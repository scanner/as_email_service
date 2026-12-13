#!/usr/bin/env python
#
"""
Test the ForwardEmail provider backend.
"""

# system imports
#
import email.policy
import json
import time
from collections.abc import Callable
from email.message import EmailMessage
from http.client import HTTPMessage
from io import BytesIO
from unittest.mock import MagicMock
from urllib.error import HTTPError
from urllib.parse import urlencode

# 3rd party imports
#
import pytest
import redis
from dirty_equals import IsPartialDict
from django.conf import settings
from django.http import HttpRequest
from django.urls import reverse
from faker import Faker
from pytest_mock import MockerFixture

# Project imports
#
from as_email.models import EmailAccount, Server
from as_email.providers.base import BounceType
from as_email.providers.forwardemail import (
    APIClient,
    ForwardEmailBackend,
    ForwardEmailCache,
    HTTPMethod,
    RateLimiter,
    RateLimitInfo,
    _owner_display_name,
)

pytestmark = pytest.mark.django_db


########################################################################
########################################################################
#
class TestForwardEmailBackend:
    "Tests for ForwardEmail provider backend."

    ####################################################################
    #
    def test_provider_name(self) -> None:
        """
        Given a ForwardEmailBackend instance
        When accessing PROVIDER_NAME
        Then it should be "forwardemail"
        """
        backend = ForwardEmailBackend()
        assert backend.PROVIDER_NAME == "forwardemail"

    ####################################################################
    #
    def test_send_email_smtp_not_supported(
        self,
        server_factory: Callable[..., Server],
        email_factory: Callable[..., EmailMessage],
    ) -> None:
        """
        GIVEN: a ForwardEmail backend
        WHEN:  attempting to send email via SMTP
        THEN:  it should raise NotImplementedError
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        msg = email_factory()

        with pytest.raises(NotImplementedError) as exc_info:
            backend.send_email_smtp(
                server=server,
                message=msg,
                email_from="test@example.com",
                rcpt_tos=["recipient@example.com"],
            )

        assert "does not support SMTP relay" in str(exc_info.value)

    ####################################################################
    #
    def test_handle_bounce_webhook_invalid_json(
        self,
        server_factory: Callable[..., Server],
        mocker: MockerFixture,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        GIVEN: a bounce webhook request with invalid JSON body
        WHEN:  handle_bounce_webhook is called
        THEN:  a 400 response is returned and a warning is logged
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        request = mocker.Mock(spec=HttpRequest)
        request.body = b"not valid json{{"

        response = backend.handle_bounce_webhook(request, server)

        assert response.status_code == 400
        assert "invalid json" in response.content.decode()
        assert "Bad JSON" in caplog.text

    ####################################################################
    #
    @pytest.mark.parametrize(
        "payload,expected_error",
        [
            pytest.param(
                {"bounce": {"action": "reject"}, "recipient": "r@e.com"},
                "missing expected keys",
                id="missing-email_id",
            ),
            pytest.param(
                {"email_id": "x", "bounce": {"action": "reject"}},
                "missing expected keys",
                id="missing-recipient",
            ),
            pytest.param(
                {"email_id": "x", "recipient": "r@e.com"},
                "missing expected keys",
                id="missing-bounce",
            ),
            pytest.param(
                {"email_id": "x", "recipient": "r@e.com", "bounce": {}},
                "action",
                id="bounce-missing-action",
            ),
        ],
    )
    def test_handle_bounce_webhook_missing_keys(
        self,
        server_factory: Callable[..., Server],
        mocker: MockerFixture,
        payload: dict,
        expected_error: str,
    ) -> None:
        """
        GIVEN: a bounce webhook request with required keys missing
        WHEN:  handle_bounce_webhook is called
        THEN:  a 400 response is returned
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        request = mocker.Mock(spec=HttpRequest)
        request.body = json.dumps(payload).encode()

        response = backend.handle_bounce_webhook(request, server)

        assert response.status_code == 400
        assert expected_error in response.content.decode()

    ####################################################################
    #
    def test_handle_bounce_webhook_missing_from_header(
        self,
        server_factory: Callable[..., Server],
        mocker: MockerFixture,
        faker: Faker,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        GIVEN: a bounce webhook with no From header in the payload
        WHEN:  handle_bounce_webhook is called
        THEN:  a 400 response is returned and a warning is logged
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        payload = {
            "email_id": faker.uuid4(),
            "recipient": faker.email(),
            "bounce": {"action": "reject"},
            "headers": {},
        }
        request = mocker.Mock(spec=HttpRequest)
        request.body = json.dumps(payload).encode()

        response = backend.handle_bounce_webhook(request, server)

        assert response.status_code == 400
        assert "From address" in response.content.decode()
        assert "missing From header" in caplog.text

    ####################################################################
    #
    def test_handle_bounce_webhook_unknown_from_address(
        self,
        server_factory: Callable[..., Server],
        mocker: MockerFixture,
        faker: Faker,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        GIVEN: a bounce webhook whose From address is not a known EmailAccount
        WHEN:  handle_bounce_webhook is called
        THEN:  200 "all good" is returned and a warning is logged
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        payload = {
            "email_id": faker.uuid4(),
            "recipient": faker.email(),
            "bounce": {"action": "reject", "category": "general"},
            "headers": {"from": faker.email()},
        }
        request = mocker.Mock(spec=HttpRequest)
        request.body = json.dumps(payload).encode()

        response = backend.handle_bounce_webhook(request, server)

        data = json.loads(response.content)
        assert response.status_code == 200
        assert data["status"] == "all good"
        assert "not an EmailAccount" in data["message"]
        assert "unrecognized From address" in caplog.text

    ####################################################################
    #
    @pytest.mark.parametrize(
        "action,category,expected_transient,expected_bounce_type",
        [
            pytest.param(
                "reject", "general", False, BounceType.BOUNCE, id="hard-bounce"
            ),
            pytest.param(
                "defer",
                "general",
                True,
                BounceType.BOUNCE,
                id="transient-bounce",
            ),
            pytest.param(
                "reject", "spam", False, BounceType.SPAM, id="spam-complaint"
            ),
        ],
    )
    def test_handle_bounce_webhook_dispatches_process_bounce(
        self,
        server_factory: Callable[..., Server],
        email_account_factory: Callable[..., EmailAccount],
        mocker: MockerFixture,
        faker: Faker,
        action: str,
        category: str,
        expected_transient: bool,
        expected_bounce_type: BounceType,
    ) -> None:
        """
        GIVEN: a valid bounce webhook for a known EmailAccount
        WHEN:  handle_bounce_webhook is called with hard bounce / transient /
               spam payloads
        THEN:  process_bounce is called with a correctly normalized BounceEvent
               and a 200 "all good" response is returned
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        ea = email_account_factory(server=server)

        mock_process_bounce = mocker.patch(
            "as_email.providers.forwardemail.process_bounce"
        )

        description = "Delivery failed: some reason"
        status_code = "5.1.1"
        payload = {
            "email_id": faker.uuid4(),
            "recipient": faker.email(),
            "bounce": {
                "action": action,
                "category": category,
                "message": description,
                "status": status_code,
            },
            "headers": {"from": ea.email_address},
        }
        request = mocker.Mock(spec=HttpRequest)
        request.body = json.dumps(payload).encode()

        response = backend.handle_bounce_webhook(request, server)

        data = json.loads(response.content)
        assert response.status_code == 200
        assert data["status"] == "all good"

        mock_process_bounce.assert_called_once()
        call_args = mock_process_bounce.call_args
        assert call_args[0][0] == ea.pk
        event = call_args[0][1]
        assert event.email_from == ea.email_address
        assert event.email_to == payload["recipient"]
        assert event.transient is expected_transient
        assert event.bounce_type is expected_bounce_type
        assert event.description == description
        assert event.details == status_code
        assert event.inactive is False
        assert event.original_message is None

    ####################################################################
    #
    def test_handle_spam_webhook_not_applicable(
        self,
        server_factory: Callable[..., Server],
        mocker: MockerFixture,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        GIVEN: a ForwardEmail backend
        WHEN:  handle_spam_webhook is called (should never happen in production)
        THEN:  a 200 "not applicable" response is returned explaining that
               spam arrives via the bounce webhook, and a warning is logged
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        request = mocker.Mock(spec=HttpRequest)

        response = backend.handle_spam_webhook(request, server)

        data = json.loads(response.content)
        assert response.status_code == 200
        assert data["status"] == "not applicable"
        assert "bounce webhook" in data["message"]
        assert "bounce webhook" in caplog.text
        assert server.domain_name in caplog.text

    ####################################################################
    #
    def test_handle_incoming_webhook_invalid_json(
        self,
        server_factory: Callable[..., Server],
        mocker: MockerFixture,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        Given an incoming webhook with invalid JSON
        When the webhook is processed
        Then it should return a 400 error and log a warning
        """
        backend = ForwardEmailBackend()
        server = server_factory()

        # Create request with invalid JSON
        request = mocker.Mock(spec=HttpRequest)
        request.body = b"not valid json{{"

        response = backend.handle_incoming_webhook(request, server)

        # Verify response
        assert response.status_code == 400
        assert "invalid json" in response.content.decode()

        # Verify logging
        assert "Incoming webhook for" in caplog.text
        assert server.domain_name in caplog.text

    ####################################################################
    #
    def test_handle_incoming_webhook_missing_raw_field(
        self,
        server_factory: Callable[..., Server],
        faker: Faker,
        mocker: MockerFixture,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        Given an incoming webhook without the "raw" email field
        When the webhook is processed
        Then it should return error status and log a warning
        """
        backend = ForwardEmailBackend()
        server = server_factory()

        # Create webhook payload without "raw" field
        payload = {
            "messageId": faker.uuid4(),
            "from": {"text": faker.email()},
            "recipients": [faker.email()],
        }

        request = mocker.Mock(spec=HttpRequest)
        request.body = json.dumps(payload).encode()

        response = backend.handle_incoming_webhook(request, server)

        # Verify response
        response_data = json.loads(response.content)
        assert response_data["status"] == "error"
        assert "missing raw email content" in response_data["message"]

        # Verify logging
        assert (
            "Email received from forwardemail without `raw` field"
            in caplog.text
        )

    ####################################################################
    #
    def test_handle_incoming_webhook_no_recipients(
        self,
        server_factory: Callable[..., Server],
        email_factory: Callable[..., EmailMessage],
        faker: Faker,
        mocker: MockerFixture,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        Given an incoming webhook with no recipients
        When the webhook is processed
        Then it should return "all good" status and log a warning
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        msg = email_factory()
        raw_email = msg.as_string(policy=email.policy.default)

        # Create webhook payload without recipients
        payload = {
            "messageId": faker.uuid4(),
            "from": {"text": faker.email()},
            "raw": raw_email,
            "recipients": [],
        }

        request = mocker.Mock(spec=HttpRequest)
        request.body = json.dumps(payload).encode()

        response = backend.handle_incoming_webhook(request, server)

        # Verify response
        response_data = json.loads(response.content)
        assert response_data["status"] == "all good"
        assert "no recipients" in response_data["message"]

        # Verify logging
        assert (
            "Email received from forwardemail without recipients" in caplog.text
        )

    ####################################################################
    #
    @pytest.mark.parametrize(
        "account_exists, account_enabled, expected_log",
        [
            pytest.param(
                False,
                True,
                "Received email for EmailAccount that does not exist",
                id="nonexistent-account",
            ),
            pytest.param(
                True,
                False,
                "Received email for disabled EmailAccount",
                id="disabled-account",
            ),
        ],
    )
    def test_handle_incoming_webhook_no_delivery(
        self,
        server_factory: Callable[..., Server],
        email_account_factory: Callable[..., EmailAccount],
        email_factory: Callable[..., EmailMessage],
        faker: Faker,
        mocker: MockerFixture,
        caplog: pytest.LogCaptureFixture,
        account_exists: bool,
        account_enabled: bool,
        expected_log: str,
    ) -> None:
        """
        GIVEN: an incoming webhook for an account that does not exist OR is disabled
        WHEN:  the webhook is processed
        THEN:  the address is in failed_recipients and dispatch is not called
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        msg = email_factory()
        raw_email = msg.as_string(policy=email.policy.default)
        from_email = faker.email()

        if account_exists:
            email_account = email_account_factory(
                server=server, enabled=account_enabled
            )
            recipient = email_account.email_address
        else:
            recipient = faker.email()

        mock_dispatch = mocker.patch(
            "as_email.providers.forwardemail.dispatch_incoming_email"
        )

        payload = {
            "messageId": faker.uuid4(),
            "from": {"text": from_email},
            "raw": raw_email,
            "recipients": [recipient],
        }

        request = mocker.Mock(spec=HttpRequest)
        request.body = json.dumps(payload).encode()

        response = backend.handle_incoming_webhook(request, server)

        response_data = json.loads(response.content)
        assert response_data["status"] == "all good"
        assert "no valid recipients" in response_data["message"]
        assert recipient in response_data["failed_recipients"]

        mock_dispatch.assert_not_called()
        assert expected_log in caplog.text

    ####################################################################
    #
    def test_handle_incoming_webhook_successful_delivery(
        self,
        server_factory: Callable[..., Server],
        email_account_factory: Callable[..., EmailAccount],
        email_factory: Callable[..., EmailMessage],
        faker: Faker,
        mocker: MockerFixture,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        Given an incoming webhook for a valid EmailAccount
        When the webhook is processed
        Then it should spool the email, dispatch task, and return success
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        email_account = email_account_factory(server=server)
        msg = email_factory()
        raw_email = msg.as_string(policy=email.policy.default)

        message_id = faker.uuid4()
        from_email = faker.email()

        # Create webhook payload
        payload = {
            "messageId": message_id,
            "from": {"text": from_email},
            "raw": raw_email,
            "recipients": [email_account.email_address],
        }

        request = mocker.Mock(spec=HttpRequest)
        request.body = json.dumps(payload).encode()

        response = backend.handle_incoming_webhook(request, server)

        # Verify response
        response_data = json.loads(response.content)
        assert response_data["status"] == "all good"
        assert response_data["delivered"] == 1
        assert (
            "queued delivery for 1 of 1 recipients" in response_data["message"]
        )

        # Verify logging
        assert "Queued " in caplog.text
        assert email_account.email_address in caplog.text
        assert message_id in caplog.text
        assert from_email in caplog.text

    ####################################################################
    #
    def test_handle_incoming_webhook_github_style_message_id(
        self,
        server_factory: Callable[..., Server],
        email_account_factory: Callable[..., EmailAccount],
        email_factory: Callable[..., EmailMessage],
        faker: Faker,
        mocker: MockerFixture,
    ) -> None:
        """
        Given an incoming webhook whose Message-ID contains `/` characters
              (as GitHub notification emails do)
        When the webhook is processed
        Then it should spool the email and return success instead of failing

        Regression test: the Message-ID used to be embedded verbatim in the
        spool file name, so the `/` characters made it a path into
        non-existent subdirectories, raising FileNotFoundError and returning
        a 500 to ForwardEmail.
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        email_account = email_account_factory(server=server)
        msg = email_factory()
        raw_email = msg.as_string(policy=email.policy.default)

        message_id = "<kubestellar/console/issues/21134/3123456789@github.com>"

        payload = {
            "messageId": message_id,
            "from": {"text": faker.email()},
            "raw": raw_email,
            "recipients": [email_account.email_address],
        }

        request = mocker.Mock(spec=HttpRequest)
        request.body = json.dumps(payload).encode()

        response = backend.handle_incoming_webhook(request, server)

        response_data = json.loads(response.content)
        assert response_data["status"] == "all good"
        assert response_data["delivered"] == 1

    ####################################################################
    #
    def test_handle_incoming_webhook_multiple_recipients(
        self,
        server_factory: Callable[..., Server],
        email_account_factory: Callable[..., EmailAccount],
        email_factory: Callable[..., EmailMessage],
        faker: Faker,
        mocker: MockerFixture,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        Given an incoming webhook with multiple recipients
        When the webhook is processed
        Then it should deliver to all valid recipients and track failures
        """
        backend = ForwardEmailBackend()
        server = server_factory()

        # Create two valid accounts and one nonexistent
        account1 = email_account_factory(server=server)
        account2 = email_account_factory(server=server)
        nonexistent_email = faker.email()

        msg = email_factory()
        raw_email = msg.as_string(policy=email.policy.default)
        message_id = faker.uuid4()

        # Create webhook payload with multiple recipients
        payload = {
            "messageId": message_id,
            "from": {"text": faker.email()},
            "raw": raw_email,
            "recipients": [
                account1.email_address,
                nonexistent_email,
                account2.email_address,
            ],
        }

        request = mocker.Mock(spec=HttpRequest)
        request.body = json.dumps(payload).encode()

        response = backend.handle_incoming_webhook(request, server)

        # Verify response
        response_data = json.loads(response.content)
        assert response_data["status"] == "all good"
        assert response_data["delivered"] == 2
        assert (
            "queued delivery for 2 of 3 recipients" in response_data["message"]
        )
        assert nonexistent_email in response_data["failed_recipients"]

        # Verify logging - should have two successful deliveries
        assert caplog.text.count("Queued ") == 2
        assert account1.email_address in caplog.text
        assert account2.email_address in caplog.text
        assert "EmailAccount that does not exist" in caplog.text

    ####################################################################
    #
    def test_handle_incoming_webhook_with_hash_addressing(
        self,
        server_factory: Callable[..., Server],
        email_account_factory: Callable[..., EmailAccount],
        email_factory: Callable[..., EmailMessage],
        faker: Faker,
        mocker: MockerFixture,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        Given an incoming webhook with +hash addressing
        When the webhook is processed
        Then it should strip the hash and deliver to base address
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        email_account = email_account_factory(server=server)

        # Use +hash addressing
        base_addr = email_account.email_address
        hash_addr = base_addr.replace("@", "+somehash@")

        msg = email_factory()
        raw_email = msg.as_string(policy=email.policy.default)

        # Create webhook payload
        payload = {
            "messageId": faker.uuid4(),
            "from": {"text": faker.email()},
            "raw": raw_email,
            "recipients": [hash_addr],
        }

        request = mocker.Mock(spec=HttpRequest)
        request.body = json.dumps(payload).encode()

        response = backend.handle_incoming_webhook(request, server)

        # Verify response
        response_data = json.loads(response.content)
        assert response_data["status"] == "all good"
        assert response_data["delivered"] == 1

        # Verify logging shows the hash address was used
        assert "Queued " in caplog.text
        assert hash_addr in caplog.text


########################################################################
########################################################################
#
class TestForwardEmailAPIMethods:
    """Tests for ForwardEmail API management methods."""

    ####################################################################
    #
    @pytest.fixture(autouse=True)
    def mock_signal_tasks(self, mocker: MockerFixture):
        """
        Mock HUEY.enqueue to prevent signals from executing tasks during
        test setup when factories create model instances.
        """
        mocker.patch("as_email.signals.HUEY.enqueue")

    ####################################################################
    #
    def test_get_bounce_webhook_url(
        self, server_factory: Callable[..., Server]
    ) -> None:
        """
        GIVEN: a server
        WHEN:  get_bounce_webhook_url is called
        THEN:  the returned URL exactly matches the hook_bounce URL for this
               provider and domain, prefixed with https://SITE_NAME
        """
        backend = ForwardEmailBackend()
        server = server_factory()

        expected_path = reverse(
            "as_email:hook_bounce",
            kwargs={
                "provider_name": "forwardemail",
                "domain_name": server.domain_name,
            },
        )
        expected_url = (
            f"https://{settings.SITE_NAME}{expected_path}"
            f"?{urlencode({'api_key': server.api_key})}"
        )

        assert backend.get_bounce_webhook_url(server) == expected_url

    ####################################################################
    #
    def test_get_webhook_url(
        self,
        server_factory: Callable[..., Server],
        email_account_factory: Callable[..., EmailAccount],
    ) -> None:
        """
        GIVEN: an email account
        WHEN:  get_webhook_url is called
        THEN:  the returned URL exactly matches the hook_incoming URL for
               this provider and domain, prefixed with https://SITE_NAME,
               carrying the api_key, recipient and attachments=false query
               parameters
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        email_account = email_account_factory(server=server)

        expected_path = reverse(
            "as_email:hook_incoming",
            kwargs={
                "provider_name": "forwardemail",
                "domain_name": server.domain_name,
            },
        )
        query = urlencode(
            {
                "api_key": server.api_key,
                "recipient": email_account.email_address,
                "attachments": "false",
            }
        )
        expected_url = f"https://{settings.SITE_NAME}{expected_path}?{query}"

        assert backend.get_webhook_url(email_account) == expected_url

    ####################################################################
    #
    def test_get_webhook_url_unique_per_email_account(
        self,
        server_factory: Callable[..., Server],
        email_account_factory: Callable[..., EmailAccount],
    ) -> None:
        """
        GIVEN: two email accounts on the same server
        WHEN:  get_webhook_url is called for each
        THEN:  the two URLs must differ from each other

        forwardemail.net suppresses repeat deliveries keyed on message
        fingerprint + webhook URL (1-day TTL).  If two aliases shared an
        identical webhook URL, a message sent to both addresses in separate
        SMTP transactions would only trigger a webhook for the first one -
        the second copy would be silently dropped.
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        account1 = email_account_factory(server=server)
        account2 = email_account_factory(server=server)

        assert backend.get_webhook_url(account1) != backend.get_webhook_url(
            account2
        )

    ####################################################################
    #
    def test_create_update_domain_creates_new_domain(
        self,
        server_factory: Callable[..., Server],
        use_fakeredis: redis.StrictRedis,
        mocker: MockerFixture,
        faker: Faker,
    ) -> None:
        """
        GIVEN: a server whose domain does not exist on forwardemail.net
        WHEN:  create_update_domain is called
        THEN:  a single POST is issued with DEFAULT_DOMAIN_SETTINGS plus
               bounce_webhook URL (no plan), the domain ID is cached, and
               True is returned
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        mock_redis = use_fakeredis
        bounce_url = backend.get_bounce_webhook_url(server)

        mock_get_domain_id = mocker.patch.object(
            backend.cache, "get_domain_id", side_effect=KeyError()
        )

        domain_id = faker.uuid4()
        mock_response = mocker.MagicMock()
        mock_response.json.return_value = {
            "id": domain_id,
            "name": server.domain_name,
        }
        mock_req = mocker.patch.object(
            backend.api, "req", return_value=mock_response
        )

        result = backend.create_update_domain(server)

        assert result is True
        mock_get_domain_id.assert_called_once_with(server.domain_name)

        mock_req.assert_called_once()
        call_args = mock_req.call_args
        assert call_args[0][0] == HTTPMethod.POST
        assert call_args[0][1] == "v1/domains"
        # plan must not appear in the POST data
        assert "plan" not in call_args[1]["data"]
        # DEFAULT_DOMAIN_SETTINGS fields plus bounce_webhook must be present
        assert call_args[1]["data"] == IsPartialDict(
            domain=server.domain_name,
            bounce_webhook=bounce_url,
            **ForwardEmailBackend.DEFAULT_DOMAIN_SETTINGS,
        )

        redis_key = f"forwardemail:domain:{server.domain_name}"
        assert mock_redis.get(redis_key) == domain_id.encode()

    ####################################################################
    #
    def test_create_update_domain_no_put_when_settings_match(
        self,
        server_factory: Callable[..., Server],
        mocker: MockerFixture,
        faker: Faker,
    ) -> None:
        """
        GIVEN: a domain that already exists with all settings matching,
               including the bounce_webhook URL
        WHEN:  create_update_domain is called
        THEN:  only one GET is issued (no PUT) and False is returned
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        existing_domain_id = faker.uuid4()
        bounce_url = backend.get_bounce_webhook_url(server)

        mock_get_domain_id = mocker.patch.object(
            backend.cache, "get_domain_id", return_value=existing_domain_id
        )

        # GET response includes DEFAULT_DOMAIN_SETTINGS and the correct
        # bounce_webhook URL — nothing should be out of date.
        mock_response = mocker.MagicMock()
        mock_response.json.return_value = {
            "id": existing_domain_id,
            "name": server.domain_name,
            "bounce_webhook": bounce_url,
            **ForwardEmailBackend.DEFAULT_DOMAIN_SETTINGS,
        }
        mock_req = mocker.patch.object(
            backend.api, "req", return_value=mock_response
        )

        result = backend.create_update_domain(server)

        assert result is False
        mock_get_domain_id.assert_called_once_with(server.domain_name)
        mock_req.assert_called_once()
        assert mock_req.call_args[0][0] == HTTPMethod.GET

    ####################################################################
    #
    def test_create_update_domain_puts_updated_settings(
        self,
        server_factory: Callable[..., Server],
        mocker: MockerFixture,
        faker: Faker,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        GIVEN: a domain that already exists but with one setting out of date
               (bounce_webhook is already correct)
        WHEN:  create_update_domain is called
        THEN:  GET is followed by a PUT containing only the changed field,
               the info log records the updated fields, and True is returned
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        existing_domain_id = faker.uuid4()
        bounce_url = backend.get_bounce_webhook_url(server)

        mocker.patch.object(
            backend.cache, "get_domain_id", return_value=existing_domain_id
        )

        # GET response has has_virus_protection wrong; bounce_webhook is correct.
        current_settings = {**ForwardEmailBackend.DEFAULT_DOMAIN_SETTINGS}
        current_settings["has_virus_protection"] = False

        get_response = mocker.MagicMock()
        get_response.json.return_value = {
            "id": existing_domain_id,
            "name": server.domain_name,
            "bounce_webhook": bounce_url,
            **current_settings,
        }
        put_response = mocker.MagicMock()
        put_response.json.return_value = {
            "id": existing_domain_id,
            "name": server.domain_name,
            "bounce_webhook": bounce_url,
            **ForwardEmailBackend.DEFAULT_DOMAIN_SETTINGS,
        }
        mock_req = mocker.patch.object(
            backend.api, "req", side_effect=[get_response, put_response]
        )

        result = backend.create_update_domain(server)

        assert result is True
        assert mock_req.call_count == 2
        get_call, put_call = mock_req.call_args_list
        assert get_call[0][0] == HTTPMethod.GET
        assert put_call[0][0] == HTTPMethod.PUT
        assert f"v1/domains/{existing_domain_id}" in put_call[0][1]
        # Only the changed field should be sent; bounce_webhook was already correct
        assert put_call[1]["data"] == {"has_virus_protection": True}

        assert "settings updated" in caplog.text
        assert server.domain_name in caplog.text

    ####################################################################
    #
    @pytest.mark.parametrize(
        "domain_exists,settings_drifted",
        [
            (False, False),  # new domain
            (True, True),  # existing domain with drifted settings
        ],
        ids=["new_domain", "drifted_settings"],
    )
    def test_create_update_domain_dry_run_skips_writes(
        self,
        server_factory: Callable[..., Server],
        mocker: MockerFixture,
        faker: Faker,
        caplog: pytest.LogCaptureFixture,
        domain_exists: bool,
        settings_drifted: bool,
    ) -> None:
        """
        GIVEN: a domain that does not exist, or one with drifted settings
        WHEN:  create_update_domain is called with dry_run=True
        THEN:  no POST or PUT is issued, True is returned, and the log
               message includes "dry run"
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        existing_domain_id = faker.uuid4()
        bounce_url = backend.get_bounce_webhook_url(server)

        if domain_exists:
            mocker.patch.object(
                backend.cache,
                "get_domain_id",
                return_value=existing_domain_id,
            )
            # Return settings with has_virus_protection drifted
            current_settings = {**ForwardEmailBackend.DEFAULT_DOMAIN_SETTINGS}
            current_settings["has_virus_protection"] = False
            get_response = mocker.MagicMock()
            get_response.json.return_value = {
                "id": existing_domain_id,
                "name": server.domain_name,
                "bounce_webhook": bounce_url,
                **current_settings,
            }
            mock_req = mocker.patch.object(
                backend.api, "req", return_value=get_response
            )
        else:
            mocker.patch.object(
                backend.cache, "get_domain_id", side_effect=KeyError()
            )
            mock_req = mocker.patch.object(backend.api, "req")

        result = backend.create_update_domain(server, dry_run=True)

        assert result is True
        assert "dry run" in caplog.text

        if domain_exists:
            # Only the GET should have been issued, no PUT
            mock_req.assert_called_once()
            assert mock_req.call_args[0][0] == HTTPMethod.GET
        else:
            # No API calls at all
            mock_req.assert_not_called()

    ####################################################################
    #
    def test_delete_domain_exists_in_cache(
        self,
        server_factory: Callable[..., Server],
        use_fakeredis: redis.StrictRedis,
        mocker: MockerFixture,
        faker: Faker,
    ) -> None:
        """
        Given a domain that exists in Redis cache
        When delete_domain is called
        Then it should delete the domain via API and remove from cache
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        domain_id = faker.uuid4()

        # Use setup_redis_forwardemail fixture
        mock_redis = use_fakeredis
        redis_key = f"forwardemail:domain:{server.domain_name}"
        mock_redis.set(redis_key, domain_id)

        # Mock API request
        mock_req = mocker.patch.object(backend.api, "req")

        # Call delete_domain
        backend.delete_domain(server)

        # Verify API was called with DELETE
        mock_req.assert_called_once()
        call_args = mock_req.call_args
        assert call_args[0][1] == f"v1/domains/{domain_id}"

        # Verify cache was cleared
        assert mock_redis.get(redis_key) is None

    ####################################################################
    #
    def test_delete_domain_not_in_cache_fetches_from_api(
        self,
        server_factory: Callable[..., Server],
        use_fakeredis: redis.StrictRedis,
        mocker: MockerFixture,
        faker: Faker,
    ) -> None:
        """
        Given a domain not in Redis cache but exists on forwardemail.net
        When delete_domain is called
        Then it should fetch domain ID from API, then delete via API
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        domain_id = faker.uuid4()

        # Use the fakeredis client from autouse fixture - domain not in cache initially
        mock_redis = use_fakeredis

        # Mock API request - first GET to get domain ID, then DELETE
        def api_request_side_effect(
            method: str, url: str, data: dict | None = None
        ):
            if method == HTTPMethod.GET:
                # GET returns domain info
                mock_response = mocker.MagicMock()
                mock_response.json.return_value = {
                    "id": domain_id,
                    "name": server.domain_name,
                }
                return mock_response
            elif method == HTTPMethod.DEL:
                # DELETE succeeds
                mock_response = mocker.MagicMock()
                return mock_response

        mock_req = mocker.patch.object(
            backend.api, "req", side_effect=api_request_side_effect
        )

        # Call delete_domain
        backend.delete_domain(server)

        # Verify API was called twice: GET then DELETE
        assert mock_req.call_count == 2
        # First call: GET to fetch domain ID
        assert mock_req.call_args_list[0][0][0] == HTTPMethod.GET
        assert (
            f"v1/domains/{server.domain_name}"
            in mock_req.call_args_list[0][0][1]
        )
        # Second call: DELETE
        assert mock_req.call_args_list[1][0][0] == HTTPMethod.DEL
        assert f"v1/domains/{domain_id}" in mock_req.call_args_list[1][0][1]

        # Verify cache was cleared
        redis_key = f"forwardemail:domain:{server.domain_name}"
        assert mock_redis.get(redis_key) is None

    ####################################################################
    #
    def test_delete_domain_does_not_exist(
        self,
        server_factory: Callable[..., Server],
        mocker: MockerFixture,
        faker: Faker,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        Given a domain that doesn't exist on forwardemail.net
        When delete_domain is called
        Then it should be a no-op and log an info message
        """
        backend = ForwardEmailBackend()
        server = server_factory()

        # Mock get_domain_id to raise KeyError (domain doesn't exist)
        mocker.patch.object(
            backend.cache, "get_domain_id", side_effect=KeyError()
        )

        # Mock API request - should not be called
        mock_req = mocker.patch.object(backend.api, "req")

        # Call delete_domain - should succeed without error
        backend.delete_domain(server)

        # Verify API was NOT called (nothing to delete)
        mock_req.assert_not_called()

        # Verify logging
        assert "does not exist on forwardemail.net" in caplog.text
        assert "nothing to delete" in caplog.text
        assert server.domain_name in caplog.text

    ####################################################################
    #
    def test_on_server_deleted_clears_domain_and_alias_cache(
        self,
        server_factory: Callable[..., Server],
        email_account_factory: Callable[..., EmailAccount],
        use_fakeredis: redis.StrictRedis,
        faker: Faker,
    ) -> None:
        """
        GIVEN: a server with two email accounts whose domain and alias IDs
               are all present in the Redis cache
        WHEN:  on_server_deleted() is called
        THEN:  the domain cache entry and both alias cache entries are evicted
               and no API calls are made
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        ea1 = email_account_factory(server=server)
        ea2 = email_account_factory(server=server)

        domain_key = f"forwardemail:domain:{server.domain_name}"
        alias_key1 = f"forwardemail:alias:{ea1.email_address}"
        alias_key2 = f"forwardemail:alias:{ea2.email_address}"

        use_fakeredis.set(domain_key, faker.uuid4())
        use_fakeredis.set(alias_key1, faker.uuid4())
        use_fakeredis.set(alias_key2, faker.uuid4())

        backend.on_server_deleted(server)

        assert use_fakeredis.get(domain_key) is None
        assert use_fakeredis.get(alias_key1) is None
        assert use_fakeredis.get(alias_key2) is None

    ####################################################################
    #
    def test_create_email_account(
        self,
        email_account_factory: Callable[..., EmailAccount],
        use_fakeredis: redis.StrictRedis,
        mocker: MockerFixture,
        faker: Faker,
    ) -> None:
        """
        Given an EmailAccount
        When create_email_account is called
        Then it should create an alias via API and cache the alias ID
        """
        backend = ForwardEmailBackend()
        email_account = email_account_factory()
        domain_id = faker.uuid4()
        alias_id = faker.uuid4()

        mock_redis = use_fakeredis

        # Mock get_domain_id
        mocker.patch.object(
            backend.cache, "get_domain_id", return_value=domain_id
        )

        # Mock get_webhook_url
        webhook_url = (
            f"https://example.com/webhook/{email_account.email_address}"
        )
        mocker.patch.object(
            backend, "get_webhook_url", return_value=webhook_url
        )

        # Mock get_alias_id to raise KeyError (alias doesn't exist)
        mocker.patch.object(
            backend.cache, "get_alias_id", side_effect=KeyError()
        )

        # Mock API request for POST (create)
        mock_response = mocker.MagicMock()
        mock_response.json.return_value = {
            "id": alias_id,
            "name": email_account.email_address.split("@")[0],
        }
        mock_req = mocker.patch.object(
            backend.api, "req", return_value=mock_response
        )

        # Call create_email_account
        backend.create_email_account(email_account)

        # Verify API was called with correct data
        mock_req.assert_called_once()
        call_args = mock_req.call_args
        assert f"v1/domains/{domain_id}/aliases" in call_args[0][1]
        assert call_args[1]["data"] == IsPartialDict(
            name=email_account.email_address.split("@")[0],
            recipients=[webhook_url],
            is_enabled=True,
        )

        # Verify alias ID was cached
        redis_key = f"forwardemail:alias:{email_account.email_address}"
        assert mock_redis.get(redis_key) == alias_id.encode()

    ####################################################################
    #
    def test_delete_email_account_by_address(
        self,
        server_factory: Callable[..., Server],
        use_fakeredis: redis.StrictRedis,
        mocker: MockerFixture,
        faker: Faker,
    ) -> None:
        """
        Given an email address with cached alias ID
        When delete_email_account_by_address is called
        Then it should delete the alias via API and remove from cache
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        email_address = f"test@{server.domain_name}"
        domain_id = faker.uuid4()
        alias_id = faker.uuid4()

        # Use the fakeredis client from autouse fixture and set up cache
        mock_redis = use_fakeredis
        mock_redis.set(f"forwardemail:domain:{server.domain_name}", domain_id)
        mock_redis.set(f"forwardemail:alias:{email_address}", alias_id)

        # Mock API request
        mock_req = mocker.patch.object(backend.api, "req")

        # Call delete_email_account_by_address
        backend.delete_email_account_by_address(email_address, server)

        # Verify API was called with DELETE
        mock_req.assert_called_once()
        call_args = mock_req.call_args
        assert f"v1/domains/{domain_id}/aliases/{alias_id}" in call_args[0][1]

        # Verify cache was cleared
        assert mock_redis.get(f"forwardemail:alias:{email_address}") is None

    ####################################################################
    #
    def test_list_email_accounts(
        self,
        server_factory: Callable[..., Server],
        mocker: MockerFixture,
        faker: Faker,
    ) -> None:
        """
        Given a server
        When list_email_accounts is called
        Then it should return all aliases from the API
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        domain_id = faker.uuid4()

        # Mock get_domain_id
        mocker.patch.object(
            backend.cache, "get_domain_id", return_value=domain_id
        )

        # Mock API response - paginated_request expects headers
        aliases_list = [
            {"id": faker.uuid4(), "name": "user1", "is_enabled": True},
            {"id": faker.uuid4(), "name": "user2", "is_enabled": False},
        ]
        mock_response = mocker.MagicMock()
        mock_response.json.return_value = aliases_list
        mock_response.headers = {"Link": ""}  # No pagination
        mock_req = mocker.patch.object(
            backend.api, "req", return_value=mock_response
        )

        # Call list_email_accounts
        result = backend.list_email_accounts(server)

        # Verify API was called
        mock_req.assert_called_once()
        call_args = mock_req.call_args
        assert f"v1/domains/{domain_id}/aliases" in call_args[0][1]

        # Verify result is a list of EmailAccountInfo objects
        assert isinstance(result, list)
        assert len(result) == 2
        assert result[0].email == f"user1@{server.domain_name}"
        assert result[0].name == "user1"
        assert result[0].enabled is True
        assert result[1].email == f"user2@{server.domain_name}"
        assert result[1].name == "user2"
        assert result[1].enabled is False

    ####################################################################
    #
    def test_create_update_email_account_creates_new_alias(
        self,
        email_account_factory: Callable[..., EmailAccount],
        mocker: MockerFixture,
        faker: Faker,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        Given an EmailAccount that doesn't exist on forwardemail.net
        When create_update_email_account is called
        Then it should create a new alias via POST
        """
        backend = ForwardEmailBackend()
        email_account = email_account_factory()
        domain_id = faker.uuid4()
        alias_id = faker.uuid4()

        # Mock get_domain_id
        mocker.patch.object(
            backend.cache, "get_domain_id", return_value=domain_id
        )

        # Mock get_webhook_url
        webhook_url = (
            f"https://example.com/webhook/{email_account.email_address}"
        )
        mocker.patch.object(
            backend, "get_webhook_url", return_value=webhook_url
        )

        # Mock get_alias_id to raise KeyError (alias doesn't exist)
        mock_get_alias_id = mocker.patch.object(
            backend.cache, "get_alias_id", side_effect=KeyError()
        )

        # Mock API request for POST (create)
        mock_response = mocker.MagicMock()
        mock_response.json.return_value = {
            "id": alias_id,
            "name": email_account.email_address.split("@")[0],
        }
        mock_api_req = mocker.patch.object(
            backend.api, "req", return_value=mock_response
        )

        # Mock cache.set_alias
        mock_set_alias = mocker.patch.object(backend.cache, "set_alias")

        # Call create_update_email_account
        backend.create_update_email_account(email_account)

        # Verify get_alias_id was called
        mock_get_alias_id.assert_called_once_with(
            domain_id, email_account.email_address
        )

        # Verify POST was called with correct data
        mock_api_req.assert_called_once()
        call_args = mock_api_req.call_args
        assert call_args[0][0].value == "post"  # HTTPMethod.POST
        assert f"v1/domains/{domain_id}/aliases" in call_args[0][1]
        assert call_args[1]["data"] == IsPartialDict(
            name=email_account.email_address.split("@")[0],
            recipients=[webhook_url],
            is_enabled=True,
            description=f"Email account for {_owner_display_name(email_account.owner)}",
        )

        # Verify cache.set_alias was called
        mock_set_alias.assert_called_once()

        # Verify logging
        assert "Created forwardemail.net alias for" in caplog.text
        assert email_account.email_address in caplog.text

    ####################################################################
    #
    def test_create_update_email_account_updates_existing_alias(
        self,
        email_account_factory: Callable[..., EmailAccount],
        mocker: MockerFixture,
        faker: Faker,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        Given an EmailAccount that already exists on forwardemail.net with a
        stale webhook URL
        When create_update_email_account is called
        Then it should GET the live alias, detect the drift, and PUT only the
        changed fields
        """
        backend = ForwardEmailBackend()
        email_account = email_account_factory()
        domain_id = faker.uuid4()
        alias_id = faker.uuid4()

        mocker.patch.object(
            backend.cache, "get_domain_id", return_value=domain_id
        )
        webhook_url = (
            f"https://example.com/webhook/{email_account.email_address}"
        )
        mocker.patch.object(
            backend, "get_webhook_url", return_value=webhook_url
        )
        mock_get_alias_id = mocker.patch.object(
            backend.cache, "get_alias_id", return_value=alias_id
        )

        # GET returns alias with a stale webhook URL so recipients will drift
        get_response = mocker.MagicMock()
        get_response.json.return_value = {
            "id": alias_id,
            "name": email_account.email_address.split("@")[0],
            "recipients": ["https://old-internal-host.example.com/hook"],
            "description": f"Email account for {_owner_display_name(email_account.owner)}",
            "has_recipient_verification": False,
            "is_enabled": True,
            "has_imap": False,
            "has_pgp": False,
        }
        put_response = mocker.MagicMock()
        mock_api_req = mocker.patch.object(
            backend.api, "req", side_effect=[get_response, put_response]
        )
        mock_set_alias = mocker.patch.object(backend.cache, "set_alias")
        mock_delete_alias_data = mocker.patch.object(
            backend.cache, "delete_alias_data"
        )

        backend.create_update_email_account(email_account)

        mock_get_alias_id.assert_called_once_with(
            domain_id, email_account.email_address
        )

        # First call: GET to fetch live settings
        get_call = mock_api_req.call_args_list[0]
        assert get_call[0][0] == HTTPMethod.GET
        assert f"v1/domains/{domain_id}/aliases/{alias_id}" in get_call[0][1]

        # Second call: PUT with the full wanted dict (ForwardEmail replaces all
        # fields on PUT, so we must send the complete desired state)
        put_call = mock_api_req.call_args_list[1]
        assert put_call[0][0] == HTTPMethod.PUT
        assert f"v1/domains/{domain_id}/aliases/{alias_id}" in put_call[0][1]
        assert put_call[1]["data"] == {
            **backend.DEFAULT_ALIAS_SETTINGS,
            "is_enabled": email_account.enabled,
            "recipients": [webhook_url],
            "description": f"Email account for {_owner_display_name(email_account.owner)}",
        }

        # set_alias called once (for the GET); after PUT the cache is
        # invalidated so the next call fetches fresh state.
        mock_set_alias.assert_called_once()
        mock_delete_alias_data.assert_called_once_with(
            email_account.email_address
        )
        assert "settings updated" in caplog.text
        assert email_account.email_address in caplog.text

    ####################################################################
    #
    def test_create_update_email_account_no_put_when_settings_match(
        self,
        email_account_factory: Callable[..., EmailAccount],
        mocker: MockerFixture,
        faker: Faker,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        Given an EmailAccount whose live alias already matches DEFAULT_ALIAS_SETTINGS
        and has the correct webhook URL
        When create_update_email_account is called
        Then it should GET the live alias but issue no PUT
        """
        backend = ForwardEmailBackend()
        email_account = email_account_factory()
        domain_id = faker.uuid4()
        alias_id = faker.uuid4()

        mocker.patch.object(
            backend.cache, "get_domain_id", return_value=domain_id
        )
        webhook_url = (
            f"https://example.com/webhook/{email_account.email_address}"
        )
        mocker.patch.object(
            backend, "get_webhook_url", return_value=webhook_url
        )
        mocker.patch.object(
            backend.cache, "get_alias_id", return_value=alias_id
        )

        # GET returns alias that already matches everything we want
        get_response = mocker.MagicMock()
        get_response.json.return_value = {
            "id": alias_id,
            "name": email_account.email_address.split("@")[0],
            "recipients": [webhook_url],
            "description": f"Email account for {_owner_display_name(email_account.owner)}",
            "is_enabled": email_account.enabled,
            **backend.DEFAULT_ALIAS_SETTINGS,
        }
        mock_api_req = mocker.patch.object(
            backend.api, "req", return_value=get_response
        )
        mock_set_alias = mocker.patch.object(backend.cache, "set_alias")

        backend.create_update_email_account(email_account)

        # Only the GET should have been called; no PUT
        assert mock_api_req.call_count == 1
        assert mock_api_req.call_args[0][0] == HTTPMethod.GET
        mock_set_alias.assert_called_once()

    ####################################################################
    #
    def test_create_update_email_account_raises_on_non_404_error(
        self,
        email_account_factory: Callable[..., EmailAccount],
        mocker: MockerFixture,
        faker: Faker,
    ) -> None:
        """
        Given an EmailAccount
        When create_update_email_account is called and get_alias_id raises non-404 error
        Then it should re-raise the error
        """
        backend = ForwardEmailBackend()
        email_account = email_account_factory()
        domain_id = faker.uuid4()

        # Mock get_domain_id
        mocker.patch.object(
            backend.cache, "get_domain_id", return_value=domain_id
        )

        # Mock get_webhook_url
        webhook_url = (
            f"https://example.com/webhook/{email_account.email_address}"
        )
        mocker.patch.object(
            backend, "get_webhook_url", return_value=webhook_url
        )

        # Mock get_alias_id to raise 500 error (server error); cache.get_alias_id
        # converts 404 → KeyError but re-raises other HTTPErrors unchanged
        mock_error = HTTPError(
            url="http://test.com",
            code=500,
            msg="Internal Server Error",
            hdrs=HTTPMessage(),
            fp=BytesIO(b""),
        )
        mocker.patch.object(
            backend.cache, "get_alias_id", side_effect=mock_error
        )

        # Call should raise the HTTPError
        with pytest.raises(HTTPError) as exc_info:
            backend.create_update_email_account(email_account)

        assert exc_info.value.code == 500

    ####################################################################
    #
    def test_create_update_email_account_constructs_correct_alias_data(
        self,
        email_account_factory: Callable[..., EmailAccount],
        mocker: MockerFixture,
        faker: Faker,
    ) -> None:
        """
        Given an EmailAccount that does not yet exist on forwardemail.net
        When create_update_email_account is called
        Then the POST payload should contain name, recipients, description,
        and all DEFAULT_ALIAS_SETTINGS fields
        """
        backend = ForwardEmailBackend()
        email_account = email_account_factory()
        domain_id = faker.uuid4()
        alias_id = faker.uuid4()

        mocker.patch.object(
            backend.cache, "get_domain_id", return_value=domain_id
        )
        webhook_url = (
            f"https://example.com/webhook/{email_account.email_address}"
        )
        mocker.patch.object(
            backend, "get_webhook_url", return_value=webhook_url
        )

        # Alias does not exist → POST path
        mocker.patch.object(
            backend.cache, "get_alias_id", side_effect=KeyError()
        )

        mock_response = mocker.MagicMock()
        mock_response.json.return_value = {
            "id": alias_id,
            "name": email_account.email_address.split("@")[0],
        }
        mock_api_req = mocker.patch.object(
            backend.api, "req", return_value=mock_response
        )
        mocker.patch.object(backend.cache, "set_alias")

        backend.create_update_email_account(email_account)

        # Verify POST was called and the payload has the full data structure
        call_args = mock_api_req.call_args
        assert call_args[0][0] == HTTPMethod.POST
        alias_data = call_args[1]["data"]

        assert alias_data["name"] == email_account.email_address.split("@")[0]
        assert alias_data["recipients"] == [webhook_url]
        assert (
            alias_data["description"]
            == f"Email account for {_owner_display_name(email_account.owner)}"
        )
        assert alias_data["has_recipient_verification"] is False
        assert alias_data["is_enabled"] == email_account.enabled
        assert alias_data["has_imap"] is False
        assert alias_data["has_pgp"] is False


########################################################################
########################################################################
#
class TestForwardEmailCache:
    """Tests for the ForwardEmailCache Redis-backed cache layer."""

    ####################################################################
    #
    @pytest.fixture
    def mock_api(self, mocker: MockerFixture):
        return mocker.MagicMock(spec=APIClient)

    ####################################################################
    #
    @pytest.fixture
    def cache(self, use_fakeredis: redis.StrictRedis, mock_api: MagicMock):
        return ForwardEmailCache(use_fakeredis, mock_api)

    ####################################################################
    #
    def test_key_format(self, cache: ForwardEmailCache, faker: Faker) -> None:
        """
        GIVEN: a ForwardEmailCache instance
        WHEN:  _key() is called with an ObjType and a name
        THEN:  the key should follow the forwardemail:<obj_type>:<name> schema
        """
        from as_email.providers.forwardemail import ObjType

        domain_name = faker.domain_name()
        assert cache._key(ObjType.DOMAIN, domain_name) == (
            f"forwardemail:domain:{domain_name}"
        )

        email = faker.email()
        assert cache._key(ObjType.ALIAS, email) == (
            f"forwardemail:alias:{email}"
        )

    ####################################################################
    #
    def test_set_domain_caches_id(
        self,
        cache: ForwardEmailCache,
        use_fakeredis: redis.StrictRedis,
        faker: Faker,
    ) -> None:
        """
        GIVEN: a domain info dict from the forwardemail.net API
        WHEN:  set_domain() is called
        THEN:  the domain ID is stored in Redis under the correct key
        """
        domain_name = faker.domain_name()
        domain_id = faker.uuid4()
        cache.set_domain({"name": domain_name, "id": domain_id})

        key = f"forwardemail:domain:{domain_name}"
        assert use_fakeredis.get(key) == domain_id.encode()

    ####################################################################
    #
    def test_set_alias_caches_id(
        self,
        cache: ForwardEmailCache,
        use_fakeredis: redis.StrictRedis,
        faker: Faker,
    ) -> None:
        """
        GIVEN: an alias info dict and the domain name it belongs to
        WHEN:  set_alias() is called
        THEN:  the alias ID is stored keyed by the full email address
        """
        mailbox = faker.user_name()
        domain_name = faker.domain_name()
        alias_id = faker.uuid4()
        cache.set_alias({"name": mailbox, "id": alias_id}, domain_name)

        key = f"forwardemail:alias:{mailbox}@{domain_name}"
        assert use_fakeredis.get(key) == alias_id.encode()

    ####################################################################
    #
    def test_delete_domain_removes_from_cache(
        self,
        cache: ForwardEmailCache,
        use_fakeredis: redis.StrictRedis,
        faker: Faker,
    ) -> None:
        """
        GIVEN: a domain ID already in the cache
        WHEN:  delete_domain() is called
        THEN:  the key is removed from Redis
        """
        domain_name = faker.domain_name()
        domain_id = faker.uuid4()
        cache.set_domain({"name": domain_name, "id": domain_id})

        cache.delete_domain(domain_name)

        assert use_fakeredis.get(f"forwardemail:domain:{domain_name}") is None

    ####################################################################
    #
    def test_delete_alias_removes_from_cache(
        self,
        cache: ForwardEmailCache,
        use_fakeredis: redis.StrictRedis,
        faker: Faker,
    ) -> None:
        """
        GIVEN: an alias ID already in the cache
        WHEN:  delete_alias() is called with the full email address
        THEN:  the key is removed from Redis
        """
        mailbox = faker.user_name()
        domain_name = faker.domain_name()
        email_address = f"{mailbox}@{domain_name}"
        alias_id = faker.uuid4()
        cache.set_alias({"name": mailbox, "id": alias_id}, domain_name)

        cache.delete_alias(email_address)

        assert use_fakeredis.get(f"forwardemail:alias:{email_address}") is None

    ####################################################################
    #
    def test_all_domains_fetched_timestamp(
        self, cache: ForwardEmailCache, use_fakeredis: redis.StrictRedis
    ) -> None:
        """
        GIVEN: a fresh cache with no refresh timestamp
        WHEN:  set_all_domains_fetched() is called
        THEN:  get_all_domains_fetched() returns a non-None string, and before
               the call it returns None
        """
        assert cache.get_all_domains_fetched() is None

        cache.set_all_domains_fetched()

        timestamp = cache.get_all_domains_fetched()
        assert timestamp is not None
        assert isinstance(timestamp, str)

    ####################################################################
    #
    def test_get_cached_domain_id_returns_none_on_miss(
        self, cache: ForwardEmailCache, faker: Faker
    ) -> None:
        """
        GIVEN: a domain name not in the cache
        WHEN:  get_cached_domain_id() is called
        THEN:  it returns None without hitting the API
        """
        assert cache.get_cached_domain_id(faker.domain_name()) is None

    ####################################################################
    #
    def test_get_cached_alias_id_returns_none_on_miss(
        self, cache: ForwardEmailCache, faker: Faker
    ) -> None:
        """
        GIVEN: an email address not in the cache
        WHEN:  get_cached_alias_id() is called
        THEN:  it returns None without hitting the API
        """
        assert cache.get_cached_alias_id(faker.email()) is None

    ####################################################################
    #
    def test_get_domain_id_returns_cached_value(
        self, cache: ForwardEmailCache, mock_api: MagicMock, faker: Faker
    ) -> None:
        """
        GIVEN: a domain ID already in the cache
        WHEN:  get_domain_id() is called
        THEN:  it returns the cached value without calling the API
        """
        domain_name = faker.domain_name()
        domain_id = faker.uuid4()
        cache.set_domain({"name": domain_name, "id": domain_id})

        result = cache.get_domain_id(domain_name)

        assert result == domain_id
        mock_api.req.assert_not_called()

    ####################################################################
    #
    def test_get_domain_id_fetches_from_api_on_miss(
        self, cache: ForwardEmailCache, mock_api: MagicMock, faker: Faker
    ) -> None:
        """
        GIVEN: a domain not in the cache but existing on forwardemail.net
        WHEN:  get_domain_id() is called
        THEN:  it fetches the domain from the API, caches the ID, and returns it
        """
        domain_name = faker.domain_name()
        domain_id = faker.uuid4()
        mock_api.req.return_value.json.return_value = {
            "id": domain_id,
            "name": domain_name,
        }

        result = cache.get_domain_id(domain_name)

        assert result == domain_id
        mock_api.req.assert_called_once()
        # Subsequent call should use the cache
        mock_api.req.reset_mock()
        assert cache.get_domain_id(domain_name) == domain_id
        mock_api.req.assert_not_called()

    ####################################################################
    #
    def test_get_domain_id_raises_key_error_when_not_found(
        self, cache: ForwardEmailCache, mock_api: MagicMock, faker: Faker
    ) -> None:
        """
        GIVEN: a domain that does not exist on forwardemail.net
        WHEN:  get_domain_id() is called
        THEN:  it raises KeyError (not Http404 or HTTPError)
        """
        domain_name = faker.domain_name()
        mock_api.req.side_effect = HTTPError(
            url=f"https://api.forwardemail.net/v1/domains/{domain_name}",
            code=404,
            msg="Not Found",
            hdrs=HTTPMessage(),
            fp=BytesIO(b""),
        )

        with pytest.raises(KeyError) as exc_info:
            cache.get_domain_id(domain_name)

        assert domain_name in str(exc_info.value)
        assert "does not exist on forwardemail.net" in str(exc_info.value)

    ####################################################################
    #
    def test_get_domain_id_reraises_non_404_errors(
        self, cache: ForwardEmailCache, mock_api: MagicMock, faker: Faker
    ) -> None:
        """
        GIVEN: the forwardemail.net API returns a non-404 error
        WHEN:  get_domain_id() is called
        THEN:  the HTTPError is re-raised unchanged
        """
        domain_name = faker.domain_name()
        mock_api.req.side_effect = HTTPError(
            url="http://test.com",
            code=500,
            msg="Internal Server Error",
            hdrs=HTTPMessage(),
            fp=BytesIO(b""),
        )

        with pytest.raises(HTTPError) as exc_info:
            cache.get_domain_id(domain_name)

        assert exc_info.value.code == 500

    ####################################################################
    #
    def test_get_alias_id_returns_cached_value(
        self, cache: ForwardEmailCache, mock_api: MagicMock, faker: Faker
    ) -> None:
        """
        GIVEN: an alias ID already in the cache
        WHEN:  get_alias_id() is called
        THEN:  it returns the cached value without calling the API
        """
        mailbox = faker.user_name()
        domain_name = faker.domain_name()
        domain_id = faker.uuid4()
        alias_id = faker.uuid4()
        cache.set_alias({"name": mailbox, "id": alias_id}, domain_name)

        result = cache.get_alias_id(domain_id, f"{mailbox}@{domain_name}")

        assert result == alias_id
        mock_api.req.assert_not_called()

    ####################################################################
    #
    def test_get_alias_id_fetches_from_api_on_miss(
        self, cache: ForwardEmailCache, mock_api: MagicMock, faker: Faker
    ) -> None:
        """
        GIVEN: an alias not in the cache but existing on forwardemail.net
        WHEN:  get_alias_id() is called
        THEN:  it fetches the alias from the API, caches the ID, and returns it
        """
        mailbox = faker.user_name()
        domain_name = faker.domain_name()
        domain_id = faker.uuid4()
        alias_id = faker.uuid4()
        email_address = f"{mailbox}@{domain_name}"
        mock_api.req.return_value.json.return_value = {
            "id": alias_id,
            "name": mailbox,
        }

        result = cache.get_alias_id(domain_id, email_address)

        assert result == alias_id
        mock_api.req.assert_called_once()
        # Subsequent call should use the cache
        mock_api.req.reset_mock()
        assert cache.get_alias_id(domain_id, email_address) == alias_id
        mock_api.req.assert_not_called()

    ####################################################################
    #
    def test_get_alias_id_raises_key_error_when_not_found(
        self, cache: ForwardEmailCache, mock_api: MagicMock, faker: Faker
    ) -> None:
        """
        GIVEN: an alias that does not exist on forwardemail.net
        WHEN:  get_alias_id() is called
        THEN:  it raises KeyError (not Http404 or HTTPError)
        """
        domain_id = faker.uuid4()
        email_address = faker.email()
        mock_api.req.side_effect = HTTPError(
            url=f"https://api.forwardemail.net/v1/domains/{domain_id}/alias",
            code=404,
            msg="Not Found",
            hdrs=HTTPMessage(),
            fp=BytesIO(b""),
        )

        with pytest.raises(KeyError) as exc_info:
            cache.get_alias_id(domain_id, email_address)

        assert email_address in str(exc_info.value)
        assert "does not exist on forwardemail.net" in str(exc_info.value)

    ####################################################################
    #
    def test_get_alias_id_reraises_non_404_errors(
        self, cache: ForwardEmailCache, mock_api: MagicMock, faker: Faker
    ) -> None:
        """
        GIVEN: the forwardemail.net API returns a non-404 error
        WHEN:  get_alias_id() is called
        THEN:  the HTTPError is re-raised unchanged
        """
        domain_id = faker.uuid4()
        email_address = faker.email()
        mock_api.req.side_effect = HTTPError(
            url="http://test.com",
            code=503,
            msg="Service Unavailable",
            hdrs=HTTPMessage(),
            fp=BytesIO(b""),
        )

        with pytest.raises(HTTPError) as exc_info:
            cache.get_alias_id(domain_id, email_address)

        assert exc_info.value.code == 503


########################################################################
########################################################################
#
class TestRateLimitInfo:
    """Tests for the RateLimitInfo dataclass computed properties."""

    ####################################################################
    #
    @pytest.mark.parametrize(
        "remaining,limit,expected",
        [
            pytest.param(25, 100, 25.0, id="normal"),
            pytest.param(0, 0, 100.0, id="zero-limit-avoids-divide-by-zero"),
        ],
    )
    def test_percent_remaining(
        self, remaining: int, limit: int, expected: float
    ) -> None:
        """
        GIVEN: a RateLimitInfo with varying remaining/limit values
        WHEN:  percent_remaining is accessed
        THEN:  it returns (remaining/limit)*100, or 100.0 when limit is 0
        """
        info = RateLimitInfo(
            remaining=remaining, reset_timestamp=0, limit=limit, last_updated=0
        )
        assert info.percent_remaining == expected

    ####################################################################
    #
    @pytest.mark.parametrize(
        "seconds_offset,expected",
        [
            pytest.param(-100, True, id="past-timestamp"),
            pytest.param(3600, False, id="future-timestamp"),
        ],
    )
    def test_is_expired(self, seconds_offset: int, expected: bool) -> None:
        """
        GIVEN: a RateLimitInfo with reset_timestamp in the past or future
        WHEN:  is_expired is accessed
        THEN:  it returns True for past timestamps, False for future ones
        """
        info = RateLimitInfo(
            remaining=10,
            reset_timestamp=int(time.time()) + seconds_offset,
            limit=100,
            last_updated=0,
        )
        assert info.is_expired is expected

    ####################################################################
    #
    @pytest.mark.parametrize(
        "seconds_offset,expected",
        [
            pytest.param(
                60, pytest.approx(60.0, abs=1.0), id="future-timestamp"
            ),
            pytest.param(-100, 0, id="past-timestamp-clamped-to-zero"),
        ],
    )
    def test_seconds_until_reset(
        self, seconds_offset: int, expected: float
    ) -> None:
        """
        GIVEN: a RateLimitInfo with reset_timestamp in the past or future
        WHEN:  seconds_until_reset is accessed
        THEN:  it returns the seconds remaining, or 0 if the window has passed
        """
        info = RateLimitInfo(
            remaining=10,
            reset_timestamp=int(time.time()) + seconds_offset,
            limit=100,
            last_updated=0,
        )
        assert info.seconds_until_reset == expected


########################################################################
########################################################################
#
class TestRateLimiter:
    """Tests for the process-global RateLimiter throttling behavior."""

    ####################################################################
    #
    @pytest.fixture
    def limiter(self) -> RateLimiter:
        return RateLimiter()

    ####################################################################
    #
    # update_from_headers
    ####################################################################

    ####################################################################
    #
    def test_update_from_headers_sets_rate_limit(
        self, limiter: RateLimiter
    ) -> None:
        """
        GIVEN: a response with all three X-RateLimit-* headers present
        WHEN:  update_from_headers is called
        THEN:  _info is populated with the correct values
        """
        assert limiter._info is None

        limiter.update_from_headers(
            {
                "X-RateLimit-Remaining": "42",
                "X-RateLimit-Reset": "9999999999",
                "X-RateLimit-Limit": "100",
            }
        )

        assert limiter._info is not None
        assert limiter._info.remaining == 42
        assert limiter._info.reset_timestamp == 9999999999
        assert limiter._info.limit == 100

    ####################################################################
    #
    @pytest.mark.parametrize(
        "headers",
        [
            pytest.param(
                {"Content-Type": "application/json"},
                id="no-rate-limit-headers",
            ),
            pytest.param(
                {"X-RateLimit-Remaining": "42", "X-RateLimit-Limit": "100"},
                id="missing-reset-header",
            ),
        ],
    )
    def test_update_from_headers_noop_when_headers_incomplete(
        self, limiter: RateLimiter, headers: dict
    ) -> None:
        """
        GIVEN: a response missing at least one of the three X-RateLimit-* headers
        WHEN:  update_from_headers is called
        THEN:  _info remains None (all three must be present)
        """
        limiter.update_from_headers(headers)

        assert limiter._info is None

    ####################################################################
    #
    def test_update_from_headers_handles_malformed_values(
        self, limiter: RateLimiter, caplog: pytest.LogCaptureFixture
    ) -> None:
        """
        GIVEN: X-RateLimit-* headers containing a non-integer value
        WHEN:  update_from_headers is called
        THEN:  the parse error is caught and logged; _info remains None
        """
        limiter.update_from_headers(
            {
                "X-RateLimit-Remaining": "not-a-number",
                "X-RateLimit-Reset": "9999999999",
                "X-RateLimit-Limit": "100",
            }
        )

        assert limiter._info is None
        assert "Failed to parse rate limit headers" in caplog.text

    ####################################################################
    #
    @pytest.mark.parametrize(
        "remaining,expect_warning",
        [
            pytest.param(10, True, id="10-percent-remaining-warns"),
            pytest.param(50, False, id="50-percent-remaining-no-warn"),
        ],
    )
    def test_update_from_headers_low_capacity_warning(
        self,
        limiter: RateLimiter,
        caplog: pytest.LogCaptureFixture,
        remaining: int,
        expect_warning: bool,
    ) -> None:
        """
        GIVEN: X-RateLimit-* headers with varying remaining capacity
        WHEN:  update_from_headers is called
        THEN:  a warning is logged when remaining capacity is below 20%
        """
        limiter.update_from_headers(
            {
                "X-RateLimit-Remaining": str(remaining),
                "X-RateLimit-Reset": "9999999999",
                "X-RateLimit-Limit": "100",
            }
        )

        assert ("Rate limit warning" in caplog.text) is expect_warning

    ####################################################################
    #
    # _should_throttle
    ####################################################################

    ####################################################################
    #
    def test_should_throttle_false_when_no_rate_limit(
        self, limiter: RateLimiter
    ) -> None:
        """
        GIVEN: a RateLimiter with no rate limit info yet (_info is None)
        WHEN:  _should_throttle is called
        THEN:  it returns False
        """
        assert limiter._info is None
        assert limiter._should_throttle() is False

    ####################################################################
    #
    @pytest.mark.parametrize(
        "remaining,seconds_offset,expected",
        [
            pytest.param(2, -100, False, id="expired-window"),
            pytest.param(50, 3600, False, id="50-percent-above-threshold"),
            pytest.param(10, 3600, True, id="10-percent-at-threshold-boundary"),
            pytest.param(3, 3600, True, id="3-percent-below-threshold"),
        ],
    )
    def test_should_throttle_with_active_rate_limit(
        self,
        limiter: RateLimiter,
        remaining: int,
        seconds_offset: int,
        expected: bool,
    ) -> None:
        """
        GIVEN: a RateLimiter with a RateLimitInfo at various remaining levels
        WHEN:  _should_throttle is called
        THEN:  it returns True only when remaining <= 10% of limit and not expired
        """
        limiter._info = RateLimitInfo(
            remaining=remaining,
            reset_timestamp=int(time.time()) + seconds_offset,
            limit=100,
            last_updated=0,
        )
        assert limiter._should_throttle() is expected

    ####################################################################
    #
    # _calculate_sleep_time
    ####################################################################

    ####################################################################
    #
    def test_calculate_sleep_zero_when_no_rate_limit(
        self, limiter: RateLimiter
    ) -> None:
        """
        GIVEN: a RateLimiter with no rate limit info (_info is None)
        WHEN:  _calculate_sleep_time is called
        THEN:  it returns 0
        """
        assert limiter._info is None
        assert limiter._calculate_sleep_time() == 0

    ####################################################################
    #
    def test_calculate_sleep_zero_when_expired(
        self, limiter: RateLimiter
    ) -> None:
        """
        GIVEN: a RateLimiter whose rate limit window has already expired
        WHEN:  _calculate_sleep_time is called
        THEN:  it returns 0
        """
        limiter._info = RateLimitInfo(
            remaining=2,
            reset_timestamp=int(time.time()) - 100,
            limit=100,
            last_updated=0,
        )
        assert limiter._calculate_sleep_time() == 0

    ####################################################################
    #
    @pytest.mark.parametrize(
        "remaining,reset_offset,expected",
        [
            pytest.param(
                3,
                60,
                pytest.approx(60.0),
                id="below-min-reserved-waits-for-reset",
            ),
            pytest.param(
                10,
                10,
                pytest.approx(2.0),
                id="spread-evenly-10s-over-5-available",
            ),
            pytest.param(
                10,
                100,
                5.0,
                id="capped-at-five-seconds",
            ),
            pytest.param(
                10,
                0,
                0,
                id="zero-seconds-until-reset",
            ),
        ],
    )
    def test_calculate_sleep_time_with_active_rate_limit(
        self,
        limiter: RateLimiter,
        mocker: MockerFixture,
        remaining: int,
        reset_offset: int,
        expected: float,
    ) -> None:
        """
        GIVEN: an active rate limit window with varying remaining requests and time
        WHEN:  _calculate_sleep_time is called (with time.time mocked to 1000.0)
        THEN:  it spreads remaining requests over the window, capped at 5 seconds
        """
        mocker.patch(
            "as_email.providers.forwardemail.time.time", return_value=1000.0
        )
        limiter._info = RateLimitInfo(
            remaining=remaining,
            reset_timestamp=int(1000 + reset_offset),
            limit=100,
            last_updated=1000.0,
        )
        assert limiter._calculate_sleep_time() == expected

    ####################################################################
    #
    # wait_if_needed
    ####################################################################

    ####################################################################
    #
    def test_wait_if_needed_sleeps_when_throttling(
        self, limiter: RateLimiter, mocker: MockerFixture
    ) -> None:
        """
        GIVEN: a RateLimiter that needs throttling with a 2.0s calculated sleep
        WHEN:  wait_if_needed is called
        THEN:  time.sleep is called with the calculated sleep time
        """
        mocker.patch.object(limiter, "_should_throttle", return_value=True)
        mocker.patch.object(limiter, "_calculate_sleep_time", return_value=2.0)
        mock_sleep = mocker.patch("as_email.providers.forwardemail.time.sleep")
        # Populate _info so the log statement inside wait_if_needed works
        limiter._info = RateLimitInfo(
            remaining=5,
            reset_timestamp=int(time.time()) + 60,
            limit=100,
            last_updated=0,
        )

        limiter.wait_if_needed()

        mock_sleep.assert_called_once_with(2.0)

    ####################################################################
    #
    @pytest.mark.parametrize(
        "should_throttle,sleep_time",
        [
            pytest.param(False, 2.0, id="not-throttling"),
            pytest.param(True, 0, id="throttling-but-zero-sleep-time"),
        ],
    )
    def test_wait_if_needed_no_sleep(
        self,
        limiter: RateLimiter,
        mocker: MockerFixture,
        should_throttle: bool,
        sleep_time: float,
    ) -> None:
        """
        GIVEN: either throttling is not needed, or the calculated sleep time is 0
        WHEN:  wait_if_needed is called
        THEN:  time.sleep is never called
        """
        mocker.patch.object(
            limiter, "_should_throttle", return_value=should_throttle
        )
        mocker.patch.object(
            limiter, "_calculate_sleep_time", return_value=sleep_time
        )
        mock_sleep = mocker.patch("as_email.providers.forwardemail.time.sleep")

        limiter.wait_if_needed()

        mock_sleep.assert_not_called()

    ####################################################################
    #
    def test_shared_across_api_clients(self) -> None:
        """
        GIVEN: two APIClient instances for the same provider
        WHEN:  one updates rate-limit state from headers
        THEN:  the other sees the updated state
        """
        client_a = APIClient("shared_test_provider")
        client_b = APIClient("shared_test_provider")

        assert client_a._limiter is client_b._limiter

        client_a._limiter.update_from_headers(
            {
                "X-RateLimit-Remaining": "7",
                "X-RateLimit-Reset": "9999999999",
                "X-RateLimit-Limit": "100",
            }
        )

        info = client_b._limiter.get_info()
        assert info is not None
        assert info["remaining"] == 7


########################################################################
########################################################################
#
class TestPaginatedRequest:
    """Tests for ForwardEmailBackend.paginated_request."""

    ####################################################################
    #
    @pytest.fixture
    def backend(self) -> ForwardEmailBackend:
        return ForwardEmailBackend()

    ####################################################################
    #
    def _make_response(
        self, mocker: MockerFixture, items: list, link_header: str = ""
    ):
        """Create a mock HTTP response with items and optional Link header."""
        resp = mocker.MagicMock()
        resp.json.return_value = items
        resp.headers = {"Link": link_header} if link_header else {}
        return resp

    ####################################################################
    #
    @pytest.mark.parametrize(
        "items",
        [
            pytest.param([{"id": "a"}, {"id": "b"}], id="two-items"),
            pytest.param([], id="empty-page"),
        ],
    )
    def test_single_page_returns_items(
        self, backend: ForwardEmailBackend, mocker: MockerFixture, items: list
    ) -> None:
        """
        GIVEN: a single-page endpoint (no Link: next header)
        WHEN:  paginated_request is called
        THEN:  exactly one API request is made and all items from that page are yielded
        """
        resp = self._make_response(mocker, items)
        mock_req = mocker.patch.object(backend.api, "req", return_value=resp)

        result = list(backend.paginated_request("v1/domains"))

        assert result == items
        mock_req.assert_called_once_with(HTTPMethod.GET, "v1/domains")

    ####################################################################
    #
    def test_two_pages_follows_next_link(
        self, backend: ForwardEmailBackend, mocker: MockerFixture
    ) -> None:
        """
        GIVEN: an endpoint that returns two pages via a Link: next header
        WHEN:  paginated_request is called
        THEN:  two API requests are made and items from both pages are yielded
               with the second request using the URL extracted from the Link header
        """
        next_url = "https://api.forwardemail.net/v1/domains?page=2"
        items_p1 = [{"id": "a"}]
        items_p2 = [{"id": "b"}, {"id": "c"}]
        resp1 = self._make_response(
            mocker,
            items_p1,
            f'<{next_url}>; rel="next", <{next_url}>; rel="last"',
        )
        resp2 = self._make_response(mocker, items_p2)
        mock_req = mocker.patch.object(
            backend.api, "req", side_effect=[resp1, resp2]
        )

        result = list(backend.paginated_request("v1/domains"))

        assert result == items_p1 + items_p2
        assert mock_req.call_count == 2
        mock_req.assert_any_call(HTTPMethod.GET, "v1/domains")
        mock_req.assert_any_call(HTTPMethod.GET, next_url)

    ####################################################################
    #
    def test_http_error_propagates(
        self, backend: ForwardEmailBackend, mocker: MockerFixture
    ) -> None:
        """
        GIVEN: an endpoint that returns a non-200 HTTP response
        WHEN:  paginated_request is called
        THEN:  the HTTPError raised by raise_for_status propagates to the caller
        """
        mock_req = mocker.patch.object(backend.api, "req")
        mock_req.return_value.raise_for_status.side_effect = HTTPError(
            "http://test.com", 404, "Not Found", HTTPMessage(), BytesIO(b"")
        )

        with pytest.raises(HTTPError):
            list(backend.paginated_request("v1/domains"))

    ####################################################################
    #
    @pytest.mark.parametrize(
        "link_header,expect_second_call",
        [
            pytest.param(
                "",
                False,
                id="empty-link-header",
            ),
            pytest.param(
                '<https://api.forwardemail.net/v1/domains?page=2>; rel="last", '
                '<https://api.forwardemail.net/v1/domains?page=1>; rel="first"',
                False,
                id="link-header-without-next-rel",
            ),
            pytest.param(
                '<https://api.forwardemail.net/v1/domains?page=2>; rel="next", '
                '<https://api.forwardemail.net/v1/domains?page=2>; rel="last"',
                True,
                id="link-header-with-next-rel",
            ),
        ],
    )
    def test_link_header_parsing(
        self,
        backend: ForwardEmailBackend,
        mocker: MockerFixture,
        link_header: str,
        expect_second_call: bool,
    ) -> None:
        """
        GIVEN: a first-page response with various Link header values
        WHEN:  paginated_request is called
        THEN:  a second API call is made only when rel="next" is present in the header
        """
        resp1 = self._make_response(mocker, [{"id": "x"}], link_header)
        resp2 = self._make_response(mocker, [])
        mock_req = mocker.patch.object(
            backend.api, "req", side_effect=[resp1, resp2]
        )

        list(backend.paginated_request("v1/domains"))

        expected_calls = 2 if expect_second_call else 1
        assert mock_req.call_count == expected_calls


########################################################################
########################################################################
#
class TestAPIClientReq:
    """Tests for APIClient.req() HTTP dispatch."""

    ####################################################################
    #
    @pytest.fixture
    def client(self) -> APIClient:
        return APIClient("test_provider")

    ####################################################################
    #
    def test_req_sends_json_not_form_encoded(
        self, client: APIClient, mocker: MockerFixture
    ) -> None:
        """
        GIVEN: an APIClient and a data dict containing Python booleans
        WHEN:  req() is called with that data
        THEN:  requests.request is called with json=data (not data=data) so
               that Python booleans are serialised as JSON true/false rather
               than the strings "True"/"False" which the ForwardEmail API
               rejects with a 400
        """
        mock_response = mocker.MagicMock()
        mock_response.status_code = 200
        mock_response.headers = {}
        mock_requests = mocker.patch(
            "as_email.providers.forwardemail.requests.request",
            return_value=mock_response,
        )
        mocker.patch(
            "as_email.providers.forwardemail.get_provider_token",
            return_value="test-token",
        )

        payload = {
            "catchall": False,
            "has_virus_protection": True,
            "name": "example.org",
        }
        client.req(HTTPMethod.POST, "v1/domains", data=payload)

        _, kwargs = mock_requests.call_args
        assert "json" in kwargs, "req() must use json= not data="
        assert "data" not in kwargs, (
            "req() must not use data= (causes bool serialisation as 'True'/'False')"
        )
        assert kwargs["json"] == payload


########################################################################
########################################################################
#
class TestForwardEmailSendEmailAPI:
    """Tests for ForwardEmailBackend.send_email_api."""

    ####################################################################
    #
    @pytest.fixture(autouse=True)
    def mock_spool_message(self, mocker: MockerFixture):
        return mocker.patch("as_email.providers.forwardemail.spool_message")

    ####################################################################
    #
    @pytest.fixture(autouse=True)
    def mock_signal_tasks(self, mocker: MockerFixture):
        mocker.patch("as_email.signals.HUEY.enqueue")

    ####################################################################
    #
    def test_send_email_api_success(
        self,
        server_factory: Callable[..., Server],
        email_factory: Callable[..., EmailMessage],
        mocker: MockerFixture,
        mock_spool_message: MagicMock,
    ) -> None:
        """
        GIVEN: a ForwardEmailBackend and a valid email message
        WHEN:  send_email_api is called and the API accepts it
        THEN:  it returns True and does not spool
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        msg = email_factory()
        mock_req = mocker.patch.object(backend.api, "req")

        result = backend.send_email_api(server=server, message=msg)

        assert result is True
        mock_req.assert_called_once_with(
            HTTPMethod.POST,
            "v1/emails",
            data={"raw": msg.as_string(policy=email.policy.SMTP)},
        )
        mock_spool_message.assert_not_called()

    ####################################################################
    #
    @pytest.mark.parametrize("status_code", [408, 429, 500, 502, 503, 504])
    def test_send_email_api_retryable_spools(
        self,
        server_factory: Callable[..., Server],
        email_factory: Callable[..., EmailMessage],
        mocker: MockerFixture,
        mock_spool_message: MagicMock,
        caplog: pytest.LogCaptureFixture,
        status_code: int,
    ) -> None:
        """
        GIVEN: a ForwardEmailBackend and a retryable HTTP error from the API
        WHEN:  send_email_api is called with spool_on_retryable=True
        THEN:  it returns False, spools the message, and logs a warning
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        msg = email_factory()
        error = HTTPError(
            "url", status_code, "reason", HTTPMessage(), BytesIO(b"")
        )
        mocker.patch.object(backend.api, "req", side_effect=error)

        result = backend.send_email_api(
            server=server, message=msg, spool_on_retryable=True
        )

        assert result is False
        mock_spool_message.assert_called_once_with(
            server.outgoing_spool_dir, msg.as_bytes()
        )
        assert "Transient error" in caplog.text
        assert "Spooling for retry" in caplog.text

    ####################################################################
    #
    @pytest.mark.parametrize("status_code", [408, 500])
    def test_send_email_api_retryable_no_spool(
        self,
        server_factory: Callable[..., Server],
        email_factory: Callable[..., EmailMessage],
        mocker: MockerFixture,
        mock_spool_message: MagicMock,
        caplog: pytest.LogCaptureFixture,
        status_code: int,
    ) -> None:
        """
        GIVEN: a ForwardEmailBackend and a retryable HTTP error from the API
        WHEN:  send_email_api is called with spool_on_retryable=False
        THEN:  it returns False, does NOT spool, and logs a warning
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        msg = email_factory()
        error = HTTPError(
            "url", status_code, "reason", HTTPMessage(), BytesIO(b"")
        )
        mocker.patch.object(backend.api, "req", side_effect=error)

        result = backend.send_email_api(
            server=server, message=msg, spool_on_retryable=False
        )

        assert result is False
        mock_spool_message.assert_not_called()
        assert "Not spooling" in caplog.text

    ####################################################################
    #
    def test_send_email_api_non_retryable_raises(
        self,
        server_factory: Callable[..., Server],
        email_factory: Callable[..., EmailMessage],
        mocker: MockerFixture,
        mock_spool_message: MagicMock,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        GIVEN: a ForwardEmailBackend and a non-retryable HTTP error (e.g. 422)
        WHEN:  send_email_api is called
        THEN:  the HTTPError is re-raised and the message is not spooled
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        msg = email_factory()
        error = HTTPError(
            "url", 422, "Unprocessable Entity", HTTPMessage(), BytesIO(b"")
        )
        mocker.patch.object(backend.api, "req", side_effect=error)

        with pytest.raises(HTTPError) as exc_info:
            backend.send_email_api(server=server, message=msg)

        assert exc_info.value.code == 422
        mock_spool_message.assert_not_called()
        assert "Failed to send email" in caplog.text

    ####################################################################
    #
    def test_send_email_dispatches_to_api(
        self,
        server_factory: Callable[..., Server],
        email_factory: Callable[..., EmailMessage],
        mocker: MockerFixture,
        mock_spool_message: MagicMock,
    ) -> None:
        """
        GIVEN: a ForwardEmailBackend
        WHEN:  send_email() is called
        THEN:  it delegates to send_email_api() with the same arguments
        """
        backend = ForwardEmailBackend()
        server = server_factory()
        msg = email_factory()
        mock_send_api = mocker.patch.object(
            backend, "send_email_api", return_value=True
        )

        result = backend.send_email(
            server=server, message=msg, spool_on_retryable=False
        )

        assert result is True
        mock_send_api.assert_called_once_with(server, msg, None, None, False)

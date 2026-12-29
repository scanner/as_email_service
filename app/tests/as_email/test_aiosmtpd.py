#!/usr/bin/env python
#
"""
Test the aiosmtpd daemon/django command.
"""

# system imports
#
import email
import email.policy
import logging
import re
from collections.abc import Callable, Generator
from datetime import UTC, datetime
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

# 3rd party imports
#
import pytest
from aiosmtpd.smtp import SMTP, LoginPassword
from aiosmtpd.smtp import Envelope as SMTPEnvelope
from aiosmtpd.smtp import Session as SMTPSession
from asgiref.sync import sync_to_async
from dirty_equals import Contains
from faker import Faker
from pytest_mock import MockerFixture

# Project imports
#
from as_email.management.commands.aiosmtpd import (
    SEC_AUTH_FAIL_NOUSER,
    SEC_AUTH_FAIL_PASSWD,
    SEC_AUTH_FAIL_PROTECTED,
    SEC_CONN_DENIED,
    SEC_CONN_FLOOD,
    SEC_DNSBL_REJECT,
    Authenticator,
    Command,
    RelayHandler,
    build_received_header,
    categorize_recipients,
    format_dnsbl_providers,
    port_or_off,
    prepend_received_header,
    relay_email_to_provider,
    validate_from_header,
)
from as_email.models import EmailAccount, InactiveEmail, Server

pytestmark = pytest.mark.django_db(transaction=True)


########################################################################
#
####################################################################
#
@pytest.fixture
def mock_tarpit_delay(mocker: MockerFixture) -> AsyncMock:
    """
    Fixture to mock tarpit_delay to avoid waiting during tests.
    Returns the mock so tests can verify it was called if needed.
    """
    return mocker.patch(
        "as_email.management.commands.aiosmtpd.tarpit_delay",
        new_callable=mocker.AsyncMock,
    )


########################################################################
########################################################################
#
class TestHelperFunctions:
    """Tests for standalone helper functions."""

    ####################################################################
    #
    def test_format_dnsbl_providers_empty(self) -> None:
        """
        Given an empty list of DNSBL providers
        When format_dnsbl_providers is called
        Then it should return an empty string
        """
        result = format_dnsbl_providers([])
        assert result == ""

    ####################################################################
    #
    def test_format_dnsbl_providers_single_provider_single_category(
        self,
    ) -> None:
        """
        Given a single DNSBL provider with one category
        When format_dnsbl_providers is called
        Then it should return "provider: category" format
        """
        providers = [("spamhaus.org", ["spam"])]
        result = format_dnsbl_providers(providers)
        assert result == "spamhaus.org: spam"

    ####################################################################
    #
    def test_format_dnsbl_providers_single_provider_multiple_categories(
        self,
    ) -> None:
        """
        Given a single DNSBL provider with multiple categories
        When format_dnsbl_providers is called
        Then it should return categories comma-separated
        """
        providers = [("spamhaus.org", ["spam", "malware"])]
        result = format_dnsbl_providers(providers)
        assert result == "spamhaus.org: spam,malware"

    ####################################################################
    #
    def test_format_dnsbl_providers_multiple_providers(self) -> None:
        """
        Given multiple DNSBL providers with various categories
        When format_dnsbl_providers is called
        Then it should return all providers comma-separated
        """
        providers = [
            ("spamhaus.org", ["spam"]),
            ("barracuda.com", ["malware", "phishing"]),
        ]
        result = format_dnsbl_providers(providers)
        assert "spamhaus.org: spam" in result
        assert "barracuda.com: malware,phishing" in result

    ####################################################################
    #
    def test_validate_from_header_unauthenticated(
        self, email_factory: Callable[..., EmailMessage]
    ) -> None:
        """
        Given an unauthenticated session (no account)
        When validate_from_header is called
        Then it should return None (no validation required)
        """
        msg = email_factory()
        result = validate_from_header(msg, None)
        assert result is None

    ####################################################################
    #
    def test_validate_from_header_no_from_headers(
        self, email_account_factory: Callable[..., EmailAccount]
    ) -> None:
        """
        Given a message with no FROM headers
        When validate_from_header is called
        Then it should return None (pass validation)
        """
        ea = email_account_factory()
        msg = EmailMessage()
        result = validate_from_header(msg, ea)
        assert result is None

    ####################################################################
    #
    def test_validate_from_header_valid_match(
        self,
        email_account_factory: Callable[..., EmailAccount],
        email_factory: Callable[..., EmailMessage],
    ) -> None:
        """
        Given a message with FROM matching the authenticated account
        When validate_from_header is called
        Then it should return None (validation passes)
        """
        ea = email_account_factory()
        msg = email_factory(msg_from=ea.email_address)
        result = validate_from_header(msg, ea)
        assert result is None

    ####################################################################
    #
    def test_validate_from_header_with_display_name(
        self,
        email_account_factory: Callable[..., EmailAccount],
        email_factory: Callable[..., EmailMessage],
        faker: Faker,
    ) -> None:
        """
        Given a message with display name but valid email in FROM
        When validate_from_header is called
        Then it should return None (display name allowed)
        """
        ea = email_account_factory()
        from_with_name = f"{faker.name()} <{ea.email_address}>"
        msg = email_factory(msg_from=from_with_name)
        result = validate_from_header(msg, ea)
        assert result is None

    ####################################################################
    #
    def test_validate_from_header_invalid_mismatch(
        self,
        email_account_factory: Callable[..., EmailAccount],
        email_factory: Callable[..., EmailMessage],
        faker: Faker,
    ) -> None:
        """
        Given a message with FROM not matching the authenticated account
        When validate_from_header is called
        Then it should return an error message starting with "551 FROM must be"
        """
        ea = email_account_factory()
        msg = email_factory(msg_from=faker.email())
        result = validate_from_header(msg, ea)
        assert result is not None
        assert result.startswith("551 FROM must be")

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_categorize_recipients_all_local(
        self, email_account_factory: Callable[..., EmailAccount]
    ) -> None:
        """
        Given a list of email addresses that all have local EmailAccounts
        When categorize_recipients is called
        Then all addresses should be categorized as local
        And remote and invalid lists should be empty
        """
        ea1 = await sync_to_async(email_account_factory)()
        ea2 = await sync_to_async(email_account_factory)()
        await ea1.asave()
        await ea2.asave()

        local, remote, invalid = await categorize_recipients(
            [ea1.email_address, ea2.email_address]
        )

        assert len(local) == 2
        assert len(remote) == 0
        assert len(invalid) == 0
        assert ea1.email_address.lower() in local
        assert ea2.email_address.lower() in local

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_categorize_recipients_all_remote(self, faker: Faker) -> None:
        """
        Given a list of email addresses on external domains
        When categorize_recipients is called
        Then all addresses should be categorized as remote
        And local and invalid lists should be empty
        """
        remote_addrs = [faker.email(), faker.email()]

        local, remote, invalid = await categorize_recipients(remote_addrs)

        assert len(local) == 0
        assert len(remote) == 2
        assert len(invalid) == 0

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_categorize_recipients_mixed(
        self, email_account_factory: Callable[..., EmailAccount], faker: Faker
    ) -> None:
        """
        Given a list with both local and remote email addresses
        When categorize_recipients is called
        Then addresses should be correctly categorized as local or remote
        """
        ea = await sync_to_async(email_account_factory)()
        await ea.asave()
        remote_addr = faker.email()

        local, remote, invalid = await categorize_recipients(
            [ea.email_address, remote_addr]
        )

        assert len(local) == 1
        assert len(remote) == 1
        assert len(invalid) == 0
        assert ea.email_address.lower() in local
        assert remote_addr in remote

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_categorize_recipients_invalid_local(
        self, server_factory: Callable[..., Server], faker: Faker
    ) -> None:
        """
        Given an email address on our domain but with no EmailAccount
        When categorize_recipients is called
        Then the address should be categorized as invalid
        """
        server = await sync_to_async(server_factory)()
        await server.asave()
        invalid_addr = f"{faker.user_name()}@{server.domain_name}"

        local, remote, invalid = await categorize_recipients([invalid_addr])

        assert len(local) == 0
        assert len(remote) == 0
        assert len(invalid) == 1
        assert invalid_addr.lower() in invalid

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_categorize_recipients_case_insensitive(
        self, email_account_factory: Callable[..., EmailAccount]
    ) -> None:
        """
        Given an email address with uppercase characters
        When categorize_recipients is called
        Then it should match case-insensitively and normalize to lowercase
        """
        ea = await sync_to_async(email_account_factory)()
        await ea.asave()

        # Test with uppercase version
        upper_addr = ea.email_address.upper()
        local, remote, invalid = await categorize_recipients([upper_addr])

        assert len(local) == 1
        assert len(remote) == 0
        assert len(invalid) == 0
        assert ea.email_address.lower() in local


########################################################################
########################################################################
#
class TestAuthentication:
    """Tests for authentication and authorization."""

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_authenticator_authenticate_success(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
    ) -> None:
        """
        Given valid credentials for an active EmailAccount
        When authenticating with LOGIN or PLAIN mechanism
        Then authentication should succeed
        And the account should be returned in auth_data
        """
        sess = aiosmtp_session
        password = faker.pystr(min_chars=8, max_chars=32)
        ea = await sync_to_async(email_account_factory)(password=password)
        await ea.asave()
        auth = Authenticator()

        for mechanism in ("LOGIN", "PLAIN"):
            auth_data = LoginPassword(
                login=bytes(ea.email_address, "utf-8"),
                password=bytes(password, "utf-8"),
            )
            res = await auth(None, sess, None, mechanism, auth_data)
            assert res.success
            assert res.auth_data == ea

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_authenticator_invalid_password(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
    ) -> None:
        """
        Given valid account credentials with incorrect password
        When authenticating
        Then authentication should fail
        """
        sess = aiosmtp_session
        password = faker.pystr(min_chars=8, max_chars=32)
        ea = await sync_to_async(email_account_factory)(password=password)
        await ea.asave()
        auth = Authenticator()

        auth_data = LoginPassword(
            login=bytes(ea.email_address, "utf-8"),
            password=bytes(faker.pystr(), "utf-8"),
        )
        res = await auth(None, sess, None, "LOGIN", auth_data)
        assert res.success is False

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_authenticator_invalid_account(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
    ) -> None:
        """
        Given credentials for a non-existent account
        When authenticating
        Then authentication should fail
        """
        sess = aiosmtp_session
        password = faker.pystr(min_chars=8, max_chars=32)
        ea = await sync_to_async(email_account_factory)(password=password)
        await ea.asave()
        auth = Authenticator()

        auth_data = LoginPassword(
            login=bytes(faker.email(), "utf-8"),
            password=bytes(password, "utf-8"),
        )
        res = await auth(None, sess, None, "LOGIN", auth_data)
        assert res.success is False

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_authenticator_deactivated_account(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
    ) -> None:
        """
        Given valid credentials for a deactivated account
        When authenticating
        Then authentication should succeed
        (Deactivated accounts are blocked from relaying in handle_RCPT, not here)
        """
        sess = aiosmtp_session
        password = faker.pystr(min_chars=8, max_chars=32)
        ea = await sync_to_async(email_account_factory)(password=password)
        await ea.asave()
        auth = Authenticator()

        ea.deactivated = True
        await ea.asave()

        auth_data = LoginPassword(
            login=bytes(ea.email_address, "utf-8"),
            password=bytes(password, "utf-8"),
        )
        res = await auth(None, sess, None, "LOGIN", auth_data)
        assert res.success is True
        assert res.auth_data == ea
        assert res.auth_data.deactivated is True

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_authenticator_unsupported_mechanisms(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
    ) -> None:
        """
        Given valid credentials but unsupported authentication mechanism
        When authenticating with mechanisms other than LOGIN or PLAIN
        Then authentication should fail
        """
        sess = aiosmtp_session
        password = faker.pystr(min_chars=8, max_chars=32)
        ea = await sync_to_async(email_account_factory)(password=password)
        await ea.asave()
        auth = Authenticator()

        for mechanism in (
            "CRAM-MD5",
            "DIGEST-MD5",
            "NTLM",
            "GSSAPI",
            "XOAUTH",
            "XOAUTH2",
            faker.pystr(),
        ):
            auth_data = LoginPassword(
                login=bytes(ea.email_address, "utf-8"),
                password=bytes(password, "utf-8"),
            )
            res = await auth(None, sess, None, mechanism, auth_data)
            assert res.success is False

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_authenticator_blacklist_mechanism(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
    ) -> None:
        """
        Given a peer with repeated authentication failures
        When the number of failures exceeds MAX_NUM_AUTH_FAILURES
        Then the peer should be blacklisted
        And access should be denied until expiry time passes
        """
        sess = aiosmtp_session
        password = faker.pystr(min_chars=8, max_chars=32)
        ea = await sync_to_async(email_account_factory)(password=password)
        await ea.asave()
        auth = Authenticator()

        now = datetime.now(UTC)

        # Before any authentications, connections are not denied
        assert auth.check_deny(sess.peer) is False

        # Single failed auth still allows access
        auth_data = LoginPassword(
            login=bytes(ea.email_address, "utf-8"),
            password=bytes(faker.pystr(), "utf-8"),
        )
        res = await auth(None, sess, None, "LOGIN", auth_data)
        assert res.success is False
        assert auth.check_deny(sess.peer) is False

        # Multiple failed auths trigger denial
        for _ in range(Authenticator.MAX_NUM_AUTH_FAILURES):
            auth_data = LoginPassword(
                login=bytes(ea.email_address, "utf-8"),
                password=bytes(faker.pystr(), "utf-8"),
            )
            res = await auth(None, sess, None, "LOGIN", auth_data)
            assert res.success is False

        # Now access is denied
        assert sess.peer is not None
        assert auth.check_deny(sess.peer)
        deny = auth.blacklist[sess.peer[0]]
        assert deny.expiry >= now + auth.AUTH_FAILURE_EXPIRY

        # Expiry works - reset to past and check is no longer denied
        deny.expiry = now
        assert auth.check_deny(sess.peer) is False
        assert sess.peer[0] not in auth.blacklist

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_relayhandler_handle_CONNECT_denies_blacklisted(
        self,
        tmp_path: Path,
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        mock_tarpit_delay: AsyncMock,
        mocker: MockerFixture,
    ) -> None:
        """
        Given a peer that has been blacklisted for auth failures
        When handle_CONNECT is called
        Then the connection should be denied with a 554 error
        """
        sess = aiosmtp_session
        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp = SMTP(handler, authenticator=authenticator)
        envelope = aiosmtp_envelope()
        hostname = faker.hostname()

        # Mock DNSBL check - not blacklisted
        mock_result = mocker.Mock()
        mock_result.blacklisted = False
        handler.dnsbl = mocker.AsyncMock()
        handler.dnsbl.check = mocker.AsyncMock(return_value=mock_result)

        # First connection is okay (not blacklisted yet)
        response = await handler.handle_CONNECT(
            smtp, sess, envelope, hostname, 25
        )
        assert response == "220 OK"

        # Blacklist the peer for auth failures
        assert sess.peer is not None
        authenticator.incr_fails(sess.peer)
        authenticator.blacklist[sess.peer[0]].num_fails = (
            Authenticator.MAX_NUM_AUTH_FAILURES + 1
        )

        # Now they're denied at connection time (auth failure blacklist)
        response = await handler.handle_CONNECT(
            smtp, sess, envelope, hostname, 25
        )
        assert response.startswith("554")


########################################################################
########################################################################
#
class TestHandleMAIL:
    """Tests for handle_MAIL SMTP command handler."""

    ####################################################################
    #
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "from_type,deactivated,case_transform,expected_account",
        [
            ("local", False, None, "same"),  # Local active account
            (
                "local",
                True,
                None,
                "same",
            ),  # Local deactivated account (cached for RCPT check)
            ("local", False, str.upper, "same"),  # Case-insensitive lookup
            ("remote", False, None, None),  # Remote address, no account
        ],
    )
    async def test_handle_MAIL_caches_from_account(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        tmp_path: Path,
        from_type: str,
        deactivated: bool,
        case_transform: Callable | None,
        expected_account: str | None,
    ) -> None:
        """
        Given MAIL FROM with various address types
        When handle_MAIL is called
        Then the request should be accepted (250 OK)
        And envelope.mail_from_account should be cached correctly
        """
        sess = aiosmtp_session
        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp = SMTP(handler, authenticator=authenticator)
        envelope = aiosmtp_envelope()

        if from_type == "local":
            ea = await sync_to_async(email_account_factory)()
            if deactivated:
                ea.deactivated = True
            await ea.asave()
            from_address = ea.email_address
            if case_transform:
                from_address = case_transform(from_address)
        else:
            ea = None
            from_address = faker.email()

        response = await handler.handle_MAIL(
            smtp, sess, envelope, from_address, []
        )

        assert response.startswith("250 OK")
        assert envelope.mail_from == from_address

        if expected_account == "same":
            assert envelope.mail_from_account == ea  # type: ignore[attr-defined]
            if deactivated:
                assert envelope.mail_from_account.deactivated is True  # type: ignore[attr-defined]
        elif expected_account is None:
            assert envelope.mail_from_account is None  # type: ignore[attr-defined]


########################################################################
########################################################################
#
class TestHandleRCPT:
    """Tests for handle_RCPT SMTP command handler."""

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_RCPT_local_valid_recipient(
        self,
        email_account_factory: Callable[..., EmailAccount],
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        tmp_path: Path,
    ) -> None:
        """
        Given RCPT TO with a valid local EmailAccount
        When handle_RCPT is called
        Then the request should be accepted without authentication
        And the recipient should be added to envelope.rcpt_tos
        """
        ea = await sync_to_async(email_account_factory)()
        await ea.asave()

        sess = aiosmtp_session
        sess.authenticated = False
        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp = SMTP(handler, authenticator=authenticator)
        envelope = aiosmtp_envelope()

        response = await handler.handle_RCPT(
            smtp, sess, envelope, ea.email_address, []
        )
        assert response == "250 OK"
        assert ea.email_address in envelope.rcpt_tos

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_RCPT_local_invalid_recipient(
        self,
        server_factory: Callable[..., Server],
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        tmp_path: Path,
    ) -> None:
        """
        Given RCPT TO with an address on our domain but no EmailAccount exists
        When handle_RCPT is called
        Then the request should be rejected with "550 5.1.1 User unknown"
        """
        server = await sync_to_async(server_factory)()
        await server.asave()

        sess = aiosmtp_session
        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp = SMTP(handler, authenticator=authenticator)
        envelope = aiosmtp_envelope()

        invalid_addr = f"{faker.user_name()}@{server.domain_name}"
        response = await handler.handle_RCPT(
            smtp, sess, envelope, invalid_addr, []
        )
        assert response.startswith("550 5.1.1")
        assert "User unknown" in response
        assert invalid_addr in response

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_RCPT_remote_unauthenticated(
        self,
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        tmp_path: Path,
    ) -> None:
        """
        Given RCPT TO with a remote address and no authentication
        When handle_RCPT is called
        Then the request should be rejected with "530 Authentication required"
        """
        sess = aiosmtp_session
        sess.authenticated = False
        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp = SMTP(handler, authenticator=authenticator)
        envelope = aiosmtp_envelope()

        remote_addr = faker.email()
        response = await handler.handle_RCPT(
            smtp, sess, envelope, remote_addr, []
        )
        assert response.startswith("530")
        assert "Authentication required" in response

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_RCPT_remote_authenticated(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        tmp_path: Path,
    ) -> None:
        """
        Given RCPT TO with a remote address and authenticated session
        When handle_RCPT is called
        Then the request should be accepted
        """
        ea = await sync_to_async(email_account_factory)()
        await ea.asave()

        sess = aiosmtp_session
        sess.authenticated = True
        sess.auth_data = ea  # type: ignore[assignment]
        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp = SMTP(handler, authenticator=authenticator)
        envelope = aiosmtp_envelope()

        remote_addr = faker.email()
        response = await handler.handle_RCPT(
            smtp, sess, envelope, remote_addr, []
        )
        assert response == "250 OK"
        assert remote_addr in envelope.rcpt_tos

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_RCPT_remote_from_deactivated_local_account(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        tmp_path: Path,
    ) -> None:
        """
        Given MAIL FROM is a deactivated local account
        And RCPT TO is a remote address
        When handle_RCPT is called
        Then the request should be rejected with "550 Account is deactivated"
        And no authentication is required to reject
        """
        ea = await sync_to_async(email_account_factory)()
        ea.deactivated = True
        await ea.asave()

        sess = aiosmtp_session
        sess.authenticated = False
        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp = SMTP(handler, authenticator=authenticator)
        envelope = aiosmtp_envelope()

        # First set MAIL FROM to cache the account
        await handler.handle_MAIL(smtp, sess, envelope, ea.email_address, [])

        # Now try to relay
        remote_addr = faker.email()
        response = await handler.handle_RCPT(
            smtp, sess, envelope, remote_addr, []
        )
        assert response.startswith("550")
        assert "deactivated" in response
        assert "cannot relay" in response

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_RCPT_remote_from_active_local_account_unauthenticated(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        tmp_path: Path,
    ) -> None:
        """
        Given MAIL FROM is an active local account but session is not authenticated
        And RCPT TO is a remote address
        When handle_RCPT is called
        Then authentication should still be required
        """
        ea = await sync_to_async(email_account_factory)()
        await ea.asave()

        sess = aiosmtp_session
        sess.authenticated = False
        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp = SMTP(handler, authenticator=authenticator)
        envelope = aiosmtp_envelope()

        # Set MAIL FROM
        await handler.handle_MAIL(smtp, sess, envelope, ea.email_address, [])

        # Try to relay without authentication
        remote_addr = faker.email()
        response = await handler.handle_RCPT(
            smtp, sess, envelope, remote_addr, []
        )
        assert response.startswith("530")
        assert "Authentication required" in response

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_RCPT_multiple_recipients(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        tmp_path: Path,
    ) -> None:
        """
        Given multiple RCPT TO commands (local and remote)
        When handle_RCPT is called multiple times
        Then each should be validated independently
        And all valid recipients should be added to envelope
        """
        ea1 = await sync_to_async(email_account_factory)()
        await ea1.asave()
        ea2 = await sync_to_async(email_account_factory)()
        await ea2.asave()

        sess = aiosmtp_session
        sess.authenticated = True
        sess.auth_data = ea1  # type: ignore[assignment]
        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp = SMTP(handler, authenticator=authenticator)
        envelope = aiosmtp_envelope()

        remote_addr = faker.email()

        # Add local recipient
        response = await handler.handle_RCPT(
            smtp, sess, envelope, ea2.email_address, []
        )
        assert response == "250 OK"

        # Add remote recipient
        response = await handler.handle_RCPT(
            smtp, sess, envelope, remote_addr, []
        )
        assert response == "250 OK"

        assert len(envelope.rcpt_tos) == 2
        assert ea2.email_address in envelope.rcpt_tos
        assert remote_addr in envelope.rcpt_tos


########################################################################
########################################################################
#
class TestHandleDATA:
    """Tests for handle_DATA SMTP command handler."""

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_DATA_local_delivery(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        mocker: MockerFixture,
        tmp_path: Path,
    ) -> None:
        """
        Given a valid SMTP transaction with local recipient
        When handle_DATA is called
        Then the message should be accepted and delivered locally
        """
        ea = await sync_to_async(email_account_factory)()
        await ea.asave()

        sess = aiosmtp_session
        sess.authenticated = False

        # Mock external services
        mock_deliver_local = mocker.patch(
            "as_email.management.commands.aiosmtpd.deliver_email_locally",
            new_callable=mocker.AsyncMock,
        )

        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp_server = SMTP(handler, authenticator=authenticator)
        envelope = aiosmtp_envelope(msg_from=faker.email(), to=ea.email_address)

        # Simulate proper SMTP flow: MAIL FROM -> RCPT TO -> DATA
        await handler.handle_MAIL(
            smtp_server, sess, envelope, faker.email(), []
        )
        await handler.handle_RCPT(
            smtp_server, sess, envelope, ea.email_address, []
        )

        response = await handler.handle_DATA(smtp_server, sess, envelope)

        assert response.startswith("250 OK")
        mock_deliver_local.assert_called_once()
        assert ea.email_address.lower() in mock_deliver_local.call_args[0][1]

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_DATA_no_valid_recipients(
        self,
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        tmp_path: Path,
        mocker: MockerFixture,
    ) -> None:
        """
        Given an envelope with no valid recipients (all rejected in RCPT)
        When handle_DATA is called
        Then the request should be rejected with "554 no valid recipients"
        """
        sess = aiosmtp_session
        sess.authenticated = False

        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp_server = SMTP(handler, authenticator=authenticator)
        from_addr = faker.email()
        envelope = aiosmtp_envelope(msg_from=from_addr, to=faker.email())

        # Simulate MAIL FROM but no successful RCPT TO
        # This means all recipients were rejected in RCPT
        await handler.handle_MAIL(smtp_server, sess, envelope, from_addr, [])
        # Don't call handle_RCPT - clear rcpt_tos to simulate all rejected
        envelope.rcpt_tos = []

        response = await handler.handle_DATA(smtp_server, sess, envelope)

        assert response.startswith("554")
        assert "no valid recipients" in response

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_DATA_relay_to_remote(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        smtp: MagicMock,
        mocker: MockerFixture,
        tmp_path: Path,
    ) -> None:
        """
        Given an authenticated session sending to a remote address
        When handle_DATA is called
        Then the message should be relayed to the mail provider
        """
        ea = await sync_to_async(email_account_factory)()
        await ea.asave()

        sess = aiosmtp_session
        sess.authenticated = True
        sess.auth_data = ea  # type: ignore[assignment]

        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp_server = SMTP(handler, authenticator=authenticator)
        to = faker.email()
        envelope = aiosmtp_envelope(msg_from=ea.email_address, to=to)

        # Simulate proper SMTP flow
        await handler.handle_MAIL(
            smtp_server, sess, envelope, ea.email_address, []
        )
        await handler.handle_RCPT(smtp_server, sess, envelope, to, [])

        response = await handler.handle_DATA(smtp_server, sess, envelope)

        assert response.startswith("250 ")
        assert smtp.sendmail.call_count == 1

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_DATA_mixed_local_and_remote(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        smtp: MagicMock,
        mocker: MockerFixture,
        tmp_path: Path,
    ) -> None:
        """
        Given an authenticated session sending to both local and remote addresses
        When handle_DATA is called
        Then messages should be delivered locally AND relayed to provider
        """
        ea1 = await sync_to_async(email_account_factory)()
        await ea1.asave()
        ea2 = await sync_to_async(email_account_factory)()
        await ea2.asave()

        sess = aiosmtp_session
        sess.authenticated = True
        sess.auth_data = ea1  # type: ignore[assignment]

        # Mock deliver_email_locally
        mock_deliver_local = mocker.patch(
            "as_email.management.commands.aiosmtpd.deliver_email_locally",
            new_callable=mocker.AsyncMock,
        )

        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp_server = SMTP(handler, authenticator=authenticator)
        remote_to = faker.email()
        envelope = aiosmtp_envelope(msg_from=ea1.email_address, to=remote_to)

        # Simulate proper SMTP flow
        await handler.handle_MAIL(
            smtp_server, sess, envelope, ea1.email_address, []
        )
        await handler.handle_RCPT(
            smtp_server, sess, envelope, ea2.email_address, []
        )
        await handler.handle_RCPT(smtp_server, sess, envelope, remote_to, [])

        response = await handler.handle_DATA(smtp_server, sess, envelope)

        assert response.startswith("250 OK")
        # Both local delivery and relay should be called
        mock_deliver_local.assert_called_once()
        smtp.sendmail.assert_called_once()


########################################################################
########################################################################
#
class TestFromHeaderValidation:
    """Tests for FROM header validation in handle_DATA."""

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_DATA_authenticated_valid_from(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        smtp: MagicMock,
        mocker: MockerFixture,
        tmp_path: Path,
    ) -> None:
        """
        Given an authenticated session with correct FROM header
        When handle_DATA is called
        Then the message should be accepted and relayed
        """
        ea = await sync_to_async(email_account_factory)()
        await ea.asave()

        sess = aiosmtp_session
        sess.authenticated = True
        sess.auth_data = ea  # type: ignore[assignment]

        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp_server = SMTP(handler, authenticator=authenticator)
        to = faker.email()
        envelope = aiosmtp_envelope(msg_from=ea.email_address, to=to)

        # Simulate proper SMTP flow
        await handler.handle_MAIL(
            smtp_server, sess, envelope, ea.email_address, []
        )
        await handler.handle_RCPT(smtp_server, sess, envelope, to, [])

        response = await handler.handle_DATA(smtp_server, sess, envelope)

        assert response.startswith("250 ")

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_DATA_authenticated_invalid_from(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        smtp: MagicMock,
        mocker: MockerFixture,
        tmp_path: Path,
    ) -> None:
        """
        Given an authenticated session with wrong FROM header
        When handle_DATA is called
        Then the request should be rejected with "551 FROM must be"
        And no message should be sent
        """
        ea = await sync_to_async(email_account_factory)()
        await ea.asave()

        sess = aiosmtp_session
        sess.authenticated = True
        sess.auth_data = ea  # type: ignore[assignment]

        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp_server = SMTP(handler, authenticator=authenticator)
        to = faker.email()
        wrong_from = faker.email()
        # Envelope has wrong FROM address in message body
        envelope = aiosmtp_envelope(msg_from=wrong_from, to=to)

        # Simulate proper SMTP flow
        await handler.handle_MAIL(smtp_server, sess, envelope, wrong_from, [])
        await handler.handle_RCPT(smtp_server, sess, envelope, to, [])

        response = await handler.handle_DATA(smtp_server, sess, envelope)

        assert response.startswith("551 FROM must be")
        # Message should not be sent
        assert smtp.sendmail.call_count == 0


########################################################################
########################################################################
#
class TestDNSBL:
    """Tests for DNSBL checking in handle_CONNECT."""

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_CONNECT_not_blacklisted(
        self,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        tmp_path: Path,
        mocker: MockerFixture,
    ) -> None:
        """
        Given a connecting IP that is not on any DNSBL
        When handle_CONNECT is called
        Then the connection should be accepted with "220 OK"
        """
        sess = aiosmtp_session
        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)

        # Mock DNSBL check - not blacklisted
        mock_result = mocker.Mock()
        mock_result.blacklisted = False
        handler.dnsbl = mocker.AsyncMock()
        handler.dnsbl.check = mocker.AsyncMock(return_value=mock_result)

        smtp_server = SMTP(handler, authenticator=authenticator)
        envelope = aiosmtp_envelope()

        response = await handler.handle_CONNECT(
            smtp_server, sess, envelope, "hostname", 25
        )

        assert response == "220 OK"

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_CONNECT_blacklisted(
        self,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        tmp_path: Path,
        mocker: MockerFixture,
    ) -> None:
        """
        Given a connecting IP that is on a DNSBL
        When handle_CONNECT is called
        Then the connection should be rejected with "554 Your IP is blacklisted"
        And a tarpit delay should be applied
        """
        sess = aiosmtp_session
        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)

        # Mock DNSBL check - blacklisted
        mock_result = mocker.Mock()
        mock_result.blacklisted = True
        mock_result.detected_by = [("spamhaus.org", ["spam"])]
        handler.dnsbl = mocker.AsyncMock()
        handler.dnsbl.check = mocker.AsyncMock(return_value=mock_result)

        # Mock tarpit delay to avoid waiting
        mocker.patch(
            "as_email.management.commands.aiosmtpd.tarpit_delay",
            new_callable=mocker.AsyncMock,
        )

        smtp_server = SMTP(handler, authenticator=authenticator)
        envelope = aiosmtp_envelope()

        response = await handler.handle_CONNECT(
            smtp_server, sess, envelope, "hostname", 25
        )

        assert response.startswith("554 Your IP is blacklisted")


########################################################################
########################################################################
#
class TestSMTPIntegration:
    """Integration tests for complete SMTP transactions (MAIL → RCPT → DATA)."""

    ####################################################################
    #
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "scenario,mail_from_type,rcpt_to_type,authenticated,from_deactivated,expected_rcpt_result,expected_data_result",
        [
            # Incoming mail scenarios (unauthenticated)
            (
                "incoming_to_valid_local",
                "remote",
                "local_valid",
                False,
                False,
                "250 OK",
                "250 OK",
            ),
            (
                "incoming_to_invalid_local",
                "remote",
                "local_invalid",
                False,
                False,
                "550 5.1.1",
                None,
            ),
            (
                "incoming_to_remote",
                "remote",
                "remote",
                False,
                False,
                "530",
                None,
            ),
            # Outgoing mail scenarios (authenticated)
            (
                "outgoing_to_remote",
                "local",
                "remote",
                True,
                False,
                "250 OK",
                "250 OK",
            ),
            (
                "outgoing_to_local",
                "local",
                "local_valid",
                True,
                False,
                "250 OK",
                "250 OK",
            ),
            (
                "outgoing_mixed",
                "local",
                "mixed",
                True,
                False,
                "250 OK",
                "250 OK",
            ),
            # Deactivated account scenarios
            (
                "deactivated_to_remote_unauth",
                "local",
                "remote",
                False,
                True,
                "550",
                None,
            ),
            (
                "deactivated_to_local",
                "local",
                "local_valid",
                False,
                True,
                "250 OK",
                "250 OK",
            ),
            # Authentication failures
            (
                "local_to_remote_no_auth",
                "local",
                "remote",
                False,
                False,
                "530",
                None,
            ),
        ],
    )
    async def test_smtp_transaction_flow(
        self,
        scenario: str,
        mail_from_type: str,
        rcpt_to_type: str,
        authenticated: bool,
        from_deactivated: bool,
        expected_rcpt_result: str,
        expected_data_result: str | None,
        email_account_factory: Callable[..., EmailAccount],
        server_factory: Callable[..., Server],
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        mocker: MockerFixture,
        smtp: MagicMock,
        tmp_path: Path,
    ) -> None:
        """
        Test complete SMTP transaction flows for various scenarios.

        Scenarios tested:
        - Incoming mail (unauthenticated) to valid/invalid local addresses
        - Incoming mail attempting relay (should fail)
        - Outgoing mail (authenticated) to remote/local/mixed addresses
        - Deactivated accounts attempting to send
        - Authentication requirements for relay
        """
        # Setup accounts
        local_account = await sync_to_async(email_account_factory)()
        if from_deactivated:
            local_account.deactivated = True
        await local_account.asave()

        local_account2 = await sync_to_async(email_account_factory)()
        await local_account2.asave()

        # Setup session
        sess = aiosmtp_session
        sess.authenticated = authenticated
        if authenticated:
            sess.auth_data = local_account  # type: ignore[assignment]

        # Setup MAIL FROM
        if mail_from_type == "local":
            mail_from = local_account.email_address
        else:
            mail_from = faker.email()

        # Setup RCPT TO
        rcpt_tos = []
        if rcpt_to_type == "local_valid":
            rcpt_tos = [local_account2.email_address]
        elif rcpt_to_type == "local_invalid":
            # Invalid local address (our domain, no account)
            server = local_account.server
            invalid_addr = f"{faker.user_name()}@{server.domain_name}"
            rcpt_tos = [invalid_addr]
        elif rcpt_to_type == "remote":
            rcpt_tos = [faker.email()]
        elif rcpt_to_type == "mixed":
            rcpt_tos = [local_account2.email_address, faker.email()]

        # Mock external services
        mock_deliver_local = mocker.patch(
            "as_email.management.commands.aiosmtpd.deliver_email_locally",
            new_callable=mocker.AsyncMock,
        )

        # Setup handler
        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp_server = SMTP(handler, authenticator=authenticator)
        envelope = aiosmtp_envelope(
            msg_from=mail_from, to=rcpt_tos[0] if rcpt_tos else faker.email()
        )

        # Execute SMTP transaction: MAIL FROM → RCPT TO → DATA

        # Step 1: MAIL FROM
        mail_response = await handler.handle_MAIL(
            smtp_server, sess, envelope, mail_from, []
        )
        assert mail_response.startswith("250 OK"), (
            f"MAIL FROM failed: {mail_response}"
        )

        # Step 2: RCPT TO (may be called multiple times for mixed)
        rcpt_responses = []
        for rcpt_to in rcpt_tos:
            rcpt_response = await handler.handle_RCPT(
                smtp_server, sess, envelope, rcpt_to, []
            )
            rcpt_responses.append(rcpt_response)

        # Check RCPT TO response
        if expected_rcpt_result:
            # For mixed scenario, check that at least one succeeds
            if rcpt_to_type == "mixed":
                assert any(r.startswith("250 OK") for r in rcpt_responses), (
                    f"Expected at least one RCPT OK in mixed scenario, got: {rcpt_responses}"
                )
            else:
                assert rcpt_responses[0].startswith(expected_rcpt_result), (
                    f"Scenario '{scenario}': Expected RCPT '{expected_rcpt_result}', got '{rcpt_responses[0]}'"
                )

        # Step 3: DATA (only if RCPT succeeded)
        if expected_data_result:
            data_response = await handler.handle_DATA(
                smtp_server, sess, envelope
            )
            assert data_response.startswith(expected_data_result), (
                f"Scenario '{scenario}': Expected DATA '{expected_data_result}', got '{data_response}'"
            )

            # Verify appropriate delivery method was called
            if "local" in rcpt_to_type or rcpt_to_type == "mixed":
                mock_deliver_local.assert_called_once()

            if rcpt_to_type == "remote" or rcpt_to_type == "mixed":
                smtp.sendmail.assert_called_once()


########################################################################
########################################################################
#
class TestCommandArguments:
    """Tests for Command argument parsing and controller management."""

    ####################################################################
    #
    @pytest.mark.parametrize(
        "value,expected",
        [
            ("25", 25),
            ("587", 587),
            ("8025", 8025),
            ("off", "off"),
            ("OFF", "off"),
            ("Off", "off"),
        ],
    )
    def test_port_or_off_accepts_valid_input(
        self, value: str, expected: int | str
    ) -> None:
        """
        Given a valid port number string or 'off' in any case
        When port_or_off is called
        Then it should return the port as int or 'off' as str
        """
        assert port_or_off(value) == expected

    ####################################################################
    #
    def test_port_or_off_rejects_invalid_port(self) -> None:
        """
        Given an invalid port number (out of range or non-numeric)
        When port_or_off is called
        Then it should raise ValueError
        """
        with pytest.raises(
            ValueError, match="Port must be an integer.*or 'off'"
        ):
            port_or_off("0")

        with pytest.raises(
            ValueError, match="Port must be an integer.*or 'off'"
        ):
            port_or_off("65536")

        with pytest.raises(
            ValueError, match="Port must be an integer.*or 'off'"
        ):
            port_or_off("invalid")

    ####################################################################
    #
    def test_handle_with_both_ports_enabled(
        self, mocker: MockerFixture, tmp_path: Path, faker: Faker
    ) -> None:
        """
        Given both submission_port and smtp_port are valid integers
        When handle() is called
        Then both controllers should be created and started
        """

        # Mock the Controller class to prevent actual server startup
        mock_controller_class = mocker.patch(
            "as_email.management.commands.aiosmtpd.AsyncioAuthController"
        )
        mock_submission_controller = mocker.Mock()
        mock_smtp_controller = mocker.Mock()
        mock_controller_class.side_effect = [
            mock_submission_controller,
            mock_smtp_controller,
        ]

        # Mock time.sleep to prevent infinite loop
        mock_sleep = mocker.patch(
            "as_email.management.commands.aiosmtpd.time.sleep"
        )
        mock_sleep.side_effect = KeyboardInterrupt()

        # Mock ssl context creation
        mocker.patch(
            "as_email.management.commands.aiosmtpd.ssl.create_default_context"
        )

        cmd = Command()
        options = {
            "submission_port": 587,
            "smtp_port": 25,
            "listen_host": "0.0.0.0",
            "ssl_cert": str(tmp_path / "cert.pem"),
            "ssl_key": str(tmp_path / "key.pem"),
        }

        cmd.handle(**options)

        # Verify both controllers were created
        assert mock_controller_class.call_count == 2

        # Verify both controllers were started
        mock_submission_controller.start.assert_called_once()
        mock_smtp_controller.start.assert_called_once()

        # Verify both controllers were stopped
        mock_submission_controller.stop.assert_called_once()
        mock_smtp_controller.stop.assert_called_once()

    ####################################################################
    #
    def test_handle_with_submission_port_off(
        self, mocker: MockerFixture, tmp_path: Path
    ) -> None:
        """
        Given submission_port is "off" and smtp_port is a valid integer
        When handle() is called
        Then only the SMTP controller should be created and started
        """

        # Mock the Controller class
        mock_controller_class = mocker.patch(
            "as_email.management.commands.aiosmtpd.AsyncioAuthController"
        )
        mock_smtp_controller = mocker.Mock()
        mock_controller_class.return_value = mock_smtp_controller

        # Mock time.sleep to prevent infinite loop
        mock_sleep = mocker.patch(
            "as_email.management.commands.aiosmtpd.time.sleep"
        )
        mock_sleep.side_effect = KeyboardInterrupt()

        # Mock ssl context creation
        mocker.patch(
            "as_email.management.commands.aiosmtpd.ssl.create_default_context"
        )

        cmd = Command()
        options = {
            "submission_port": "off",
            "smtp_port": 25,
            "listen_host": "0.0.0.0",
            "ssl_cert": str(tmp_path / "cert.pem"),
            "ssl_key": str(tmp_path / "key.pem"),
        }

        cmd.handle(**options)

        # Verify only one controller was created (SMTP)
        assert mock_controller_class.call_count == 1

        # Verify the controller was created with port 25
        call_kwargs = mock_controller_class.call_args.kwargs
        assert call_kwargs["port"] == 25
        assert call_kwargs["require_starttls"] is False

        # Verify controller was started and stopped
        mock_smtp_controller.start.assert_called_once()
        mock_smtp_controller.stop.assert_called_once()

    ####################################################################
    #
    def test_handle_with_smtp_port_off(
        self, mocker: MockerFixture, tmp_path: Path
    ) -> None:
        """
        Given smtp_port is "off" and submission_port is a valid integer
        When handle() is called
        Then only the submission controller should be created and started
        """

        # Mock the Controller class
        mock_controller_class = mocker.patch(
            "as_email.management.commands.aiosmtpd.AsyncioAuthController"
        )
        mock_submission_controller = mocker.Mock()
        mock_controller_class.return_value = mock_submission_controller

        # Mock time.sleep to prevent infinite loop
        mock_sleep = mocker.patch(
            "as_email.management.commands.aiosmtpd.time.sleep"
        )
        mock_sleep.side_effect = KeyboardInterrupt()

        # Mock ssl context creation
        mocker.patch(
            "as_email.management.commands.aiosmtpd.ssl.create_default_context"
        )

        cmd = Command()
        options = {
            "submission_port": 587,
            "smtp_port": "off",
            "listen_host": "0.0.0.0",
            "ssl_cert": str(tmp_path / "cert.pem"),
            "ssl_key": str(tmp_path / "key.pem"),
        }

        cmd.handle(**options)

        # Verify only one controller was created (submission)
        assert mock_controller_class.call_count == 1

        # Verify the controller was created with port 587
        call_kwargs = mock_controller_class.call_args.kwargs
        assert call_kwargs["port"] == 587
        assert call_kwargs["require_starttls"] is True

        # Verify controller was started and stopped
        mock_submission_controller.start.assert_called_once()
        mock_submission_controller.stop.assert_called_once()

    ####################################################################
    #
    def test_handle_with_both_ports_off(
        self, mocker: MockerFixture, tmp_path: Path
    ) -> None:
        """
        Given both submission_port and smtp_port are "off"
        When handle() is called
        Then no controllers should be created
        And the daemon should still run (and be stoppable)
        """

        # Mock the Controller class
        mock_controller_class = mocker.patch(
            "as_email.management.commands.aiosmtpd.AsyncioAuthController"
        )

        # Mock time.sleep to prevent infinite loop
        mock_sleep = mocker.patch(
            "as_email.management.commands.aiosmtpd.time.sleep"
        )
        mock_sleep.side_effect = KeyboardInterrupt()

        # Mock ssl context creation
        mocker.patch(
            "as_email.management.commands.aiosmtpd.ssl.create_default_context"
        )

        cmd = Command()
        options = {
            "submission_port": "off",
            "smtp_port": "off",
            "listen_host": "0.0.0.0",
            "ssl_cert": str(tmp_path / "cert.pem"),
            "ssl_key": str(tmp_path / "key.pem"),
        }

        cmd.handle(**options)

        # Verify no controllers were created
        assert mock_controller_class.call_count == 0


########################################################################
########################################################################
#
class TestRelayToProvider:
    """Tests for relay_email_to_provider function."""

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_relay_email_to_provider_filters_inactives(
        self,
        email_account_factory: Callable[..., EmailAccount],
        email_factory: Callable[..., EmailMessage],
        inactive_email_factory: Callable[..., InactiveEmail],
        faker: Faker,
        smtp: MagicMock,
        mocker: MockerFixture,
    ) -> None:
        """
        Given a message sent only to inactive email addresses
        When relay_email_to_provider is called
        Then no message should be sent to the provider
        And a delivery status notification should be enqueued
        """
        # Mock dispatch_incoming_email to verify DSN is enqueued
        # The task won't execute immediately in async context even with huey.immediate=True
        mock_dispatch = mocker.patch(
            "as_email.management.commands.aiosmtpd.dispatch_incoming_email"
        )

        ea = await sync_to_async(email_account_factory)()
        await ea.asave()

        inactives = []
        for _ in range(5):
            inact = inactive_email_factory()
            await inact.asave()
            inactives.append(inact)

        inactive_emails = []
        async for inactive in InactiveEmail.objects.all():
            inactive_emails.append(inactive)

        # Send to only inactive address
        inactive_addr: str = inactive_emails[0].email_address
        msg = email_factory(msg_from=ea.email_address, to=inactive_addr)
        await relay_email_to_provider(ea, [inactive_addr], msg)

        # No email sent to provider
        assert smtp.sendmail.call_count == 0

        # Verify DSN was enqueued for delivery
        assert mock_dispatch.call_count == 1
        call_args = mock_dispatch.call_args
        assert call_args.args[0] == ea.pk
        # Verify the spooled file exists
        spool_file = Path(call_args.args[1])
        assert spool_file.exists()

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_relay_email_to_provider_mixed_valid_inactive(
        self,
        email_account_factory: Callable[..., EmailAccount],
        email_factory: Callable[..., EmailMessage],
        inactive_email_factory: Callable[..., InactiveEmail],
        faker: Faker,
        smtp: MagicMock,
        mocker: MockerFixture,
    ) -> None:
        """
        Given a message sent to both valid and inactive addresses
        When relay_email_to_provider is called
        Then the message should be sent only to valid addresses
        And a delivery status notification should be enqueued for inactive addresses
        """
        # Mock dispatch_incoming_email to verify DSN is enqueued
        # The task won't execute immediately in async context even with huey.immediate=True
        mock_dispatch = mocker.patch(
            "as_email.management.commands.aiosmtpd.dispatch_incoming_email"
        )

        ea = await sync_to_async(email_account_factory)()
        await ea.asave()

        inact = inactive_email_factory()
        await inact.asave()

        inactive = inact.email_address
        to = faker.email()
        msg = email_factory(msg_from=ea.email_address, to=to, cc=inactive)
        await relay_email_to_provider(ea, [to, inactive], msg)

        # Message sent to valid address
        assert smtp.sendmail.call_count == 1
        assert smtp.sendmail.call_args.args == Contains(
            ea.email_address,
            [to],
        )

        # Verify DSN was enqueued for inactive addresses
        assert mock_dispatch.call_count == 1
        call_args = mock_dispatch.call_args
        assert call_args.args[0] == ea.pk
        # Verify the spooled file exists
        spool_file = Path(call_args.args[1])
        assert spool_file.exists()

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_relay_with_smtp_backend(
        self,
        email_account_factory: Callable[..., EmailAccount],
        email_factory: Callable[..., EmailMessage],
        faker: Faker,
        smtp: MagicMock,
    ) -> None:
        """
        GIVEN: an EmailAccount whose server uses a provider with SMTP_RELAY
               capability (DummyProviderBackend)
        WHEN:  relay_email_to_provider is called
        THEN:  the message is sent via the SMTP path
        """
        ea = await sync_to_async(email_account_factory)()
        await ea.asave()

        to = faker.email()
        msg = email_factory(msg_from=ea.email_address, to=to)
        await relay_email_to_provider(ea, [to], msg)

        assert smtp.sendmail.call_count == 1
        assert smtp.sendmail.call_args.args == Contains(
            ea.email_address,
            [to],
        )

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_relay_with_api_only_backend(
        self,
        email_account_factory: Callable[..., EmailAccount],
        email_factory: Callable[..., EmailMessage],
        faker: Faker,
        smtp: MagicMock,
        mocker: MockerFixture,
    ) -> None:
        """
        GIVEN: an EmailAccount whose server uses a provider without
               SMTP_RELAY capability (e.g. ForwardEmail)
        WHEN:  relay_email_to_provider is called
        THEN:  the message is sent via backend.send_email() (not
               send_email_smtp) and SMTP is never touched
        """
        ea = await sync_to_async(email_account_factory)()
        await ea.asave()

        # Mock the backend's send_email to simulate an API-only provider
        # that dispatches to send_email_api instead of send_email_smtp.
        #
        assert ea.server.send_provider is not None
        mock_send = mocker.patch.object(
            ea.server.send_provider.backend,
            "send_email",
            return_value=True,
        )

        to = faker.email()
        msg = email_factory(msg_from=ea.email_address, to=to)
        await relay_email_to_provider(ea, [to], msg)

        # The unified send_email() was called with correct envelope args
        #
        mock_send.assert_called_once_with(
            ea.server, msg, ea.email_address, [to], True
        )

        # SMTP was never touched — the API path handled it
        #
        assert smtp.sendmail.call_count == 0


########################################################################
########################################################################
#
SECURITY_LOGGER = "as_email.security"


class TestSecurityLogging:
    """Tests for fail2ban-compatible security logging."""

    @pytest.fixture(autouse=True)
    def _capture_security_logs(
        self, caplog: pytest.LogCaptureFixture
    ) -> Generator[None]:
        """
        The as_email.security logger has propagate=False (to avoid
        duplicate console output in production), which prevents caplog
        from seeing its records via the root logger. Explicitly attach
        caplog's handler to the security logger for all tests in this
        class.
        """
        sec_logger = logging.getLogger(SECURITY_LOGGER)
        sec_logger.addHandler(caplog.handler)
        caplog.set_level(logging.WARNING, logger=SECURITY_LOGGER)
        yield
        sec_logger.removeHandler(caplog.handler)

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_auth_fail_nouser_emits_security_log(
        self,
        faker: Faker,
        aiosmtp_session: SMTPSession,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        Given an authentication attempt with a nonexistent username
        When the authenticator processes the attempt
        Then AUTH_FAIL_NOUSER is logged to the security logger
        """
        sess = aiosmtp_session
        assert sess.peer is not None
        auth = Authenticator()
        username = faker.email()

        auth_data = LoginPassword(
            login=bytes(username, "utf-8"),
            password=bytes(faker.pystr(), "utf-8"),
        )
        await auth(None, sess, None, "LOGIN", auth_data)

        security_records = [
            r for r in caplog.records if r.name == SECURITY_LOGGER
        ]
        assert len(security_records) == 1
        assert SEC_AUTH_FAIL_NOUSER in security_records[0].message
        assert f"ip={sess.peer[0]}" in security_records[0].message
        assert f"user={username}" in security_records[0].message

    ####################################################################
    #
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "protected,expected_tag,unexpected_tag",
        [
            (False, SEC_AUTH_FAIL_PASSWD, SEC_AUTH_FAIL_PROTECTED),
            (True, SEC_AUTH_FAIL_PROTECTED, SEC_AUTH_FAIL_PASSWD),
        ],
        ids=["regular-account", "protected-account"],
    )
    async def test_auth_fail_wrong_password_security_log(
        self,
        protected: bool,
        expected_tag: str,
        unexpected_tag: str,
        settings,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        Given a wrong-password attempt for an existing account
        When the account is (or is not) in PROTECTED_ACCOUNTS
        Then the correct security tag is logged
        """
        sess = aiosmtp_session
        assert sess.peer is not None
        password = faker.pystr(min_chars=8, max_chars=32)
        ea = await sync_to_async(email_account_factory)(password=password)

        if protected:
            settings.PROTECTED_ACCOUNTS = {ea.email_address.lower()}
        else:
            settings.PROTECTED_ACCOUNTS = set()

        auth = Authenticator()
        auth_data = LoginPassword(
            login=bytes(ea.email_address, "utf-8"),
            password=bytes("wrong_password", "utf-8"),
        )
        await auth(None, sess, None, "LOGIN", auth_data)

        security_records = [
            r for r in caplog.records if r.name == SECURITY_LOGGER
        ]
        assert len(security_records) == 1
        assert expected_tag in security_records[0].message
        assert unexpected_tag not in security_records[0].message
        assert f"ip={sess.peer[0]}" in security_records[0].message
        assert f"user={ea.email_address}" in security_records[0].message

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_conn_denied_emits_security_log(
        self,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        tmp_path: Path,
        mocker: MockerFixture,
        mock_tarpit_delay: AsyncMock,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        Given a peer that is already blacklisted for auth failures
        When handle_CONNECT is called
        Then CONN_DENIED is logged to the security logger
        """
        sess = aiosmtp_session
        assert sess.peer is not None
        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp = SMTP(handler, authenticator=authenticator)
        envelope = aiosmtp_envelope()

        # Blacklist the peer
        authenticator.incr_fails(sess.peer)
        authenticator.blacklist[sess.peer[0]].num_fails = (
            Authenticator.MAX_NUM_AUTH_FAILURES + 1
        )

        response = await handler.handle_CONNECT(
            smtp, sess, envelope, "hostname", 25
        )

        assert response.startswith("554")
        security_records = [
            r for r in caplog.records if r.name == SECURITY_LOGGER
        ]
        assert len(security_records) == 1
        assert SEC_CONN_DENIED in security_records[0].message
        assert f"ip={sess.peer[0]}" in security_records[0].message

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_conn_flood_emits_security_log(
        self,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        tmp_path: Path,
        mocker: MockerFixture,
        mock_tarpit_delay: AsyncMock,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        Given a peer connecting more than CONN_FLOOD_THRESHOLD times in 60s
        When handle_CONNECT is called for the next connection
        Then CONN_FLOOD is logged and 554 returned
        """
        sess = aiosmtp_session
        assert sess.peer is not None
        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp = SMTP(handler, authenticator=authenticator)
        envelope = aiosmtp_envelope()

        # Mock DNSBL check
        mock_result = mocker.Mock()
        mock_result.blacklisted = False
        handler.dnsbl = mocker.AsyncMock()
        handler.dnsbl.check = mocker.AsyncMock(return_value=mock_result)

        # Fill up the connection counter to the threshold
        for _ in range(RelayHandler.CONN_FLOOD_THRESHOLD):
            response = await handler.handle_CONNECT(
                smtp, sess, envelope, "hostname", 25
            )
            assert response == "220 OK"

        # The next connection should trigger flood detection
        response = await handler.handle_CONNECT(
            smtp, sess, envelope, "hostname", 25
        )

        assert response == "554 Too many connections"
        security_records = [
            r for r in caplog.records if r.name == SECURITY_LOGGER
        ]
        assert len(security_records) == 1
        assert SEC_CONN_FLOOD in security_records[0].message
        assert f"ip={sess.peer[0]}" in security_records[0].message

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_conn_flood_window_resets(
        self,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        tmp_path: Path,
        mocker: MockerFixture,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        Given a peer that previously hit the flood threshold
        When the 60s window has expired and they connect again
        Then the counter resets and connection is allowed
        """
        sess = aiosmtp_session
        assert sess.peer is not None
        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp = SMTP(handler, authenticator=authenticator)
        envelope = aiosmtp_envelope()

        # Mock DNSBL + tarpit
        mock_result = mocker.Mock()
        mock_result.blacklisted = False
        handler.dnsbl = mocker.AsyncMock()
        handler.dnsbl.check = mocker.AsyncMock(return_value=mock_result)
        mocker.patch(
            "as_email.management.commands.aiosmtpd.tarpit_delay",
            new_callable=mocker.AsyncMock,
        )

        # Exhaust the flood window
        for _ in range(RelayHandler.CONN_FLOOD_THRESHOLD + 1):
            await handler.handle_CONNECT(smtp, sess, envelope, "hostname", 25)

        # Simulate window expiry by backdating the rate info
        peer_ip = sess.peer[0]
        rate_info = handler.conn_rates[peer_ip]
        rate_info.window_start = datetime(2000, 1, 1, tzinfo=UTC)

        # Now connection should succeed (window expired, counter resets)
        response = await handler.handle_CONNECT(
            smtp, sess, envelope, "hostname", 25
        )
        assert response == "220 OK"
        assert handler.conn_rates[peer_ip].count == 1

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_dnsbl_reject_emits_security_log(
        self,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        tmp_path: Path,
        mocker: MockerFixture,
        mock_tarpit_delay: AsyncMock,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """
        Given a connecting IP that is on a DNSBL
        When handle_CONNECT is called
        Then DNSBL_REJECT is logged to the security logger
        """
        sess = aiosmtp_session
        assert sess.peer is not None
        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp = SMTP(handler, authenticator=authenticator)
        envelope = aiosmtp_envelope()

        mock_result = mocker.Mock()
        mock_result.blacklisted = True
        mock_result.detected_by = [("spamhaus.org", ["spam"])]
        handler.dnsbl = mocker.AsyncMock()
        handler.dnsbl.check = mocker.AsyncMock(return_value=mock_result)

        response = await handler.handle_CONNECT(
            smtp, sess, envelope, "hostname", 25
        )

        assert response.startswith("554 Your IP is blacklisted")
        security_records = [
            r for r in caplog.records if r.name == SECURITY_LOGGER
        ]
        assert len(security_records) == 1
        assert SEC_DNSBL_REJECT in security_records[0].message
        assert f"ip={sess.peer[0]}" in security_records[0].message
        assert "spamhaus.org" in security_records[0].message

    ####################################################################
    #
    def test_security_log_format_parseable(self) -> None:
        """
        Given sample security log lines
        When checked against the fail2ban filter regex patterns
        Then each line matches and extracts the correct IP
        """
        sample_lines = [
            "[2026-03-26 14:30:00] AUTH_FAIL_NOUSER ip=1.2.3.4 user=foo@bar.com",
            "[2026-03-26 14:30:00] AUTH_FAIL_PASSWD ip=10.0.0.1 user=admin@example.com",
            "[2026-03-26 14:30:00] AUTH_FAIL_PROTECTED ip=192.168.1.1 user=admin@example.com",
            "[2026-03-26 14:30:00] CONN_FLOOD ip=172.16.0.1 count=11",
            "[2026-03-26 14:30:00] DNSBL_REJECT ip=203.0.113.5 providers=spamhaus.org:spam",
            "[2026-03-26 14:30:00] CONN_DENIED ip=198.51.100.1",
            "[2026-03-26 14:30:00] SSL_ERROR ip=100.64.0.1 error=no shared cipher",
            "[2026-03-26 14:30:00] SMTP_EXCEPTION ip=100.64.0.2 error=ValueError",
        ]

        # These patterns match the fail2ban filter regexes with <HOST>
        # replaced by a named capture group for the IP.
        #
        patterns = [
            r"^\[.*\] AUTH_FAIL_NOUSER ip=(?P<host>\S+) user=\S+$",
            r"^\[.*\] AUTH_FAIL_PASSWD ip=(?P<host>\S+) user=\S+$",
            r"^\[.*\] AUTH_FAIL_PROTECTED ip=(?P<host>\S+) user=\S+$",
            r"^\[.*\] CONN_FLOOD ip=(?P<host>\S+) count=\d+$",
            r"^\[.*\] DNSBL_REJECT ip=(?P<host>\S+) providers=\S+$",
            r"^\[.*\] CONN_DENIED ip=(?P<host>\S+)$",
            r"^\[.*\] SSL_ERROR ip=(?P<host>\S+) error=.*$",
            r"^\[.*\] SMTP_EXCEPTION ip=(?P<host>\S+) error=\S+$",
        ]

        expected_ips = [
            "1.2.3.4",
            "10.0.0.1",
            "192.168.1.1",
            "172.16.0.1",
            "203.0.113.5",
            "198.51.100.1",
            "100.64.0.1",
            "100.64.0.2",
        ]

        for line, pattern, expected_ip in zip(
            sample_lines, patterns, expected_ips, strict=True
        ):
            m = re.match(pattern, line)
            assert m is not None, f"Pattern did not match line: {line}"
            assert m.group("host") == expected_ip


########################################################################
########################################################################
#
class TestReceivedHeader:
    """Tests for RFC 5321 / RFC 3848 Received header generation and prepending."""

    ####################################################################
    #
    @pytest.mark.parametrize(
        "extended_smtp,has_tls,authenticated,expected_proto",
        [
            (True, True, True, "ESMTPSA"),
            (True, True, False, "ESMTPS"),
            (True, False, True, "ESMTPA"),
            (True, False, False, "ESMTP"),
            (False, True, False, "SMTPS"),
            (False, False, False, "SMTP"),
        ],
        ids=["esmtpsa", "esmtps", "esmtpa", "esmtp", "smtps", "smtp"],
    )
    def test_build_received_header_protocols(
        self,
        extended_smtp: bool,
        has_tls: bool,
        authenticated: bool,
        expected_proto: str,
    ) -> None:
        """
        Given various combinations of ESMTP, TLS, and SMTP AUTH session state
        When build_received_header is called
        Then it emits the corresponding RFC 3848 / RFC 5321 protocol token
        """
        sess = SMTPSession(None)  # type: ignore[arg-type]
        sess.peer = ("192.0.2.10", 54321)  # type: ignore[assignment]
        sess.host_name = "client.example.org"
        sess.extended_smtp = extended_smtp
        sess.ssl = (
            {"cipher": ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)}
            if has_tls
            else None
        )
        sess.authenticated = authenticated

        ts = datetime(2026, 12, 29, 12, 30, 0, tzinfo=UTC)
        header = build_received_header(
            sess,
            "mail.apricot.com",
            ["alice@example.com"],
            timestamp=ts,
        )

        assert header == (
            f"from client.example.org ([192.0.2.10]) "
            f"by mail.apricot.com with {expected_proto} "
            f"for <alice@example.com>; Tue, 29 Dec 2026 12:30:00 +0000"
        )

    ####################################################################
    #
    @pytest.mark.parametrize(
        "host_name,peer,expected_from",
        [
            (
                "mx.example.org",
                ("2001:db8::1", 40000),
                "from mx.example.org ([IPv6:2001:db8::1])",
            ),
            (
                "mx.example.org",
                ("::ffff:192.0.2.5", 40000),
                "from mx.example.org ([192.0.2.5])",
            ),
            (
                "[192.0.2.5]",
                ("192.0.2.5", 40000),
                "from [192.0.2.5] ([192.0.2.5])",
            ),
            (
                "[IPv6:2001:db8::1]",
                ("2001:db8::1", 40000),
                "from [IPv6:2001:db8::1] ([IPv6:2001:db8::1])",
            ),
            (None, ("192.0.2.5", 40000), "from [192.0.2.5]"),
            ("mx.example.org", None, "from mx.example.org"),
            (None, None, "from unknown"),
        ],
        ids=[
            "ipv6",
            "ipv4-mapped-ipv6",
            "ipv4-literal-ehlo",
            "ipv6-literal-ehlo",
            "no-helo",
            "no-peer",
            "neither",
        ],
    )
    def test_build_received_header_from_clause_variants(
        self,
        host_name: str | None,
        peer: tuple[str, int] | None,
        expected_from: str,
    ) -> None:
        """
        Given different HELO hostnames and IPv4/IPv6/missing peer values
        When build_received_header is called
        Then the from clause uses RFC 5321 address-literal formatting
        """
        sess = SMTPSession(None)  # type: ignore[arg-type]
        sess.host_name = host_name
        sess.peer = peer  # type: ignore[assignment]
        sess.extended_smtp = True

        ts = datetime(2026, 12, 29, 12, 30, 0, tzinfo=UTC)
        header = build_received_header(sess, "mail.apricot.com", timestamp=ts)
        assert header.startswith(f"{expected_from} by mail.apricot.com ")

    ####################################################################
    #
    def test_build_received_header_for_clause_bcc_privacy(self) -> None:
        """
        Given single, duplicated, display-named, or multiple recipients
        When build_received_header is called
        Then `for <addr>` is included only for a single unique recipient
        """
        sess = SMTPSession(None)  # type: ignore[arg-type]
        sess.host_name = "client.example.org"
        sess.peer = ("192.0.2.10", 54321)  # type: ignore[assignment]
        sess.extended_smtp = True
        ts = datetime(2026, 12, 29, 12, 30, 0, tzinfo=UTC)

        # Single recipient with display name
        single = build_received_header(
            sess,
            "mail.apricot.com",
            ["Alice <alice@example.com>"],
            timestamp=ts,
        )
        assert " for <alice@example.com>;" in single

        # Duplicate copies of the same recipient still count as one
        dup = build_received_header(
            sess,
            "mail.apricot.com",
            ["alice@example.com", "ALICE@example.com"],
            timestamp=ts,
        )
        assert " for <alice@example.com>;" in dup

        # Multiple distinct recipients omit `for` to protect BCC privacy
        multi = build_received_header(
            sess,
            "mail.apricot.com",
            ["alice@example.com", "bob@example.com"],
            timestamp=ts,
        )
        assert " for " not in multi

        # Empty recipient list omits `for`
        empty = build_received_header(
            sess, "mail.apricot.com", [], timestamp=ts
        )
        assert " for " not in empty

    ####################################################################
    #
    @pytest.mark.parametrize(
        "malicious_ehlo",
        [
            "evil.example\r\nX-Injected: bad",
            (
                "relay.trusted.example by mx.trusted.example "
                "with ESMTPS; Tue, 29 Dec 2026 00:00:00 +0000"
            ),
            "bad host (comment)",
            "[not-an-ip]",
        ],
        ids=[
            "crlf-injection",
            "spoofed-hop",
            "spaces-and-parens",
            "bad-literal",
        ],
    )
    def test_build_received_header_rejects_invalid_ehlo_hostname(
        self, malicious_ehlo: str
    ) -> None:
        """
        Given an invalid or crafted EHLO argument (CR/LF, spaces, semicolons)
        When build_received_header is called
        Then the untrusted EHLO string is dropped and only the peer IP literal is used
        """
        sess = SMTPSession(None)  # type: ignore[arg-type]
        sess.host_name = malicious_ehlo
        sess.peer = ("203.0.113.9", 12345)  # type: ignore[assignment]
        sess.extended_smtp = True
        ts = datetime(2026, 12, 29, 12, 30, 0, tzinfo=UTC)

        header = build_received_header(sess, "mail.apricot.com", timestamp=ts)
        assert "\r" not in header
        assert "\n" not in header
        assert header == (
            "from [203.0.113.9] by mail.apricot.com with ESMTP; "
            "Tue, 29 Dec 2026 12:30:00 +0000"
        )

        raw = prepend_received_header(
            b"From: a@example.com\r\n\r\nHi\r\n", header
        )
        parsed = email.message_from_bytes(raw, policy=email.policy.default)
        assert parsed.get("X-Injected") is None
        assert len(parsed.get_all("Received", [])) == 1

    ####################################################################
    #
    def test_prepend_received_header_matches_first_line_ending(self) -> None:
        """
        Given messages with CRLF headers vs bare-LF headers (even with a CRLF blank line)
        When prepend_received_header is called
        Then the prepended Received header matches the first header line's terminator
        """
        hop = (
            "from client.example ([192.0.2.1]) "
            "by mail.apricot.com with ESMTPS; "
            "Tue, 29 Dec 2026 12:01:00 +0000"
        )

        # Bare LF headers followed by a CRLF separator should prepend LF-terminated Received
        mixed_lf_headers = b"From: a@example.net\nTo: b@example.com\n\r\nHi\n"
        updated_lf = prepend_received_header(mixed_lf_headers, hop)
        prepended_lf = updated_lf[: len(updated_lf) - len(mixed_lf_headers)]
        assert b"\r\n" not in prepended_lf
        assert prepended_lf.endswith(b"\n")

        # Standard CRLF headers should prepend CRLF-terminated Received
        crlf_headers = b"From: a@example.net\r\nTo: b@example.com\r\n\r\nHi\r\n"
        updated_crlf = prepend_received_header(crlf_headers, hop)
        prepended_crlf = updated_crlf[: len(updated_crlf) - len(crlf_headers)]
        assert prepended_crlf.endswith(b"\r\n")
        assert b"\n" not in prepended_crlf.replace(b"\r\n", b"")

    ####################################################################
    #
    def test_prepend_received_header_order_and_bytes_preserved(self) -> None:
        """
        Given raw RFC 5322 bytes with an existing Received header
        When prepend_received_header is called
        Then the new Received header is placed first without altering body bytes
        """
        original_body = b"Hello world!\r\nSecond line.\r\n"
        original = (
            b"Received: from origin.example by upstream.example; "
            b"Tue, 29 Dec 2026 12:00:00 +0000\r\n"
            b"From: sender@example.com\r\n"
            b"Subject: Test\r\n"
            b"\r\n" + original_body
        )
        new_hop = (
            "from upstream.example ([198.51.100.7]) "
            "by mail.apricot.com with ESMTPS; "
            "Tue, 29 Dec 2026 12:01:00 +0000"
        )

        updated = prepend_received_header(original, new_hop)
        assert updated.endswith(original)
        assert b"\r\n" in updated.split(b"\r\n\r\n", 1)[0]

        parsed = email.message_from_bytes(updated, policy=email.policy.default)
        received_headers = parsed.get_all("Received", [])
        assert len(received_headers) == 2
        assert "by mail.apricot.com with ESMTPS" in received_headers[0]
        assert "by upstream.example" in received_headers[1]

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_DATA_prepends_received_for_local_delivery(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        mocker: MockerFixture,
        tmp_path: Path,
    ) -> None:
        """
        Given an incoming SMTP message for a local recipient
        When handle_DATA processes the message
        Then the bytes passed to deliver_email_locally start with a Received header
        """
        ea = await sync_to_async(email_account_factory)()
        await ea.asave()

        sess = aiosmtp_session
        sess.host_name = "sender-mx.example.net"
        sess.extended_smtp = True
        sess.ssl = {"cipher": ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)}
        sess.authenticated = False

        mock_deliver_local = mocker.patch(
            "as_email.management.commands.aiosmtpd.deliver_email_locally",
            new_callable=mocker.AsyncMock,
        )

        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp_server = SMTP(
            handler,
            authenticator=authenticator,
            hostname="mail.apricot.com",
        )
        envelope = aiosmtp_envelope(msg_from=faker.email(), to=ea.email_address)
        # Prepend a prior upstream hop so we also verify header ordering.
        assert envelope.original_content is not None
        envelope.original_content = (
            b"Received: from origin.example by sender-mx.example.net; "
            b"Tue, 29 Dec 2026 12:00:00 +0000\n" + envelope.original_content
        )

        await handler.handle_MAIL(
            smtp_server, sess, envelope, faker.email(), []
        )
        await handler.handle_RCPT(
            smtp_server, sess, envelope, ea.email_address, []
        )

        response = await handler.handle_DATA(smtp_server, sess, envelope)
        assert response == "250 OK"

        mock_deliver_local.assert_called_once()
        delivered_bytes: bytes = mock_deliver_local.call_args[0][2]
        parsed = email.message_from_bytes(
            delivered_bytes, policy=email.policy.default
        )
        received_headers = parsed.get_all("Received", [])
        assert len(received_headers) == 2
        assert sess.peer is not None
        assert (
            f"from sender-mx.example.net ([{sess.peer[0]}])"
            in received_headers[0]
        )
        assert "by mail.apricot.com with ESMTPS" in received_headers[0]
        assert f"for <{ea.email_address.lower()}>;" in received_headers[0]
        assert "by sender-mx.example.net" in received_headers[1]

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_DATA_prepends_received_for_remote_relay(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        mocker: MockerFixture,
        tmp_path: Path,
    ) -> None:
        """
        Given an authenticated TLS session relaying to a remote recipient
        When handle_DATA processes the message
        Then the EmailMessage relayed to the provider has a prepended ESMTPSA Received header
        """
        ea = await sync_to_async(email_account_factory)()
        await ea.asave()

        sess = aiosmtp_session
        sess.host_name = "mua.example.net"
        sess.extended_smtp = True
        sess.ssl = {"cipher": ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)}
        sess.authenticated = True
        sess.auth_data = ea  # type: ignore[assignment]

        mock_relay = mocker.patch(
            "as_email.management.commands.aiosmtpd.relay_email_to_provider",
            new_callable=mocker.AsyncMock,
        )

        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp_server = SMTP(
            handler,
            authenticator=authenticator,
            hostname="mail.apricot.com",
        )
        remote_to = faker.email()
        envelope = aiosmtp_envelope(msg_from=ea.email_address, to=remote_to)

        await handler.handle_MAIL(
            smtp_server, sess, envelope, ea.email_address, []
        )
        await handler.handle_RCPT(smtp_server, sess, envelope, remote_to, [])

        response = await handler.handle_DATA(smtp_server, sess, envelope)
        assert response == "250 OK"

        mock_relay.assert_called_once()
        relayed_msg: EmailMessage = mock_relay.call_args[0][2]
        assert relayed_msg.keys()[0] == "Received"
        received = relayed_msg["Received"]
        assert "from mua.example.net" in received
        assert "by mail.apricot.com with ESMTPSA" in received
        assert f"for <{remote_to}>;" in received

    ####################################################################
    #
    @pytest.mark.asyncio
    async def test_handle_DATA_omits_for_clause_on_multiple_recipients(
        self,
        email_account_factory: Callable[..., EmailAccount],
        faker: Faker,
        aiosmtp_session: SMTPSession,
        aiosmtp_envelope: Callable[..., SMTPEnvelope],
        mocker: MockerFixture,
        tmp_path: Path,
    ) -> None:
        """
        Given a message with both a local and a remote recipient
        When handle_DATA processes the message
        Then both paths receive the Received header without a `for` clause
        """
        ea1 = await sync_to_async(email_account_factory)()
        await ea1.asave()
        ea2 = await sync_to_async(email_account_factory)()
        await ea2.asave()

        sess = aiosmtp_session
        sess.host_name = "mua.example.net"
        sess.extended_smtp = True
        sess.ssl = {"cipher": ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)}
        sess.authenticated = True
        sess.auth_data = ea1  # type: ignore[assignment]

        mock_deliver_local = mocker.patch(
            "as_email.management.commands.aiosmtpd.deliver_email_locally",
            new_callable=mocker.AsyncMock,
        )
        mock_relay = mocker.patch(
            "as_email.management.commands.aiosmtpd.relay_email_to_provider",
            new_callable=mocker.AsyncMock,
        )

        authenticator = Authenticator()
        handler = RelayHandler(str(tmp_path), authenticator)
        smtp_server = SMTP(
            handler,
            authenticator=authenticator,
            hostname="mail.apricot.com",
        )
        remote_to = faker.email()
        envelope = aiosmtp_envelope(msg_from=ea1.email_address, to=remote_to)

        await handler.handle_MAIL(
            smtp_server, sess, envelope, ea1.email_address, []
        )
        await handler.handle_RCPT(
            smtp_server, sess, envelope, ea2.email_address, []
        )
        await handler.handle_RCPT(smtp_server, sess, envelope, remote_to, [])

        response = await handler.handle_DATA(smtp_server, sess, envelope)
        assert response == "250 OK"

        delivered_msg = email.message_from_bytes(
            mock_deliver_local.call_args[0][2], policy=email.policy.default
        )
        relayed_msg: EmailMessage = mock_relay.call_args[0][2]

        for msg in (delivered_msg, relayed_msg):
            assert msg.keys()[0] == "Received"
            assert "by mail.apricot.com with ESMTPSA;" in msg["Received"]
            assert " for " not in msg["Received"]

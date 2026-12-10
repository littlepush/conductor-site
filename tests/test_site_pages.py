"""Test site pages module."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from aiohttp.test_utils import TestClient

from helpers import cookie_headers, login_user, register_user

PAGE_EXPECTS = {
    "/": "One template.",
    "/login": "Sign in",
    "/register": "Create account",
    "/services": "Services",
    "/activate": "Sign in Podium",
}


@pytest.mark.asyncio
@pytest.mark.parametrize("path,marker", sorted(PAGE_EXPECTS.items()))
async def test_page_serves_html(client: TestClient, path: str, marker: str) -> None:
    """Each page answers 200 text/html and carries its board marker text."""
    response = await client.get(path)
    assert response.status == 200
    assert response.content_type == "text/html"
    body = await response.text()
    assert marker in body


@pytest.mark.asyncio
async def test_site_assets_are_served(client: TestClient) -> None:
    """The css, the page script and a font come through the /site/ prefix.

    The server maps the site's own asset extensions to their media types
    explicitly (site_pages.ASSET_CONTENT_TYPES) — the runtime's mime
    registry varies across Python versions and OS images — so the exact
    types are part of the contract and asserted as such.
    """
    for tail, content_type in (
        ("site.css", "text/css"),
        ("site.js", "text/javascript"),
        ("assets/conductor-logo.png", "image/png"),
        ("assets/template-editor.png", "image/png"),
        ("assets/task-execution.png", "image/png"),
        ("fonts/inter-latin-400-normal.woff2", "font/woff2"),
    ):
        response = await client.get(f"/site/{tail}")
        assert response.status == 200, tail
        assert response.content_type == content_type, tail


def test_signed_in_pages_include_mobile_layout_contract() -> None:
    """Services and authorization keep their mobile controls usable without horizontal overflow."""
    site_directory = Path(__file__).parents[1] / "src" / "conductor_service" / "site"
    services = (site_directory / "services.html").read_text()
    activate = (site_directory / "activate.html").read_text()
    css = (site_directory / "site.css").read_text()
    script = (site_directory / "site.js").read_text()

    assert 'id="services-loading" role="status"' in services
    assert 'id="services-error" role="alert"' in services
    assert 'id="services-count" hidden' in services
    assert 'id="services-title" tabindex="-1"' in services
    assert 'id="services-note" hidden' in services
    assert 'id="team-session-form"' in services
    assert 'id="team-followup-form"' in services
    assert 'id="team-iam-create-form"' in services
    assert 'id="team-create-form"' in services
    assert 'id="team-rename-form" hidden' in services
    assert 'id="team-iam-create-permissions"' in services
    assert 'id="team-iam-list"' in services
    assert 'id="team-iam-pagination" hidden' in services
    assert 'id="team-iam-previous"' in services
    assert 'id="team-iam-next"' in services
    assert 'id="team-token" role="status" hidden' in services
    assert 'id="team-token-value"' in services
    assert 'id="team-token-dismiss"' in services
    assert "A default Team is created after successful sign-in" in services
    assert 'id="team-task-list"' in services
    assert 'id="team-task-pagination" hidden' in services
    assert 'id="team-tasks-previous"' in services
    assert 'id="team-tasks-next"' in services
    assert 'id="team-tasks-error" role="alert"' in services
    assert "<br" not in services
    assert 'name="viewport" content="width=device-width, initial-scale=1.0"' in activate
    assert 'id="account-email"' in activate
    assert 'id="device-name"' in activate
    assert 'id="user-code"' in activate
    assert "Allow this Podium to sign in as you" in activate
    assert "@media (max-width: 1023px)" in css
    assert 'body[data-page="services"] .topbar' in css
    assert "min-height: var(--space-44)" in css
    assert "overflow-wrap: anywhere" in css
    assert "--space-sm: 12px;" in css
    assert ".service-row {\n  margin-top: 7px;" in css
    narrow_css = css.rsplit("@media (max-width: 1023px)", 1)[1]
    narrow_service_rule = narrow_css.split(".service-row {", 1)[1].split("}", 1)[0]
    assert "margin-top: var(--space-sm);" in narrow_service_rule
    assert "grid-template-columns: minmax(0, 1fr);" in narrow_service_rule
    last_seen_label_rule = narrow_css.split(".service-last::before {", 1)[1].split("}", 1)[0]
    assert "display: inline-block;" in last_seen_label_rule
    assert "margin-right: var(--space-sm);" in last_seen_label_rule
    for selector in (".field-error", ".auth-success", ".modal-error"):
        rule = css.split(f"{selector} {{", 1)[1].split("}", 1)[0]
        assert "overflow-wrap: anywhere;" in rule
    assert "overflow-x: hidden" not in css
    assert "max-height: calc(100dvh - 32px)" in css
    assert "overflow-y: auto" in css
    assert "repeat(auto-fit" in css
    assert 'event.key !== "Tab"' in script
    assert "onDelete(item, remove)" in script
    assert "deleteReturnFocus = returnFocus" in script
    assert "deleteReturnFocus.isConnected" in script
    assert "rowsEl.children[nextIndex]" in script
    assert "rowsEl.children[nextIndex] : titleEl" in script
    assert "function requestKeyFor(state, fingerprint)" in script
    assert script.count("crypto.randomUUID()") == 1
    assert "clearRequestKey(sessionRequest)" in script
    assert "clearRequestKey(followupRequest)" in script
    assert "offset=${taskOffset}" in script
    assert "taskOffset += taskPageSize" in script
    assert "title.textContent = `${task.state}" in script


def test_signed_in_mobile_boards_are_indexed() -> None:
    """Every signed-in mobile board is committed at the documented viewport size."""
    repository = Path(__file__).parents[1]
    readme = (repository / "README.md").read_text()
    screens = repository / "designs" / "web" / "screens"

    for name in (
        "S4.3-site-services-mobile.png",
        "S4.3.1-site-services-empty-mobile.png",
        "S4.3.2-site-delete-confirm-mobile.png",
        "S4.4-site-device-authorization-mobile.png",
    ):
        assert name in readme
        header = (screens / name).read_bytes()[:24]
        assert header[:8] == b"\x89PNG\r\n\x1a\n"
        assert int.from_bytes(header[16:20], "big") == 390
        assert int.from_bytes(header[20:24], "big") == 844


@pytest.mark.asyncio
async def test_site_asset_traversal_is_refused(client: TestClient) -> None:
    """A ../ tail cannot escape the site directory."""
    response = await client.get("/site/..%2Fsite_pages.py")
    assert response.status == 404


@pytest.mark.asyncio
async def test_unknown_page_keeps_error_shape(client: TestClient) -> None:
    """Paths without a page answer the uniform JSON error, not an HTML fallback."""
    response = await client.get("/no-such-page")
    assert response.status == 404
    body = await response.json()
    assert body["error"]["code"] == "not_found"


@pytest.mark.asyncio
async def test_page_responses_are_cache_guarded(client: TestClient) -> None:
    """HTML answers carry no-cache so a fix is visible on the next reload."""
    response = await client.get("/")
    assert response.headers["Cache-Control"] == "no-cache"


@pytest.mark.asyncio
async def test_home_page_links_to_public_source(client: TestClient) -> None:
    """The public home page does not expose private release addresses."""
    response = await client.get("/")
    body = await response.text()

    assert body.count("https://github.com/littlepush/conductor#build-from-source") == 2
    assert "impush" not in body.lower()


@pytest.mark.asyncio
async def test_home_page_loads_account_script(client: TestClient) -> None:
    """The home page starts in a neutral state and loads its account script."""
    response = await client.get("/")
    body = await response.text()

    assert 'id="home-account-state"' in body
    assert 'aria-live="polite"' in body
    assert 'aria-busy="true"' in body
    assert "Checking account…" in body
    assert '<script src="/site/site.js"></script>' in body


async def run_home_page_script(
    mode: str,
    *,
    base_url: str = "",
    cookie: str = "",
) -> dict:
    """Run the committed homepage script and return its rendered account state."""
    repository = Path(__file__).parents[1]
    process = await asyncio.create_subprocess_exec(
        "node",
        repository / "tests" / "home_page_script_runner.mjs",
        repository / "src" / "conductor_service" / "site" / "site.js",
        mode,
        base_url,
        cookie,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await process.communicate()
    assert process.returncode == 0, stderr.decode()
    return json.loads(stdout)


async def run_services_page_script(mode: str) -> dict:
    """Run the team page script with controlled browser requests."""
    repository = Path(__file__).parents[1]
    process = await asyncio.create_subprocess_exec(
        "node",
        repository / "tests" / "services_page_script_runner.mjs",
        repository / "src" / "conductor_service" / "site" / "site.js",
        mode,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await process.communicate()
    assert process.returncode == 0, stderr.decode()
    return json.loads(stdout)


@pytest.mark.asyncio
async def test_login_then_home_page_shows_account_and_services(client: TestClient) -> None:
    """A password login followed by home renders the account returned by the real API."""
    registered, _, _ = await register_user(client, email="homepage@example.com")
    assert registered == 201
    logged_in, _, cookie = await login_user(client, email="homepage@example.com")
    assert logged_in == 200
    assert cookie

    home = await client.get("/", headers=cookie_headers(cookie))
    assert home.status == 200
    assert '<script src="/site/site.js"></script>' in await home.text()

    state = await run_home_page_script(
        "real",
        base_url=str(client.make_url("/")),
        cookie=cookie,
    )
    assert state == {
        "text": "homepage@example.com\nServices",
        "busy": "false",
        "links": [{"text": "Services", "href": "/services"}],
        "buttons": [],
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mode", "expected"),
    (
        (
            "pending",
            {"text": "Checking account…", "busy": "true", "links": [], "buttons": []},
        ),
        (
            "unauthorized",
            {
                "text": "Sign in",
                "busy": "false",
                "links": [{"text": "Sign in", "href": "/login"}],
                "buttons": [],
            },
        ),
        (
            "server-error",
            {
                "text": "Account unavailable.\nRetry",
                "busy": "false",
                "links": [],
                "buttons": ["Retry"],
            },
        ),
        (
            "network-error",
            {
                "text": "Account unavailable.\nRetry",
                "busy": "false",
                "links": [],
                "buttons": ["Retry"],
            },
        ),
    ),
)
async def test_home_page_renders_account_request_states(mode: str, expected: dict) -> None:
    """Pending, signed-out, server-error and network-error states render distinct actions."""
    assert await run_home_page_script(mode) == expected


@pytest.mark.asyncio
async def test_home_page_retry_recovers_from_server_error() -> None:
    """Retry repeats the account request and replaces the error with signed-in navigation."""
    states = await run_home_page_script("retry")
    assert states["before"] == {
        "text": "Account unavailable.\nRetry",
        "busy": "false",
        "links": [],
        "buttons": ["Retry"],
    }
    assert states["after"] == {
        "text": "recovered@example.com\nServices",
        "busy": "false",
        "links": [{"text": "Services", "href": "/services"}],
        "buttons": [],
    }


@pytest.mark.asyncio
async def test_team_forms_keep_request_key_until_content_or_success_changes() -> None:
    """A response retry reuses its key; changed or accepted input receives a new key."""
    assert await run_home_page_script("idempotency") == {
        "first": "request-key-1",
        "retry": "request-key-1",
        "changed": "request-key-2",
        "afterSuccess": "request-key-3",
    }


@pytest.mark.asyncio
async def test_team_iam_page_manages_accounts_and_credentials_without_task_runtime() -> None:
    """IAM actions work when task resources are unavailable and clear the one-time Token."""
    state = await run_services_page_script("lifecycle")

    assert "Automation" in state["initialIamText"]
    assert "c1" in state["initialIamText"]
    assert state["taskErrorVisible"] is True
    assert state["tokenShown"] == {"hidden": False, "value": "ei_one-time-token"}
    assert state["tokenAfterTeamRefresh"] == {
        "hidden": False,
        "value": "ei_one-time-token",
    }
    assert state["tokenCleared"] == ""
    assert state["accounts"] == [
        {
            "id": "a2",
            "team_id": "e1",
            "name": "Reporter",
            "permissions": ["tasks:create", "tasks:read"],
            "enabled": True,
        },
        {
            "id": "a1",
            "team_id": "e1",
            "name": "Automation updated",
            "permissions": ["tasks:create", "tasks:read"],
            "enabled": False,
        },
    ]
    assert state["credentials"]["a1"][0]["revoked_at"] == "2026-12-09T11:00:00.000Z"
    assert [request["method"] for request in state["mutations"]] == [
        "POST",
        "PATCH",
        "PATCH",
        "POST",
        "DELETE",
    ]
    assert "Automation updated" in state["finalIamText"]
    assert "Revoked 2026-12-09 11:00 UTC" in state["finalIamText"]


@pytest.mark.asyncio
async def test_team_page_creates_and_renames_team() -> None:
    state = await run_services_page_script("team-management")

    assert state["selected"] == "e2"
    assert state["options"] == ["Renamed Project", "Default Team"]
    assert state["renameHidden"] is False
    assert state["mutations"] == [
        {
            "path": "/api/conductor/team/v1/teams",
            "method": "POST",
            "body": {"name": "Project Team"},
        },
        {
            "path": "/api/conductor/team/v1/teams/e2",
            "method": "PATCH",
            "body": {"name": "Renamed Project"},
        },
    ]


@pytest.mark.asyncio
async def test_team_switch_ignores_late_iam_response_and_clears_token() -> None:
    """A previous team response cannot replace the newly selected team data."""
    state = await run_services_page_script("stale-selection")

    assert state["selected"] == "e2"
    assert "Second account" in state["iamText"]
    assert "First account" not in state["iamText"]
    assert state["tokenHidden"] is True
    assert state["tokenValue"] == ""


@pytest.mark.asyncio
async def test_team_refresh_keeps_current_selection_and_its_token() -> None:
    """A refresh response keeps the team selected while that request was pending."""
    state = await run_services_page_script("team-refresh-switch")

    assert state["selected"] == "e2"
    assert "Second account" in state["iamText"]
    assert "First account" not in state["iamText"]
    assert state["tokenHidden"] is False
    assert state["tokenValue"] == "ei_second-team-token"


@pytest.mark.asyncio
async def test_team_iam_paginates_accounts_and_credentials() -> None:
    """Account and credential entries after the first 100 remain reachable."""
    state = await run_services_page_script("pagination")

    assert state["firstAccountPage"]["status"] == "1–100 of 101"
    assert "Account 001" in state["firstAccountPage"]["text"]
    assert "Account 101" not in state["firstAccountPage"]["text"]
    assert state["secondAccountPage"]["status"] == "101–101 of 101"
    assert "Account 101" in state["secondAccountPage"]["text"]
    assert "Disabled" in state["secondAccountPage"]["text"]
    assert state["pageAfterCreate"]["status"] == "1–100 of 102"
    assert "Newest account" in state["pageAfterCreate"]["text"]
    assert "credential-101" in state["credentialText"]
    assert "Revoked 2026-12-09 11:00 UTC" in state["credentialText"]
    assert "101–101 of 101" in state["credentialText"]


@pytest.mark.asyncio
async def test_team_iam_ignores_earlier_refresh_response() -> None:
    """A slower IAM refresh cannot replace the result of a newer refresh."""
    state = await run_services_page_script("same-team-order")

    assert "Newest account" in state["iamText"]
    assert "Older account" not in state["iamText"]


@pytest.mark.asyncio
async def test_team_iam_reports_failure_states_and_session_expiry() -> None:
    """Validation, server, uncertain response, and expired-session states remain actionable."""
    state = await run_services_page_script("failure-states")

    assert state["errors"] == [
        "bad_request · name is invalid",
        "unavailable · database unavailable",
        "error · Account creation could not be confirmed. Refresh before retrying.",
    ]
    assert state["credentialError"] == (
        "error · Credential issuance could not be confirmed. Refresh before retrying."
    )
    assert state["navigations"] == ["/login?next=%2Fservices"]
    assert len(state["mutationPaths"]) == 4


@pytest.mark.asyncio
async def test_login_page_contains_external_sign_in_controls(client: TestClient) -> None:
    """The login page exposes the dynamic provider region without hiding the password form."""
    response = await client.get("/login")
    body = await response.text()

    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert 'id="external-provider-buttons"' in body
    assert 'id="external-auth-status" aria-live="polite"' in body
    assert 'id="external-auth-retry"' in body
    assert 'id="auth-divider"' in body
    assert 'id="auth-form"' in body
    assert body.count('data-auth-link="register"') == 2


@pytest.mark.asyncio
async def test_register_page_marks_login_links_for_next_parameter(client: TestClient) -> None:
    """Both links back to login can receive the validated return target in site.js."""
    response = await client.get("/register")
    body = await response.text()

    assert body.count('data-auth-link="login"') == 2

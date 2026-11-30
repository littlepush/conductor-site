"""Test the device authorization page style contract."""

from pathlib import Path


def test_authorization_success_hides_actions() -> None:
    """Successful authorization removes the action group from layout."""
    css = _site_css()
    rule = css.split(".auth-buttons[hidden] {", 1)[1].split("}", 1)[0]

    assert "display: none;" in rule


def test_narrow_authorization_card_keeps_its_width_limit() -> None:
    """The narrow card stays centered and never grows beyond 400 pixels."""
    narrow_css = _site_css().rsplit("@media (max-width: 599px)", 1)[1]
    wrap_rule = narrow_css.split('body[data-page="activate"] .auth-wrap {', 1)[1].split("}", 1)[0]
    card_rule = narrow_css.split('body[data-page="activate"] .auth-card {', 1)[1].split("}", 1)[0]

    assert "align-items: center;" in wrap_rule
    assert "width: min(400px, 100%);" in card_rule


def _site_css() -> str:
    """Read the packaged site stylesheet."""
    site_directory = Path(__file__).parents[1] / "src" / "conductor_service" / "site"
    return (site_directory / "site.css").read_text()

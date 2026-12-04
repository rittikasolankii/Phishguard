import pytest

from app import create_app
from app.extensions import db


@pytest.fixture
def app(tmp_path):
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret",
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'test.db'}",
        "ADMIN_USERNAME": "admin",
        "ADMIN_PASSWORD": "pass123",
        "TWILIO_AUTH_TOKEN": "test-token",
        "PUBLIC_BASE_URL": "https://example.test",
        "ALLOW_UNSIGNED_WEBHOOK": False,
        "SAFE_BROWSING_API_KEY": "",
        "EXPAND_SHORT_LINKS": False,          # tests never touch the network
        "MODEL_PATH": str(tmp_path / "none.joblib"),
        "RATE_LIMIT_PER_MINUTE": 50,
    })
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def client(app):
    return app.test_client()

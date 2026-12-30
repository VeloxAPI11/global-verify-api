import os
os.environ["API_SECRET_KEY"] = "test_secret_key_123"

from fastapi.testclient import TestClient
from main import app

client = TestClient(app)
HEADERS = {"x-api-secret": "test_secret_key_123"}

def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "healthy"

def test_unauthorized_blocked():
    r = client.get("/v1/verify-email", params={"email": "test@gmail.com"})
    assert r.status_code == 401

def test_typo_and_disposable():
    r1 = client.get("/v1/verify-email", params={"email": "alex@gmial.com"}, headers=HEADERS)
    assert r1.status_code == 200
    assert r1.json()["did_you_mean"] == "alex@gmail.com"
    r2 = client.get("/v1/verify-email", params={"email": "user@mailinator.com"}, headers=HEADERS)
    assert r2.json()["is_disposable"] is True

def test_phone_validation():
    r = client.get("/v1/verify-phone", params={"phone": "+12025550100"}, headers=HEADERS)
    assert r.status_code == 200
    assert r.json()["valid"] is True
    

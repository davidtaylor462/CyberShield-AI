async def test_health_needs_no_token(anonymous):
    response = await anonymous.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "ok"}


async def test_other_routes_need_token(anonymous):
    response = await anonymous.get("/api/investigations")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthorized"


async def test_wrong_token_is_refused(anonymous):
    response = await anonymous.get("/api/investigations", headers={"Authorization": "Bearer wrong"})
    assert response.status_code == 401

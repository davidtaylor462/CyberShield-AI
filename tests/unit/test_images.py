import re
from pathlib import Path

DOCKER = Path(__file__).resolve().parents[2] / "infrastructure" / "docker"
COMPOSE = DOCKER.parents[1] / "docker-compose.yml"
SOURCE = 'LABEL org.opencontainers.image.source="https://github.com/davidtaylor462/CyberShield-AI"'


def read(name: str) -> str:
    return (DOCKER / name).read_text()


def test_api_image_names_its_user_by_number():
    text = read("api.Dockerfile")
    assert re.findall(r"^USER (.+)$", text, re.M)[-1] == "1000"
    assert "--uid 1000" in text


def test_dashboard_is_unprivileged_and_listens_on_8080():
    stages = re.findall(r"^FROM (\S+)", read("dashboard.Dockerfile"), re.M)
    assert stages[-1] == "nginxinc/nginx-unprivileged:1.29-alpine"
    assert "listen 8080;" in read("nginx.conf")
    assert '"127.0.0.1:8080:8080"' in COMPOSE.read_text()


def test_images_name_their_repository():
    assert SOURCE in read("api.Dockerfile")
    assert SOURCE in read("dashboard.Dockerfile")

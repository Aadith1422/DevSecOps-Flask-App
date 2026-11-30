import json

from models import db, User


def read_events(capsys):
    events = []

    for line in capsys.readouterr().out.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue

        if (
            isinstance(event, dict)
            and event.get("soc_source") == "devsecops_flask"
        ):
            events.append(event)

    return events


def create_user():
    user = User(
        username="soc_test_user",
        email="soc-test@example.com",
        role="user"
    )
    user.set_password("TestPassword123!")

    db.session.add(user)
    db.session.commit()

    return user


def test_failed_login_security_event(client, capsys):
    client.post("/login", data={
        "email": "unknown@example.com",
        "password": "WrongPassword123!"
    })

    events = read_events(capsys)

    assert any(
        e["soc_event"] == "login_failed"
        and e["status"] == "denied"
        for e in events
    )

    serialized = json.dumps(events)

    assert "WrongPassword123!" not in serialized
    assert "unknown@example.com" not in serialized


def test_successful_login_security_event(client, capsys):
    user = create_user()

    response = client.post("/login", data={
        "email": "soc-test@example.com",
        "password": "TestPassword123!"
    })

    assert response.status_code == 302

    events = read_events(capsys)

    assert any(
        e["soc_event"] == "login_success"
        and e["actor_id"] == str(user.id)
        for e in events
    )


def test_unauthenticated_access_event(client, capsys):
    response = client.get("/dashboard")

    assert response.status_code == 302

    events = read_events(capsys)

    assert any(
        e["soc_event"] == "authentication_required"
        for e in events
    )


def test_admin_access_denied_event(client, capsys):
    create_user()

    client.post("/login", data={
        "email": "soc-test@example.com",
        "password": "TestPassword123!"
    })

    response = client.post("/students/add")

    assert response.status_code == 403

    events = read_events(capsys)

    assert any(
        e["soc_event"] == "admin_access_denied"
        and e["status"] == "denied"
        for e in events
    )


def test_csrf_failure_event(client, capsys, monkeypatch):
    monkeypatch.setitem(
        client.application.config,
        "WTF_CSRF_ENABLED",
        True
    )

    response = client.post("/login", data={})

    assert response.status_code == 400

    events = read_events(capsys)

    assert any(
        e["soc_event"] == "csrf_failure"
        for e in events
    )


def test_logout_security_event(client, capsys):
    create_user()

    client.post("/login", data={
        "email": "soc-test@example.com",
        "password": "TestPassword123!"
    })

    response = client.post("/logout")

    assert response.status_code == 302

    events = read_events(capsys)

    assert any(
        e["soc_event"] == "logout"
        for e in events
    )


def test_healthcheck_does_not_generate_alert(client, capsys):
    assert client.get("/health").status_code == 200

    assert read_events(capsys) == []


def test_rejected_login_session(client, capsys, monkeypatch):
    create_user()

    monkeypatch.setattr(
        "app.login_user",
        lambda user: False
    )

    response = client.post("/login", data={
        "email": "soc-test@example.com",
        "password": "TestPassword123!"
    })

    assert response.status_code == 200

    events = read_events(capsys)

    assert any(
        e["soc_event"] == "login_failed"
        for e in events
    )

    assert not any(
        e["soc_event"] == "login_success"
        for e in events
    )


def test_registration_security_event(client, capsys):
    response = client.post("/register", data={
        "username": "audituser",
        "email": "audit@example.com",
        "password": "TestPassword123!",
        "confirm_password": "TestPassword123!"
    })

    assert response.status_code == 302

    events = read_events(capsys)

    assert any(
        e["soc_event"] == "registration_success"
        and e["status"] == "success"
        for e in events
    )

    assert "TestPassword123!" not in json.dumps(events)
    assert "audit@example.com" not in json.dumps(events)


def test_student_audit_events(client, capsys):
    from models import Student

    user = create_user()
    user.role = "admin"
    db.session.commit()

    client.post("/login", data={
        "email": "soc-test@example.com",
        "password": "TestPassword123!"
    })

    read_events(capsys)

    student_data = {
        "name": "SOC Test Student",
        "email": "student-soc@example.com",
        "course": "Computer Science",
        "age": 21
    }

    client.post("/students/add", data=student_data)

    student = Student.query.filter_by(
        email=student_data["email"]
    ).first()

    assert student is not None

    student_id = student.id

    events = read_events(capsys)

    assert any(
        e["soc_event"] == "student_created"
        for e in events
    )

    student_data["name"] = "Updated Test Student"

    client.post(
        f"/students/{student_id}/edit",
        data=student_data
    )

    events = read_events(capsys)

    assert any(
        e["soc_event"] == "student_updated"
        for e in events
    )

    client.post(f"/students/{student_id}/delete")

    events = read_events(capsys)

    assert any(
        e["soc_event"] == "student_deleted"
        for e in events
    )

    assert db.session.get(Student, student_id) is None

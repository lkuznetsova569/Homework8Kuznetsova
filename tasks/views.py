from django.shortcuts import render, redirect
from collections import Counter
from pathlib import Path
from datetime import datetime
import matplotlib.pyplot as plt

# Пароли ролей системы
ADMIN_PASSWORD = "admin123"
OPERATOR_PASSWORD = "operator123"

# Разрешённые операции по ролям
ROLE_PERMISSIONS = {
    "guest": {"view_vm"},
    "operator": {"start_vm", "stop_vm", "restart_vm", "view_vm"},
    "admin": {
        "create_vm",
        "delete_vm",
        "modify_permissions",
        "view_logs",
        "start_vm",
        "stop_vm",
        "restart_vm",
        "view_vm",
    },
}

# Подписи операций
OPERATION_LABELS = {
    "view_vm": "Просмотр виртуальной машины",
    "start_vm": "Запуск виртуальной машины",
    "stop_vm": "Остановка виртуальной машины",
    "restart_vm": "Перезапуск виртуальной машины",
    "create_vm": "Создание виртуальной машины",
    "delete_vm": "Удаление виртуальной машины",
    "modify_permissions": "Изменение прав доступа",
    "view_logs": "Просмотр журналов",
}


def get_events(request):
    return request.session.get("events", [])


def save_events(request, events):
    request.session["events"] = events
    request.session.modified = True


def is_allowed(role, operation):
    return operation in ROLE_PERMISSIONS.get(role, set())

def is_https_request(request):
    """
    Сервис безопасности канала передачи данных.

    Проверяет, что запрос к контейнеру поступил через HTTPS.
    В среде Replit приложение работает за обратным прокси,
    поэтому кроме request.is_secure() дополнительно проверяется
    заголовок X-Forwarded-Proto.
    """
    forwarded_proto = request.META.get("HTTP_X_FORWARDED_PROTO", "")
    return request.is_secure() or forwarded_proto == "https"


def register_https_violation(events, username, role, operation):
    """
    Регистрация диагностического маркера нарушения HTTPS.

    Если операция выполняется без защищённого протокола,
    контейнер блокирует действие, сохраняет событие в журнале
    и передаёт его в административный контур как аномалию.
    """
    new_event = {
        "id": len(events),
        "time": datetime.now().strftime("%H:%M:%S"),
        "username": username,
        "role": role,
        "operation": operation,
        "operation_label": OPERATION_LABELS.get(operation, operation) + " / нарушение HTTPS",
        "allowed": False,
        "anomaly": True,
        "admin_decision": "На рассмотрении",
    }
    events.append(new_event)
    return events

def normalize_events(events):
    """
    Нормализуем старые события из session, чтобы не падало на operation_label.
    """
    normalized = []
    for i, event in enumerate(events):
        operation = event.get("operation", "view_vm")
        normalized.append({
            "id": event.get("id", i),
            "time": event.get("time", "--:--:--"),
            "username": event.get("username", "guest_user"),
            "role": event.get("role", "guest"),
            "operation": operation,
            "operation_label": event.get("operation_label", OPERATION_LABELS.get(operation, operation)),
            "allowed": event.get("allowed", False),
            "anomaly": event.get("anomaly", False),
            "admin_decision": event.get("admin_decision", "Не требуется"),
        })
    return normalized


def create_charts(events):
    static_dir = Path(__file__).resolve().parent / "static"
    static_dir.mkdir(parents=True, exist_ok=True)

    plt.close("all")

    # 1. Активность пользователей
    user_counts = Counter(event["username"] for event in events)
    if not user_counts:
        user_counts = Counter({"Нет данных": 1})

    plt.figure(figsize=(8, 4))
    plt.bar(list(user_counts.keys()), list(user_counts.values()))
    plt.title("Активность пользователей")
    plt.xlabel("Пользователь")
    plt.ylabel("Количество действий")
    plt.tight_layout()
    plt.savefig(static_dir / "user_activity_bar.png")
    plt.close()

    # 2. Распределение операций
    operation_counts = Counter(event["operation_label"] for event in events)
    if not operation_counts:
        operation_counts = Counter({"Нет данных": 1})

    plt.figure(figsize=(7, 6))
    plt.pie(
        list(operation_counts.values()),
        labels=list(operation_counts.keys()),
        autopct="%1.1f%%",
        startangle=90
    )
    plt.title("Распределение операций")
    plt.tight_layout()
    plt.savefig(static_dir / "operation_pie.png")
    plt.close()

    # 3. Аномалии по пользователям
    anomaly_counts = Counter(event["username"] for event in events if event["anomaly"])
    if not anomaly_counts:
        anomaly_counts = Counter({"Нет аномалий": 1})

    plt.figure(figsize=(8, 4))
    plt.bar(list(anomaly_counts.keys()), list(anomaly_counts.values()))
    plt.title("Аномалии по пользователям")
    plt.xlabel("Пользователь")
    plt.ylabel("Количество аномалий")
    plt.tight_layout()
    plt.savefig(static_dir / "anomaly_timeline.png")
    plt.close()


def security(request):
    events = normalize_events(get_events(request))
    save_events(request, events)

    # создаём стартовые графики, даже если событий нет
    create_charts(events)

    message = ""

    if request.method == "POST":
        username = request.POST.get("username", "").strip()
        role = request.POST.get("role", "guest")
        operation = request.POST.get("operation", "view_vm")
        role_password = request.POST.get("role_password", "").strip()

        if not username:
            username = "guest_user"

        # Проверка требования сопровождения ЛР8:
        # все операции контейнера должны выполняться только через HTTPS.
        if not is_https_request(request):
            events = register_https_violation(events, username, role, operation)
            save_events(request, events)
            create_charts(events)
            request.session["security_message"] = (
                "Операция заблокирована: требуется защищённое соединение HTTPS. "
                "Событие сопровождения записано в журнал."
            )
            return redirect("security")

        # Проверка обязательного пароля по ролям
        if role == "admin":
            if not role_password:
                request.session["security_message"] = "Для роли администратора пароль обязателен."
                return redirect("security")
            if role_password != ADMIN_PASSWORD:
                request.session["security_message"] = "Неверный пароль администратора системы."
                return redirect("security")

        if role == "operator":
            if not role_password:
                request.session["security_message"] = "Для роли оператора пароль обязателен."
                return redirect("security")
            if role_password != OPERATOR_PASSWORD:
                request.session["security_message"] = "Неверный пароль оператора."
                return redirect("security")

        allowed = is_allowed(role, operation)

        forbidden_attempts = sum(
            1 for event in events
            if event["username"] == username and event["allowed"] is False
        )

        anomaly = (not allowed and forbidden_attempts >= 1)

        new_event = {
            "id": len(events),
            "time": datetime.now().strftime("%H:%M:%S"),
            "username": username,
            "role": role,
            "operation": operation,
            "operation_label": OPERATION_LABELS.get(operation, operation),
            "allowed": allowed,
            "anomaly": anomaly,
            "admin_decision": "На рассмотрении" if anomaly else "Не требуется",
        }

        events.append(new_event)
        save_events(request, events)
        create_charts(events)

        if allowed:
            request.session["security_message"] = "Операция выполнена и записана в журнал."
        else:
            request.session["security_message"] = "Операция запрещена. Событие записано в журнал."

        return redirect("security")

    message = request.session.pop("security_message", "")

    context = {
        "operations": OPERATION_LABELS,
        "events": list(reversed(events[-10:])),
        "message": message,
        "admin_password_hint": ADMIN_PASSWORD,
        "operator_password_hint": OPERATOR_PASSWORD,
    }
    return render(request, "security.html", context)


def admin_panel(request):
    events = normalize_events(get_events(request))
    save_events(request, events)
    create_charts(events)

    admin_access = request.session.get("admin_access", False)
    message = ""

    if request.method == "POST" and request.POST.get("form_type") == "login":
        password = request.POST.get("panel_password", "").strip()
        if password == ADMIN_PASSWORD:
            request.session["admin_access"] = True
            request.session.modified = True
            admin_access = True
            message = "Доступ к панели администратора разрешён."
        else:
            message = "Неверный пароль администратора системы."

    elif request.method == "POST" and request.POST.get("form_type") == "decision":
        if request.session.get("admin_access", False):
            event_id = request.POST.get("event_id")
            decision = request.POST.get("decision")

            if event_id is not None and decision:
                event_id = int(event_id)
                for event in events:
                    if event["id"] == event_id:
                        event["admin_decision"] = decision
                        break
                save_events(request, events)
                create_charts(events)
                admin_access = True
                message = "Решение администратора сохранено."
        else:
            message = "Сначала выполните вход администратора."

    suspicious_events = [event for event in reversed(events) if event["anomaly"]]

    context = {
        "admin_access": admin_access,
        "message": message,
        "suspicious_events": suspicious_events,
    }
    return render(request, "admin_panel.html", context)
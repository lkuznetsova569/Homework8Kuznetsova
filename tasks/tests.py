# Импортируем базовый класс TestCase из Django.
# Он позволяет создавать автоматизированные тесты для проверки работы приложения.
from django.test import TestCase


# Класс SecurityTests содержит набор тестов для проверки функций контейнера безопасности.
class SecurityTests(TestCase):

    # Тест проверяет, что пользователь с ролью guest
    # может выполнить разрешённую для него операцию view_vm при HTTPS-соединении.
    def test_guest_allowed_operation(self):
        response = self.client.post(
            "/security/",
            {
                "username": "guest_01",
                "role": "guest",
                "operation": "view_vm",
            },
            follow=True,
            HTTP_X_FORWARDED_PROTO="https",
        )

        self.assertContains(response, "Операция выполнена и записана в журнал.")

    # Тест проверяет, что пользователь с ролью guest
    # не может выполнить запрещённую для него операцию start_vm при HTTPS-соединении.
    def test_guest_forbidden_operation(self):
        response = self.client.post(
            "/security/",
            {
                "username": "guest_01",
                "role": "guest",
                "operation": "start_vm",
            },
            follow=True,
            HTTP_X_FORWARDED_PROTO="https",
        )

        self.assertContains(response, "Операция запрещена. Событие записано в журнал.")

    # Тест проверяет, что для роли operator пароль является обязательным.
    # Проверка выполняется при HTTPS-соединении, чтобы запрос дошёл до проверки роли.
    def test_operator_password_required(self):
        response = self.client.post(
            "/security/",
            {
                "username": "operator_01",
                "role": "operator",
                "operation": "start_vm",
                "role_password": "",
            },
            follow=True,
            HTTP_X_FORWARDED_PROTO="https",
        )

        self.assertContains(response, "Для роли оператора пароль обязателен.")

    # Тест проверяет, что при неверном пароле оператор не получает доступ к операции.
    # Проверка выполняется при HTTPS-соединении.
    def test_operator_wrong_password(self):
        response = self.client.post(
            "/security/",
            {
                "username": "operator_01",
                "role": "operator",
                "operation": "start_vm",
                "role_password": "wrong",
            },
            follow=True,
            HTTP_X_FORWARDED_PROTO="https",
        )

        self.assertContains(response, "Неверный пароль оператора.")

    # Тест проверяет, что повторная запрещённая операция
    # распознаётся системой как аномальная активность.
    # Оба запроса выполняются с признаком HTTPS.
    def test_repeated_forbidden_operation_becomes_anomaly(self):
        self.client.post(
            "/security/",
            {
                "username": "guest_02",
                "role": "guest",
                "operation": "start_vm",
            },
            follow=True,
            HTTP_X_FORWARDED_PROTO="https",
        )

        self.client.post(
            "/security/",
            {
                "username": "guest_02",
                "role": "guest",
                "operation": "start_vm",
            },
            follow=True,
            HTTP_X_FORWARDED_PROTO="https",
        )

        events = self.client.session["events"]

        self.assertTrue(events[-1]["anomaly"])

    # Тест проверяет, что администратор может войти в административную панель
    # при вводе корректного пароля.
    def test_admin_login(self):
        response = self.client.post(
            "/admin_panel/",
            {
                "panel_password": "admin123",
                "form_type": "login",
            },
            follow=True,
        )

        self.assertContains(response, "Доступ к панели администратора разрешён.")

    # Тест проверяет, что HTTPS-запрос проходит штатную обработку.
    # Это подтверждает, что новая проверка HTTPS не ломает старую логику контейнера.
    def test_https_request_allowed(self):
        response = self.client.post(
            "/security/",
            {
                "username": "guest_https",
                "role": "guest",
                "operation": "view_vm",
            },
            follow=True,
            HTTP_X_FORWARDED_PROTO="https",
        )

        self.assertContains(response, "Операция выполнена и записана в журнал.")

        events = self.client.session["events"]
        self.assertTrue(events[-1]["allowed"])
        self.assertFalse(events[-1]["anomaly"])

    # Тест проверяет, что запрос без признака HTTPS блокируется.
    # Такой запрос моделирует обращение по незащищённому HTTP.
    def test_http_request_blocked_and_logged_as_anomaly(self):
        response = self.client.post(
            "/security/",
            {
                "username": "guest_http",
                "role": "guest",
                "operation": "view_vm",
            },
            follow=True,
        )

        self.assertContains(
            response,
            "Операция заблокирована: требуется защищённое соединение HTTPS."
        )

        events = self.client.session["events"]

        self.assertFalse(events[-1]["allowed"])
        self.assertTrue(events[-1]["anomaly"])
        self.assertEqual(events[-1]["admin_decision"], "На рассмотрении")
        self.assertIn("нарушение HTTPS", events[-1]["operation_label"])

    # Тест проверяет, что событие нарушения HTTPS попадает в административный контур
    # как аномальное событие.
    def test_https_violation_visible_in_admin_panel(self):
        self.client.post(
            "/security/",
            {
                "username": "guest_http_admin",
                "role": "guest",
                "operation": "view_vm",
            },
            follow=True,
        )

        response = self.client.post(
            "/admin_panel/",
            {
                "panel_password": "admin123",
                "form_type": "login",
            },
            follow=True,
        )

        self.assertContains(response, "guest_http_admin")
        self.assertContains(response, "нарушение HTTPS")
        self.assertContains(response, "На рассмотрении")
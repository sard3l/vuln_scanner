"""
Модуль анализа веб-уязвимостей
=================================
Выполняет следующие проверки:
  1. HTTP-заголовки безопасности (Security Headers)
  2. Раскрытие чувствительных путей (.env, .git, phpinfo и др.)
  3. SQL-инъекции (базовая проверка по GET-параметрам)
  4. Отражённый XSS (базовая проверка по GET-параметрам)
  5. Информация о сервере (Server, X-Powered-By)

Примечание: Это образовательный инструмент. Реальный пентест
требует глубокого ручного анализа и специализированных инструментов.
"""

import re
import urllib.parse

import requests
import urllib3
from colorama import Fore, Style

# Отключаем предупреждения о самоподписанных SSL-сертификатах
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ── Заголовки безопасности ─────────────────────────────────────────────────────
# Ключ → описание
SECURITY_HEADERS = {
    "Content-Security-Policy":   "Защита от XSS и инъекций стороннего контента",
    "X-Frame-Options":           "Защита от Clickjacking-атак",
    "X-Content-Type-Options":    "Защита от MIME-type sniffing",
    "Strict-Transport-Security": "Принудительный HTTPS (HSTS)",
    "Referrer-Policy":           "Контроль передачи заголовка Referer",
    "Permissions-Policy":        "Ограничение доступа к API браузера",
    "X-XSS-Protection":          "Встроенная защита браузера от XSS (устаревший)",
}

# ── Чувствительные пути ────────────────────────────────────────────────────────
SENSITIVE_PATHS = [
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.git/config",
    "/.git/HEAD",
    "/.htaccess",
    "/web.config",
    "/config.php",
    "/config.yml",
    "/phpinfo.php",
    "/info.php",
    "/test.php",
    "/admin",
    "/admin/",
    "/administrator",
    "/wp-admin",
    "/wp-login.php",
    "/wp-config.php",
    "/robots.txt",
    "/sitemap.xml",
    "/backup",
    "/backup.zip",
    "/backup.tar.gz",
    "/db.sql",
    "/dump.sql",
    "/server-status",
    "/server-info",
    "/.DS_Store",
    "/crossdomain.xml",
]

# ── Пейлоады для SQL-инъекций ─────────────────────────────────────────────────
# Простые пейлоады для выявления ошибок SQL
SQL_PAYLOADS = [
    "'",
    '"',
    "' OR '1'='1",
    "' OR '1'='1'--",
    '" OR "1"="1',
    "1' ORDER BY 1--",
    "1 UNION SELECT NULL--",
]

# Ключевые слова в ответе, характерные для SQL-ошибок
SQL_ERROR_SIGNATURES = [
    "you have an error in your sql syntax",
    "mysql_fetch",
    "mysql_num_rows",
    "ora-01756",
    "ora-00933",
    "sqlite_",
    "microsoft ole db provider",
    "odbc sql server driver",
    "syntax error",
    "quoted string not properly terminated",
    "unclosed quotation mark",
    "sqlstate",
    "pg_query",
    "postgresql",
]

# ── Пейлоады для XSS ──────────────────────────────────────────────────────────
XSS_PAYLOADS = [
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert('XSS')>",
    "'><script>alert(1)</script>",
    "<svg onload=alert('XSS')>",
    "\"><script>alert(document.domain)</script>",
]


class WebScanner:
    """Анализатор веб-уязвимостей"""

    def __init__(self, target: str):
        # Добавляем протокол, если не указан
        if not target.startswith(("http://", "https://")):
            target = "http://" + target
        self.base_url = target.rstrip("/")

        # Имитируем обычный браузер, чтобы избежать блокировок
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            ),
            "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.8",
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        })

    def _get(self, url: str, timeout: int = 8):
        """
        Безопасный GET-запрос.
        Возвращает Response или None при ошибке.
        """
        try:
            resp = self.session.get(
                url,
                timeout=timeout,
                allow_redirects=True,
                verify=False,   # Игнорируем ошибки SSL для сканирования
            )
            return resp
        except requests.exceptions.ConnectionError:
            return None
        except requests.exceptions.Timeout:
            return None
        except requests.exceptions.TooManyRedirects:
            return None
        except Exception:
            return None

    # ── Проверка 1: Заголовки безопасности ────────────────────────────────────
    def check_security_headers(self) -> list:
        """
        Проверяем наличие HTTP-заголовков безопасности.
        Отсутствие этих заголовков — распространённая ошибка конфигурации.
        """
        print(f"  {Fore.CYAN}→ Проверка заголовков безопасности...{Style.RESET_ALL}")
        output = ["  [ Заголовки безопасности ]"]

        resp = self._get(self.base_url)
        if not resp:
            return output + [f"  {Fore.RED}Не удалось подключиться к {self.base_url}{Style.RESET_ALL}"]

        # Информация о сервере
        server = resp.headers.get("Server", "не раскрывается")
        powered_by = resp.headers.get("X-Powered-By", "")
        output.append(f"  HTTP-статус:  {resp.status_code}")
        output.append(f"  Server:       {server}")
        if powered_by:
            output.append(f"  {Fore.YELLOW}  X-Powered-By: {powered_by}  ← раскрытие технологий{Style.RESET_ALL}")
        output.append("")

        missing = []
        present = []

        # Проверяем каждый заголовок безопасности
        resp_headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        for header, description in SECURITY_HEADERS.items():
            if header.lower() in resp_headers_lower:
                present.append(header)
                output.append(f"  {Fore.GREEN}[✓] {header}{Style.RESET_ALL}")
            else:
                missing.append(header)
                output.append(f"  {Fore.RED}[✗] {header:<35} — {description}{Style.RESET_ALL}")

        output.append("")
        score = len(present)
        total = len(SECURITY_HEADERS)
        color = Fore.GREEN if score >= total - 1 else Fore.YELLOW if score >= total // 2 else Fore.RED
        output.append(f"  Оценка: {color}{score}/{total} заголовков присутствует{Style.RESET_ALL}")

        return output

    # ── Проверка 2: Чувствительные пути ───────────────────────────────────────
    def check_sensitive_paths(self) -> list:
        """
        Проверяем доступность путей, которые не должны быть открыты.
        Например: .env, .git/config, phpinfo.php, /admin и т.д.
        """
        print(f"  {Fore.CYAN}→ Проверка чувствительных путей...{Style.RESET_ALL}")
        output = ["  [ Чувствительные пути ]"]
        exposed = []

        for path in SENSITIVE_PATHS:
            url = self.base_url + path
            resp = self._get(url, timeout=5)
            if resp and resp.status_code not in (404, 410, 403):
                exposed.append((path, resp.status_code, len(resp.content)))
                output.append(
                    f"  {Fore.RED}[!] ДОСТУПЕН [{resp.status_code}]  {url}{Style.RESET_ALL}"
                )

        if not exposed:
            output.append(f"  {Fore.GREEN}[✓] Чувствительные пути недоступны (404/403){Style.RESET_ALL}")
        else:
            output.append(f"\n  {Fore.RED}Найдено {len(exposed)} доступных чувствительных путей!{Style.RESET_ALL}")

        return output

    # ── Проверка 3: SQL-инъекции ───────────────────────────────────────────────
    def check_sql_injection(self) -> list:
        """
        Базовая проверка GET-параметров на SQL-инъекции.
        Ищем параметры в ссылках на странице, подставляем пейлоады
        и ищем SQL-ошибки в ответе.
        """
        print(f"  {Fore.CYAN}→ Проверка SQL-инъекций...{Style.RESET_ALL}")
        output = ["  [ SQL-инъекции ]"]

        resp = self._get(self.base_url)
        if not resp:
            return output + ["  Страница недоступна"]

        # Ищем GET-параметры в ссылках на странице
        param_patterns = re.findall(r'href=["\'][^"\']*\?([^"\'<>\s#]+)', resp.text)
        param_patterns += re.findall(r'action=["\'][^"\']*\?([^"\'<>\s#]+)', resp.text)

        # Также добавляем параметры из текущего URL
        parsed = urllib.parse.urlparse(self.base_url)
        if parsed.query:
            param_patterns.append(parsed.query)

        if not param_patterns:
            output.append(f"  {Fore.YELLOW}[?] GET-параметры не найдены на главной странице.")
            output.append(f"      Передайте URL с параметрами для проверки: ?id=1&page=2{Style.RESET_ALL}")
            return output

        # Проверяем каждый найденный набор параметров
        tested = set()
        found = False

        for param_string in param_patterns[:5]:
            params = urllib.parse.parse_qs(param_string)
            for param_name in params:
                if param_name in tested:
                    continue
                tested.add(param_name)

                for payload in SQL_PAYLOADS:
                    test_url = f"{self.base_url}?{param_name}={urllib.parse.quote(payload)}"
                    test_resp = self._get(test_url)

                    if not test_resp:
                        continue

                    body_lower = test_resp.text.lower()
                    for signature in SQL_ERROR_SIGNATURES:
                        if signature in body_lower:
                            output.append(
                                f"  {Fore.RED}[!] ВОЗМОЖНАЯ SQL-ИНЪЕКЦИЯ в параметре '{param_name}'{Style.RESET_ALL}"
                            )
                            output.append(f"      Пейлоад: {payload}")
                            output.append(f"      Признак в ответе: «{signature}»")
                            found = True
                            break
                    if found:
                        break

        if not found:
            output.append(f"  {Fore.GREEN}[✓] Явных признаков SQL-инъекций не обнаружено{Style.RESET_ALL}")

        return output

    # ── Проверка 4: Отражённый XSS ────────────────────────────────────────────
    def check_xss(self) -> list:
        """
        Базовая проверка на отражённый (Reflected) XSS.
        Подставляем пейлоады в GET-параметры и проверяем,
        возвращает ли сервер их без экранирования.
        """
        print(f"  {Fore.CYAN}→ Проверка XSS...{Style.RESET_ALL}")
        output = ["  [ XSS (Межсайтовый скриптинг) ]"]

        resp = self._get(self.base_url)
        if not resp:
            return output + ["  Страница недоступна"]

        param_patterns = re.findall(r'href=["\'][^"\']*\?([^"\'<>\s#]+)', resp.text)
        parsed = urllib.parse.urlparse(self.base_url)
        if parsed.query:
            param_patterns.append(parsed.query)

        if not param_patterns:
            output.append(f"  {Fore.YELLOW}[?] GET-параметры не найдены на главной странице{Style.RESET_ALL}")
            return output

        found = False
        tested = set()

        for param_string in param_patterns[:3]:
            params = urllib.parse.parse_qs(param_string)
            for param_name in params:
                if param_name in tested:
                    continue
                tested.add(param_name)

                for payload in XSS_PAYLOADS[:3]:
                    test_url = f"{self.base_url}?{param_name}={urllib.parse.quote(payload)}"
                    test_resp = self._get(test_url)

                    if not test_resp:
                        continue

                    # Проверяем, вернулся ли пейлоад без экранирования
                    if payload in test_resp.text:
                        output.append(
                            f"  {Fore.RED}[!] ВОЗМОЖНЫЙ XSS в параметре '{param_name}'{Style.RESET_ALL}"
                        )
                        output.append(f"      Пейлоад отражён без HTML-экранирования")
                        output.append(f"      URL: {test_url[:100]}")
                        found = True
                        break

        if not found:
            output.append(f"  {Fore.GREEN}[✓] Отражённого XSS не обнаружено{Style.RESET_ALL}")

        return output

    # ── Главный метод ─────────────────────────────────────────────────────────
    def scan(self) -> list:
        """Запускаем все веб-проверки и объединяем результаты"""
        all_results = [f"  Цель: {self.base_url}", ""]
        all_results += self.check_security_headers()
        all_results += [""]
        all_results += self.check_sensitive_paths()
        all_results += [""]
        all_results += self.check_sql_injection()
        all_results += [""]
        all_results += self.check_xss()
        return all_results

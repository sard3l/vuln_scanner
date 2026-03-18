"""
Модуль проверки SSL/TLS-сертификатов
=======================================
Анализирует:
  - Версию протокола TLS (1.0, 1.1, 1.2, 1.3)
  - Используемый шифр и длину ключа
  - Владельца и издателя сертификата
  - Срок действия и количество оставшихся дней
  - Список доменов в SAN (Subject Alternative Names)
  - Наличие ошибок верификации (самоподписанный, истёкший и т.д.)
"""

import datetime
import socket
import ssl

from colorama import Fore, Style


class SSLChecker:
    """Анализатор SSL/TLS-сертификатов"""

    def __init__(self, target: str, port: int = 443):
        # Очищаем URL от протокола и пути
        target = target.replace("https://", "").replace("http://", "")
        self.hostname = target.split("/")[0]
        self.port = port

    def _fetch_certificate(self) -> dict:
        """
        Подключаемся к серверу и получаем информацию о сертификате.
        Возвращает словарь с данными или {'error': '...'} при ошибке.
        """
        try:
            context = ssl.create_default_context()
            with socket.create_connection(
                (self.hostname, self.port), timeout=10
            ) as raw_sock:
                with context.wrap_socket(raw_sock, server_hostname=self.hostname) as tls_sock:
                    return {
                        "cert":    tls_sock.getpeercert(),
                        "cipher":  tls_sock.cipher(),     # (название, протокол, биты)
                        "version": tls_sock.version(),    # TLSv1.2, TLSv1.3 и т.д.
                        "verified": True,
                    }

        except ssl.SSLCertVerificationError as e:
            # Пытаемся получить сертификат без проверки, чтобы всё равно показать данные
            try:
                context_no_verify = ssl.create_default_context()
                context_no_verify.check_hostname = False
                context_no_verify.verify_mode = ssl.CERT_NONE
                with socket.create_connection((self.hostname, self.port), timeout=10) as raw_sock:
                    with context_no_verify.wrap_socket(
                        raw_sock, server_hostname=self.hostname
                    ) as tls_sock:
                        return {
                            "cert":     tls_sock.getpeercert(binary_form=False),
                            "cipher":   tls_sock.cipher(),
                            "version":  tls_sock.version(),
                            "verified": False,
                            "error_msg": str(e),
                        }
            except Exception:
                pass
            return {"error": f"Ошибка верификации сертификата: {e}"}

        except ConnectionRefusedError:
            return {"error": f"Порт {self.port} закрыт — HTTPS недоступен"}

        except socket.timeout:
            return {"error": f"Таймаут при подключении к {self.hostname}:{self.port}"}

        except Exception as e:
            return {"error": str(e)}

    def check(self) -> list:
        """
        Анализируем SSL/TLS и формируем отчёт.
        Возвращает список строк.
        """
        output = [f"  Хост: {self.hostname}:{self.port}", ""]

        data = self._fetch_certificate()

        # Обрабатываем ошибку получения сертификата
        if "error" in data and "cert" not in data:
            output.append(f"  {Fore.RED}[✗] {data['error']}{Style.RESET_ALL}")
            return output

        # Предупреждение о проблемах верификации
        if not data.get("verified", True):
            output.append(
                f"  {Fore.RED}[!] ОШИБКА ВЕРИФИКАЦИИ: {data.get('error_msg', 'Неизвестно')}{Style.RESET_ALL}"
            )
            output.append(
                f"  {Fore.RED}    Браузеры покажут пользователям предупреждение!{Style.RESET_ALL}"
            )
            output.append("")

        cert = data.get("cert", {})
        cipher = data.get("cipher", ("?", "?", 0))
        version = data.get("version", "?")

        # ── Версия TLS ─────────────────────────────────────────────────────────
        if version in ("TLSv1.2", "TLSv1.3"):
            ver_color = Fore.GREEN
            ver_note = ""
        elif version in ("TLSv1.1", "TLSv1"):
            ver_color = Fore.RED
            ver_note = "  ← УСТАРЕЛ, небезопасен (RFC 8996)"
        else:
            ver_color = Fore.YELLOW
            ver_note = ""

        output.append(f"  Протокол TLS: {ver_color}{version}{ver_note}{Style.RESET_ALL}")

        # ── Шифр ──────────────────────────────────────────────────────────────
        cipher_name, cipher_proto, cipher_bits = cipher
        cipher_bits = cipher_bits or 0
        bit_color = Fore.GREEN if cipher_bits >= 128 else Fore.RED
        output.append(
            f"  Шифр:        {cipher_name} "
            f"({bit_color}{cipher_bits} бит{Style.RESET_ALL})"
        )
        output.append("")

        if not cert:
            output.append(f"  {Fore.YELLOW}Данные сертификата недоступны{Style.RESET_ALL}")
            return output

        # ── Владелец и издатель ────────────────────────────────────────────────
        subject = dict(x[0] for x in cert.get("subject", []))
        issuer  = dict(x[0] for x in cert.get("issuer", []))

        output.append(f"  Домен (CN):   {subject.get('commonName', 'н/д')}")
        output.append(f"  Организация:  {subject.get('organizationName', 'н/д')}")
        output.append(f"  Выдан (CA):   {issuer.get('organizationName', 'н/д')}")
        output.append("")

        # ── Срок действия ─────────────────────────────────────────────────────
        not_after_str = cert.get("notAfter", "")
        not_before_str = cert.get("notBefore", "")

        try:
            fmt = "%b %d %H:%M:%S %Y %Z"
            not_after  = datetime.datetime.strptime(not_after_str,  fmt)
            not_before = datetime.datetime.strptime(not_before_str, fmt)
            now = datetime.datetime.utcnow()
            days_left = (not_after - now).days

            output.append(f"  Выдан:        {not_before.strftime('%d.%m.%Y')}")
            output.append(f"  Истекает:     {not_after.strftime('%d.%m.%Y')}")

            if days_left < 0:
                output.append(
                    f"  {Fore.RED}[!] СЕРТИФИКАТ ПРОСРОЧЕН "
                    f"({abs(days_left)} дней назад){Style.RESET_ALL}"
                )
            elif days_left <= 14:
                output.append(
                    f"  {Fore.RED}[!] КРИТИЧНО: истекает через {days_left} дней!{Style.RESET_ALL}"
                )
            elif days_left <= 30:
                output.append(
                    f"  {Fore.YELLOW}[!] Осталось {days_left} дней — пора обновить{Style.RESET_ALL}"
                )
            elif days_left <= 90:
                output.append(
                    f"  {Fore.YELLOW}[~] Осталось {days_left} дней{Style.RESET_ALL}"
                )
            else:
                output.append(
                    f"  {Fore.GREEN}[✓] Действителен ещё {days_left} дней{Style.RESET_ALL}"
                )

        except ValueError:
            output.append(f"  Срок действия: {not_before_str} → {not_after_str}")

        output.append("")

        # ── Subject Alternative Names (SAN) ───────────────────────────────────
        san_list = cert.get("subjectAltName", [])
        domains = [name for _, name in san_list]

        if domains:
            output.append(f"  Покрытые домены (SAN): {len(domains)}")
            for domain in sorted(domains)[:15]:
                output.append(f"    • {domain}")
            if len(domains) > 15:
                output.append(f"    ... и ещё {len(domains) - 15}")

        # ── Итоговая оценка ────────────────────────────────────────────────────
        output.append("")
        issues = []
        if not data.get("verified", True):
            issues.append("Ошибка верификации сертификата")
        if version in ("TLSv1", "TLSv1.1"):
            issues.append(f"Устаревший протокол {version}")
        if cipher_bits < 128:
            issues.append("Слабый шифр (< 128 бит)")

        if issues:
            output.append(f"  {Fore.RED}[!] Проблемы: {', '.join(issues)}{Style.RESET_ALL}")
        else:
            output.append(f"  {Fore.GREEN}[✓] SSL/TLS настроен корректно{Style.RESET_ALL}")

        return output

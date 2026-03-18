"""
Модуль сканирования TCP-портов
================================
Использует многопоточность (threading) для быстрого параллельного
сканирования диапазона портов.

Алгоритм:
  1. Заполняем очередь (Queue) номерами портов
  2. Запускаем N рабочих потоков
  3. Каждый поток берёт порт из очереди и пробует установить соединение
  4. Открытые порты сохраняются в список с блокировкой (Lock)
"""

import socket
import threading
from queue import Queue, Empty
from colorama import Fore, Style


# Словарь известных портов: номер → название сервиса
WELL_KNOWN_PORTS = {
    21:    "FTP",
    22:    "SSH",
    23:    "Telnet",
    25:    "SMTP",
    53:    "DNS",
    80:    "HTTP",
    110:   "POP3",
    111:   "RPC",
    135:   "MSRPC",
    139:   "NetBIOS-SSN",
    143:   "IMAP",
    443:   "HTTPS",
    445:   "SMB",
    465:   "SMTPS",
    587:   "SMTP-Submission",
    993:   "IMAPS",
    995:   "POP3S",
    1433:  "MSSQL",
    1521:  "Oracle",
    2049:  "NFS",
    3306:  "MySQL",
    3389:  "RDP",
    5432:  "PostgreSQL",
    5900:  "VNC",
    6379:  "Redis",
    8080:  "HTTP-Alt",
    8443:  "HTTPS-Alt",
    8888:  "HTTP-Dev",
    27017: "MongoDB",
}

# Порты с повышенным риском при открытом доступе из интернета
DANGEROUS_PORTS = {21, 23, 3389, 5900, 6379, 27017, 1433, 1521}


class PortScanner:
    """Многопоточный TCP-сканер портов"""

    def __init__(self, target: str, port_range: str = "1-1024",
                 threads: int = 100, timeout: float = 1.0):
        """
        Параметры:
            target     — IP-адрес или доменное имя / URL
            port_range — диапазон в формате "начало-конец" (например "1-1024")
            threads    — количество параллельных потоков
            timeout    — таймаут попытки соединения в секундах
        """
        self.timeout = timeout
        self.threads = threads
        self.open_ports = []          # Список открытых портов: (номер, сервис)
        self.lock = threading.Lock()  # Блокировка для безопасной записи из потоков
        self.queue = Queue()          # Очередь портов для обработки

        # Парсим диапазон портов
        self._parse_port_range(port_range)

        # Резолвим имя хоста в IP-адрес
        clean = self._clean_target(target)
        try:
            self.ip = socket.gethostbyname(clean)
        except socket.gaierror:
            self.ip = clean

    def _clean_target(self, target: str) -> str:
        """Убираем протокол (http://, https://) и путь из URL"""
        target = target.replace("https://", "").replace("http://", "")
        return target.split("/")[0]

    def _parse_port_range(self, port_range: str) -> None:
        """Разбираем строку диапазона портов"""
        try:
            if "-" in port_range:
                start, end = map(int, port_range.split("-", 1))
                self.start_port = max(1, start)
                self.end_port = min(65535, end)
            else:
                # Одиночный порт
                self.start_port = self.end_port = int(port_range)
        except ValueError:
            print(f"{Fore.YELLOW}[!] Неверный формат диапазона, используется 1-1024{Style.RESET_ALL}")
            self.start_port, self.end_port = 1, 1024

    def _check_port(self, port: int) -> bool:
        """
        Проверяем один порт методом TCP-connect.
        Возвращает True если порт открыт.
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.ip, port))
            sock.close()
            return result == 0
        except (socket.error, OSError):
            return False

    def _grab_banner(self, port: int) -> str:
        """
        Пытаемся получить баннер сервиса (его версию / приветствие).
        Работает для HTTP, FTP, SSH и других текстовых протоколов.
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            sock.connect((self.ip, port))

            # Для HTTP отправляем HEAD-запрос
            if port in (80, 8080, 8888):
                sock.send(b"HEAD / HTTP/1.0\r\nHost: " + self.ip.encode() + b"\r\n\r\n")
            else:
                # Для остальных просто ждём баннера
                pass

            banner = sock.recv(256).decode("utf-8", errors="ignore").strip()
            sock.close()
            # Возвращаем только первую строку
            return banner.split("\n")[0][:80] if banner else ""
        except Exception:
            return ""

    def _worker(self) -> None:
        """
        Рабочий поток.
        Берёт порты из очереди и проверяет их до тех пор, пока очередь не опустеет.
        """
        while True:
            try:
                port = self.queue.get_nowait()
            except Empty:
                break

            if self._check_port(port):
                service = WELL_KNOWN_PORTS.get(port, "unknown")
                with self.lock:
                    self.open_ports.append((port, service))
                    mark = f"{Fore.RED}[!]{Style.RESET_ALL}" if port in DANGEROUS_PORTS else f"{Fore.GREEN}[+]{Style.RESET_ALL}"
                    print(f"  {mark} {port}/tcp  ОТКРЫТ  — {service}")

            self.queue.task_done()

    def scan(self) -> list:
        """
        Запускаем полное сканирование.
        Возвращает список строк с результатами.
        """
        total_ports = self.end_port - self.start_port + 1
        print(f"  Хост: {self.ip}")
        print(f"  Диапазон: {self.start_port}–{self.end_port} ({total_ports} портов)")
        print(f"  Потоки: {self.threads}  |  Таймаут: {self.timeout}s\n")

        # Заполняем очередь
        for port in range(self.start_port, self.end_port + 1):
            self.queue.put(port)

        # Создаём и запускаем потоки
        thread_count = min(self.threads, total_ports)
        threads = []
        for _ in range(thread_count):
            t = threading.Thread(target=self._worker, daemon=True)
            t.start()
            threads.append(t)

        # Ждём завершения
        for t in threads:
            t.join()

        # Сортируем по номеру порта
        self.open_ports.sort(key=lambda x: x[0])

        # ── Формируем итоговый отчёт ───────────────────────────────────────────
        output = []

        if self.open_ports:
            output.append(f"Найдено открытых портов: {len(self.open_ports)}\n")

            for port, service in self.open_ports:
                line = f"  {port}/tcp  —  {service}"
                # Пробуем захватить баннер для распространённых портов
                if port in (21, 22, 23, 80, 8080, 8888):
                    banner = self._grab_banner(port)
                    if banner:
                        line += f"  [{banner}]"
                output.append(line)

            # Предупреждения о потенциально опасных портах
            risky = [(p, s) for p, s in self.open_ports if p in DANGEROUS_PORTS]
            if risky:
                output.append("")
                output.append(f"{Fore.RED}[!] Потенциально опасные открытые порты:{Style.RESET_ALL}")
                tips = {
                    21:    "FTP передаёт данные в открытом виде — рассмотрите SFTP",
                    23:    "Telnet небезопасен — используйте SSH",
                    3389:  "RDP открыт — ограничьте доступ по IP или используйте VPN",
                    5900:  "VNC открыт — убедитесь в надёжном пароле и ограничьте доступ",
                    6379:  "Redis без аутентификации — критическая уязвимость",
                    27017: "MongoDB без аутентификации — критическая уязвимость",
                    1433:  "MSSQL открыт — ограничьте доступ",
                    1521:  "Oracle DB открыт — ограничьте доступ",
                }
                for port, service in risky:
                    tip = tips.get(port, "Рекомендуется закрыть или ограничить доступ")
                    output.append(f"  {Fore.RED}▶ {port} ({service}): {tip}{Style.RESET_ALL}")
        else:
            output.append("Открытых портов в заданном диапазоне не найдено.")

        return output

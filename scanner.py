#!/usr/bin/env python3
"""
VulnScanner — Учебный сканер уязвимостей
=========================================
Автор:      [Ваше имя]
Версия:     1.0
Описание:   Инструмент для анализа веб-приложений и сетевых служб
            на наличие распространённых уязвимостей.

ВАЖНО: Используйте только на системах, для которых у вас есть
       явное разрешение владельца. Несанкционированное сканирование
       является незаконным.
"""

import argparse
import sys
from datetime import datetime

from modules.port_scanner import PortScanner
from modules.web_scanner import WebScanner
from modules.ssl_checker import SSLChecker
from colorama import Fore, Style, init

# Инициализация colorama для цветного вывода в терминале
init(autoreset=True)

BANNER = f"""
{Fore.RED}
 __   ___   _ _       ____
 \ \ / / | | | |_ __ / ___|  ___ __ _ _ __  _ __   ___ _ __
  \ V /| | | | | '_ \\___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
   | | | |_| | | | | |___) | (_| (_| | | | | | | |  __/ |
   |_|  \__,_|_|_| |_|____/ \___\__,_|_| |_|_| |_|\___|_|
                                                      v1.0
{Style.RESET_ALL}{Fore.YELLOW}  [ Учебный сканер уязвимостей | Только для разрешённых систем! ]{Style.RESET_ALL}
"""


def strip_ansi(text: str) -> str:
    """Удаляем ANSI-коды цвета из строки (для записи в файл)"""
    import re
    ansi_escape = re.compile(r'\x1b\[[0-9;]*m')
    return ansi_escape.sub('', text)


def save_results(filename: str, results: list, target: str) -> None:
    """Сохраняем результаты сканирования в текстовый файл"""
    with open(filename, "w", encoding="utf-8") as f:
        f.write("=" * 60 + "\n")
        f.write("VulnScanner — Отчёт о сканировании\n")
        f.write("=" * 60 + "\n")
        f.write(f"Цель:  {target}\n")
        f.write(f"Дата:  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("=" * 60 + "\n\n")

        for section_name, section_data in results:
            f.write(f"\n[ {section_name} ]\n")
            f.write("-" * 40 + "\n")
            for line in section_data:
                f.write(strip_ansi(line) + "\n")
            f.write("\n")

    print(f"{Fore.GREEN}[+] Результаты сохранены в файл: {filename}{Style.RESET_ALL}")


def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="VulnScanner — сканер уязвимостей для учебных целей",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Примеры:
  python scanner.py 192.168.1.1 --ports
  python scanner.py http://example.com --web --ssl
  python scanner.py 10.0.0.1 --all --port-range 1-65535
  python scanner.py http://testphp.vulnweb.com --all --output report.txt
        """
    )

    parser.add_argument(
        "target",
        help="Цель: IP-адрес или URL (например: 192.168.1.1 или http://example.com)"
    )
    parser.add_argument(
        "--ports", action="store_true",
        help="Сканировать открытые порты"
    )
    parser.add_argument(
        "--web", action="store_true",
        help="Анализировать веб-уязвимости (заголовки, XSS, SQLi, пути)"
    )
    parser.add_argument(
        "--ssl", action="store_true",
        help="Проверить SSL/TLS-сертификат"
    )
    parser.add_argument(
        "--all", action="store_true",
        help="Запустить все проверки"
    )
    parser.add_argument(
        "--port-range", default="1-1024", metavar="START-END",
        help="Диапазон портов для сканирования (по умолчанию: 1-1024)"
    )
    parser.add_argument(
        "--threads", type=int, default=100,
        help="Количество потоков для сканирования портов (по умолчанию: 100)"
    )
    parser.add_argument(
        "--timeout", type=float, default=1.0,
        help="Таймаут соединения в секундах (по умолчанию: 1.0)"
    )
    parser.add_argument(
        "--output", metavar="FILE",
        help="Сохранить результаты в текстовый файл"
    )

    args = parser.parse_args()

    # Если не выбрана ни одна опция — показываем подсказку
    if not (args.ports or args.web or args.ssl or args.all):
        print(f"{Fore.YELLOW}[!] Укажите хотя бы одну опцию: --ports, --web, --ssl или --all{Style.RESET_ALL}\n")
        parser.print_help()
        sys.exit(1)

    results = []
    start_time = datetime.now()

    # ── Сканирование портов ────────────────────────────────────────────────────
    if args.ports or args.all:
        print(f"\n{Fore.CYAN}{'─'*50}")
        print(f"  [*] СКАНИРОВАНИЕ ПОРТОВ")
        print(f"{'─'*50}{Style.RESET_ALL}")
        scanner = PortScanner(
            target=args.target,
            port_range=args.port_range,
            threads=args.threads,
            timeout=args.timeout
        )
        port_results = scanner.scan()
        results.append(("Сканирование портов", port_results))

    # ── Анализ веб-уязвимостей ─────────────────────────────────────────────────
    if args.web or args.all:
        print(f"\n{Fore.CYAN}{'─'*50}")
        print(f"  [*] АНАЛИЗ ВЕБ-УЯЗВИМОСТЕЙ")
        print(f"{'─'*50}{Style.RESET_ALL}")
        web_scanner = WebScanner(args.target)
        web_results = web_scanner.scan()
        results.append(("Веб-уязвимости", web_results))

    # ── Проверка SSL/TLS ───────────────────────────────────────────────────────
    if args.ssl or args.all:
        print(f"\n{Fore.CYAN}{'─'*50}")
        print(f"  [*] ПРОВЕРКА SSL/TLS-СЕРТИФИКАТА")
        print(f"{'─'*50}{Style.RESET_ALL}")
        ssl_checker = SSLChecker(args.target)
        ssl_results = ssl_checker.check()
        results.append(("SSL/TLS-сертификат", ssl_results))

    # ── Итоги ──────────────────────────────────────────────────────────────────
    elapsed = (datetime.now() - start_time).total_seconds()
    print(f"\n{Fore.GREEN}{'─'*50}")
    print(f"  [+] Сканирование завершено за {elapsed:.1f} сек.")
    print(f"{'─'*50}{Style.RESET_ALL}")

    # Сохранение в файл
    if args.output and results:
        save_results(args.output, results, args.target)


if __name__ == "__main__":
    main()

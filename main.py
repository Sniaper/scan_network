import requests
import csv
from ipaddress import ip_network
from concurrent.futures import ThreadPoolExecutor
from bs4 import BeautifulSoup

# Настройки
TIMEOUT = 5
THREADS = 50
CSV_FILE = 'ip_scan_results.csv'
USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'

# Шаблон для поиска формы авторизации
LOGIN_FORM_PATTERNS = [
    '<table width="100%">',
    '<script>T("Login")</script>Авторизация</td>',
    '<script>T("Enterprise IP Phone SIP-T23G")</script>Enterprise IP Phone SIP-T23G</td>',
    'id="idUsername"',
    'id="idPassword"'
]


def check_ip(ip):
    url = f"http://{ip}"
    try:
        # Проверяем доступность IP
        response = requests.get(url, timeout=TIMEOUT, headers={'User-Agent': USER_AGENT})
        if response.status_code == 200:
            # Проверяем наличие формы авторизации
            soup = BeautifulSoup(response.text, 'html.parser')
            html_text = str(soup)

            # Проверяем все паттерны
            all_patterns_found = all(pattern in html_text for pattern in LOGIN_FORM_PATTERNS)

            if all_patterns_found:
                return (ip, "телефон")
            else:
                return (ip, "")
    except (requests.RequestException, Exception):
        pass
    return None


def scan_network(network):
    results = []
    with ThreadPoolExecutor(max_workers=THREADS) as executor:
        futures = [executor.submit(check_ip, str(host)) for host in network.hosts()]
        for future in futures:
            result = future.result()
            if result:
                results.append(result)
    return results


def main():
    # Создаем диапазоны IP-адресов
    network1 = ip_network('172.21.0.0/24')
    network2 = ip_network('172.21.1.0/24')

    # Сканируем оба диапазона
    results = scan_network(network1) + scan_network(network2)

    # Записываем результаты в CSV
    with open(CSV_FILE, 'w', newline='', encoding='utf-8') as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(['IP Address', 'Device Type'])
        for ip, device_type in results:
            writer.writerow([ip, device_type])

    print(f"Сканирование завершено. Результаты сохранены в {CSV_FILE}")


if __name__ == "__main__":
    main()
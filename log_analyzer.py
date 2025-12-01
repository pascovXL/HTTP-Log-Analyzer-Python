"""
Потоковый анализатор логов HTTP-сервера
Поддерживает многопоточную обработку, конфигурацию через JSON/YAML и различные аналитические задачи
"""

import re  # Для работы с регулярными выражениями (парсинг логов)
import json  # Для работы с JSON конфигами и выводом результатов
import yaml  # Для работы с YAML конфигами
import argparse  # Для обработки аргументов командной строки
import os  # Для работы с файловой системой (проверка файлов)
import sys  # Для системных операций (выход с ошибкой)
import logging  # Для логирования работы программы
import threading  # Для многопоточной обработки
import queue  # Для потокобезопасной очереди задач
from collections import Counter, defaultdict  # Для эффективного подсчета
from datetime import datetime  # Для работы с датой и временем

# Настройка логирования
# Уровень INFO: вывод информационных сообщений, предупреждений и ошибок

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',  # Формат: время, уровень, сообщение
    datefmt='%Y-%m-%d %H:%M:%S'  # Формат времени в логах
)


class ConfigError(Exception):
    """
    Кастомное исключение для ошибок конфигурации
    """
    pass


class LogParser:
    """
    Парсер строк лога на основе регулярных выражений
    """

    def __init__(self, pattern, fields):
        """
        Инициализация парсера
        
        pattern (str): Регулярное выражение для парсинга строк лога
        fields (list): Список имен полей, соответствующих группам в регулярном выражении
        
        ConfigError: Если регулярное выражение некорректно
        """
        try:

            # Компилируем регулярное выражение для повышения производительности

            self.regex = re.compile(pattern)

            # Сохраняем список полей (например: ['ip', 'time', 'method', ...])

            self.fields = fields

        except re.error as e:

            # Ошибка компиляции регулярного выражения

            raise ConfigError(f"Некорректное регулярное выражение: {e}")

    def parse_line(self, line):
        """
        Парсинг одной строки лога
        
        line (str): Строка лога для парсинга
        
        dict: Словарь с извлеченными полями
        
        ValueError: Если строка не соответствует формату
        """
        # Пытаемся применить регулярное выражение к строке

        m = self.regex.match(line)
        if not m:
            # Если совпадений нет - строка не соответствует формату

            raise ValueError("Строка не соответствует формату лога")

        # Создаем словарь: имя поля -> соответствующая группа из регулярного выражения
        # m.group(i+1) потому что group(0) - это вся совпавшая строка

        return {f: m.group(i + 1) for i, f in enumerate(self.fields)}


class Analyzer:
    """
    Основной класс для анализа логов
    """

    def __init__(self, config, args):
        """
        Инициализация анализатора
        
        config (dict): Конфигурация из файла
        args (argparse.Namespace): Аргументы командной строки
        """
        # Блокировка для потокобезопасного доступа к результатам

        self.lock = threading.Lock()

        # Загружаем парсеры для всех форматов из конфига

        self.parsers = self._load_parsers(config.get('formats', {}))

        # Сохраняем аргументы командной строки

        self.args = args

        # Словарь для хранения результатов анализа

        self.results = {}

        # Инициализация структур данных для каждой задачи, если она включена
        # Counter - оптимизированный словарь для подсчета частоты элементов

        if args.topip:
            self.results['top_ips'] = Counter()  # Для подсчета IP-адресов

        if args.topurl:
            self.results['top_urls'] = Counter()  # Для подсчета URL

        if args.status_dist:
            self.results['status_distribution'] = Counter()  # Для распределения статусов

        if args.method_dist:
            self.results['method_distribution'] = Counter()  # Для распределения методов

        if args.size_stats:
            # Для статистики по размеру ответов

            self.results['size_stats'] = {'sum': 0, 'count': 0, 'min': None, 'max': None}

        if args.topua:
            self.results['top_user_agents'] = Counter()  # Для подсчета User-Agent

        if args.time_stats:
            # defaultdict автоматически создает ключи с значением 0

            self.results['time_stats'] = defaultdict(int)  # Для статистики по времени

        if args.search_ip or args.search_url:
            self.results['search'] = []  # Для результатов поиска

    def _load_parsers(self, formats):
        """
        Загрузка парсеров из конфигурации
        
        formats (dict): Словарь с конфигурацией форматов
        
        parsers (dict): Словарь {имя_формата: LogParser}
        
        ConfigError: Если конфигурация некорректна
        """
        if not formats:
            raise ConfigError("В конфигурации не указаны форматы логов")

        parsers = {}

        for name, fmt in formats.items():

            # Проверяем обязательные поля в конфиге формата

            if 'pattern' not in fmt or 'fields' not in fmt:
                raise ConfigError(f"Формат '{name}' не содержит pattern или fields")

            # Создаем парсер для этого формата

            parsers[name] = LogParser(fmt['pattern'], fmt['fields'])

        return parsers

    def analyze_chunk(self, lines, fmt_name):
        """
        Обработка одного чанка строк лога
        
        lines (list): Список строк лога для обработки
        fmt_name (str): Имя формата лога
        """
        # Получаем парсер для указанного формата

        parser = self.parsers[fmt_name]

        # Локальный список для результатов поиска (чтобы реже блокировать)

        local_search = []

        # Обрабатываем каждую строку в чанке

        for line in lines:
            try:

                # Парсим строку лога

                rec = parser.parse_line(line)

            except ValueError:

                # Строка не соответствует формату - пропускаем с предупреждением

                logging.warning("Пропуск неразбираемой строки")
                continue

            except Exception as e:

                # Любая другая ошибка при парсинге

                logging.error(f"Ошибка парсинга: {e}")
                continue

            # Обновляем результаты анализа для этой записи

            self._update(rec, local_search)

        # Добавляем результаты поиска в общий список (если есть)

        if local_search:
            with self.lock:

                # Создаем множество JSON-строк для быстрой проверки дубликатов

                existing = {json.dumps(r, sort_keys=True) for r in self.results['search']}

                for r in local_search:
                    key = json.dumps(r, sort_keys=True)

                    if key not in existing:
                        self.results['search'].append(r)

    def _update(self, rec, local_search):
        """
        Обновление результатов анализа для одной записи лога
        
        rec (dict): Распарсенная запись лога
        local_search (list): Список для накопления результатов поиска
        """
        # Используем блокировку, так как метод вызывается из нескольких потоков

        with self.lock:

            # 1. Топ IP-адресов

            if self.args.topip:
                self.results['top_ips'][rec['ip']] += 1

            # 2. Топ URL

            if self.args.topurl:
                self.results['top_urls'][rec['url']] += 1

            # 3. Распределение HTTP-статусов

            if self.args.status_dist:
                self.results['status_distribution'][rec['status']] += 1

            # 4. Распределение HTTP-методов

            if self.args.method_dist:
                self.results['method_distribution'][rec['method']] += 1

            # 5. Статистика по размеру ответа

            if self.args.size_stats:

                try:

                    # Преобразуем размер в число (если это число, иначе 0)

                    sz_str = rec.get('size', '0')
                    sz = int(sz_str) if sz_str.isdigit() else 0

                except (ValueError, AttributeError):
                    sz = 0

                s = self.results['size_stats']
                s['sum'] += sz  # Сумма всех размеров
                s['count'] += 1  # Количество записей

                # Минимальный размер

                if s['min'] is None or sz < s['min']:
                    s['min'] = sz

                # Максимальный размер

                if s['max'] is None or sz > s['max']:
                    s['max'] = sz

            # 6. Топ User-Agent

            if self.args.topua:
                ua = rec.get('user_agent', '')
                self.results['top_user_agents'][ua] += 1

            # 7. Статистика по времени

            if self.args.time_stats:
                try:
                    # Парсим строку времени в datetime объект

                    dt = datetime.strptime(rec['time'], self.args.time_format)

                    # Формируем ключ в зависимости от интервала

                    if self.args.interval == 'hour':
                        key = dt.strftime('%Y-%m-%d %H:00')  # Группировка по часу

                    elif self.args.interval == 'day':
                        key = dt.strftime('%Y-%m-%d')  # Группировка по дню

                    else:
                        key = dt.strftime(self.args.time_format)  # Исходный формат

                    self.results['time_stats'][key] += 1

                except (ValueError, KeyError):
                    logging.warning(f"Некорректное время в записи: {rec.get('time')}")

            # 8. Поиск по IP-адресу

            if self.args.search_ip and rec.get('ip') == self.args.search_ip:
                local_search.append(rec)

            # 9. Поиск по URL

            if self.args.search_url and rec.get('url') == self.args.search_url:
                local_search.append(rec)

    def analyze(self, logfile, fmt_name):
        """
        Основной метод анализа лог-файла
        
        logfile (str): Путь к лог-файлу
        fmt_name (str): Имя формата лога
        
        SystemExit: При критических ошибках
        """
        # Проверяем, что запрошенный формат существует

        if fmt_name not in self.parsers:
            logging.error(f"Неизвестный формат: {fmt_name}")
            sys.exit(1)

        # Проверяем существование лог-файла

        if not os.path.isfile(logfile):
            logging.error(f"Лог-файл не найден: {logfile}")
            sys.exit(1)

        # Создаем очередь для передачи чанков между потоками
        # maxsize ограничивает количество чанков в очереди

        q = queue.Queue(maxsize=self.args.workers)

        def worker():
            """
            Функция рабочего потока
            """
            while True:

                # Получаем чанк из очереди

                chunk = q.get()

                # None - сигнал завершения работы

                if chunk is None:
                    break

                # Обрабатываем чанк

                self.analyze_chunk(chunk, fmt_name)

                # Помечаем задачу как выполненную
                q.task_done()

        # Создаем и запускаем рабочие потоки

        threads = []
        for _ in range(self.args.workers):
            t = threading.Thread(target=worker)
            t.start()
            threads.append(t)

        # Открываем лог-файл для чтения

        with open(logfile, 'r', encoding='utf-8', errors='ignore') as f:
            buf = []  # Буфер для накопления строк чанка

            # Читаем файл построчно

            for line in f:
                buf.append(line)

                # Когда накопили достаточно строк - отправляем чанк в очередь

                if len(buf) >= self.args.chunk_size:
                    q.put(buf)
                    buf = []  # Начинаем новый чанк

            # Отправляем последний неполный чанк (если есть)

            if buf:
                q.put(buf)

        # Отправляем сигналы завершения всем потокам

        for _ in threads:
            q.put(None)

        # Ожидаем завершения всех потоков

        for t in threads:
            t.join()

        # Постобработка и форматирование результатов

        out = {}

        # 1. Топ IP-адресов (преобразуем Counter в список кортежей)

        if self.args.topip:
            out['top_ips'] = self.results['top_ips'].most_common(self.args.topip)

        # 2. Топ URL

        if self.args.topurl:
            out['top_urls'] = self.results['top_urls'].most_common(self.args.topurl)

        # 3. Распределение статусов (преобразуем Counter в обычный dict)

        if self.args.status_dist:
            out['status_distribution'] = dict(self.results['status_distribution'])

        # 4. Распределение методов

        if self.args.method_dist:
            out['method_distribution'] = dict(self.results['method_distribution'])

        # 5. Статистика по размеру

        if self.args.size_stats:
            s = self.results['size_stats']

            # Вычисляем среднее значение (защита от деления на ноль)

            avg = s['sum'] / s['count'] if s['count'] else 0

            out['size_stats'] = {
                'sum': s['sum'],  # Суммарный размер
                'count': s['count'],  # Количество записей
                'min': s['min'],  # Минимальный размер
                'max': s['max'],  # Максимальный размер
                'avg': avg  # Средний размер
            }

        # 6. Топ User-Agent

        if self.args.topua:
            out['top_user_agents'] = self.results['top_user_agents'].most_common(self.args.topua)

        # 7. Статистика по времени (с фильтрацией по диапазону)

        if self.args.time_stats:
            ts = {
                k: v for k, v in self.results['time_stats'].items()
                if (not self.args.start_time or k >= self.args.start_time)  # Начало диапазона
                   and (not self.args.end_time or k <= self.args.end_time)  # Конец диапазона
            }
            out['time_stats'] = ts

        # 8. Результаты поиска

        if self.args.search_ip or self.args.search_url:
            out['search'] = self.results['search']

        # Выводим результаты в формате JSON

        print(json.dumps(out, ensure_ascii=False, indent=2))


def load_config(path):
    """
    Загрузка конфигурации из JSON или YAML файла
    
    path (str): Путь к конфигурационному файлу
    
    dict: Загруженная конфигурация
    """
    # Определяем формат по расширению файла

    ext = os.path.splitext(path)[1].lower()

    with open(path, 'r', encoding='utf-8') as f:
        if ext == '.json':
            return json.load(f)  # Загрузка JSON

        else:
            return yaml.safe_load(f)  # Загрузка YAML (safe_load для безопасности)


if __name__ == '__main__':

    # Создаем парсер аргументов командной строки

    parser = argparse.ArgumentParser(description='Анализатор логов HTTP-сервера')

    # Обязательные аргументы

    parser.add_argument('-c', '--config', required=True, help='Путь к конфигурационному файлу (JSON/YAML)')

    parser.add_argument('-f', '--format', required=True, help='Имя формата лога (например: combined)')

    parser.add_argument('-l', '--log', required=True, help='Путь к лог-файлу для анализа')

    # Аргументы производительности

    parser.add_argument('--workers', type=int, default=4,
                        help='Количество рабочих потоков (по умолчанию: 4)')

    parser.add_argument('--chunk-size', type=int, default=1000,
                        help='Размер чанка (строк за одну операцию) (по умолчанию: 1000)')

    # Аргументы аналитических задач

    parser.add_argument('--topip', type=int, default=0,
                        help='Вывести топ N IP-адресов (0 - отключить)')

    parser.add_argument('--topurl', type=int, default=0,
                        help='Вывести топ N URL (0 - отключить)')

    parser.add_argument('--topua', type=int, default=0,
                        help='Вывести топ N User-Agent (0 - отключить)')

    parser.add_argument('--status-dist', action='store_true',
                        help='Включить распределение HTTP-статусов')

    parser.add_argument('--method-dist', action='store_true',
                        help='Включить распределение HTTP-методов')

    parser.add_argument('--size-stats', action='store_true',
                        help='Включить статистику по размеру ответов')

    parser.add_argument('--time-stats', action='store_true',
                        help='Включить статистику по времени')

    # Аргументы для настройки анализа времени

    parser.add_argument('--interval', choices=['hour', 'day', 'raw'], default='hour',
                        help='Интервал группировки времени (час/день/исходный)')

    parser.add_argument('--time-format', default='%d/%b/%Y:%H:%M:%S %z',
                        help='Формат времени в логе (по умолчанию CLF)')

    parser.add_argument('--start-time',
                        help='Начало временного диапазона для фильтрации (включительно)')

    parser.add_argument('--end-time',
                        help='Конец временного диапазона для фильтрации (включительно)')

    # Аргументы поиска

    parser.add_argument('--search-ip',
                        help='Найти все записи с указанным IP-адресом')

    parser.add_argument('--search-url',
                        help='Найти все записи с указанным URL')

    # Парсим аргументы

    args = parser.parse_args()

    # Проверяем существование конфигурационного файла

    if not os.path.isfile(args.config):
        logging.error(f"Конфигурационный файл не найден: {args.config}")
        sys.exit(1)

    try:

        # Загружаем конфигурацию

        config = load_config(args.config)
    except Exception as e:
        logging.error(f"Ошибка загрузки конфигурации: {e}")
        sys.exit(1)

    # Проверяем, заданы ли какие-либо задачи через аргументы командной строки

    cli_flags = any([
        args.topip, args.topurl, args.topua, args.status_dist,
        args.method_dist, args.size_stats, args.time_stats,
        args.search_ip, args.search_url
    ])

    # Если задачи не заданы через CLI - загружаем из конфига

    if not cli_flags:
        logging.info("Задачи не заданы через CLI, загружаем из конфига...")

        for task in config.get('tasks', []):
            n = task.get('n', 10)  # Значение по умолчанию для N

            # Маппим задачи из конфига на аргументы CLI
            if task.get('name') == 'top_ips':
                args.topip = n

            elif task.get('name') == 'top_urls':
                args.topurl = n

            elif task.get('name') == 'top_user_agents':
                args.topua = n

            elif task.get('name') == 'status_distribution':
                args.status_dist = True

            elif task.get('name') == 'method_distribution':
                args.method_dist = True

            elif task.get('name') == 'size_stats':
                args.size_stats = True

            elif task.get('name') == 'time_stats':
                args.time_stats = True
                args.interval = task.get('interval', args.interval)
                args.time_format = task.get('time_format', args.time_format)

            elif task.get('name') == 'search':
                if task.get('field') == 'ip':
                    args.search_ip = task.get('value')

                elif task.get('field') == 'url':
                    args.search_url = task.get('value')

    try:

        # Создаем анализатор и запускаем анализ

        analyzer = Analyzer(config, args)
        analyzer.analyze(args.log, args.format)

    except ConfigError as e:
        logging.error(f"Ошибка конфигурации: {e}")
        sys.exit(1)

    except Exception as e:
        logging.error(f"Неожиданная ошибка: {e}")
        sys.exit(1)

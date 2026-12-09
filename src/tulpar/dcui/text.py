# SPDX-License-Identifier: BUSL-1.1
"""The words of the screen of a node (docs/STAGE15.md §3, STAGE18.md §2.2): the site's language (``site.language`` of
the seed: Russian, Kazakh or English) when the console has a font with Cyrillic, English otherwise (a text console
without such a font shows Cyrillic as blanks)."""
from __future__ import annotations

from .facts import Facts

# the screen's own catalogue: its words are not the console's (tools/i18n leaves them to this file)
__i18n_data__ = ("M",)

M = {
    "ru": {
        "cpu": "Процессор: {cpu}",
        "cores": "ядер: {cores}, потоков: {threads}",
        "virt_on": "виртуализация {v}",
        "memory": "Память: {mem}",
        "gib": "{n} ГиБ",
        "node_cluster": "Узел {name} — кластер {cluster}: узлов {nodes}, в сети {online}, {quorum}",
        "quorum_yes": "кворум есть",
        "quorum_no": "НЕТ КВОРУМА",
        "node_alone": "Узел {name} — не в кластере",
        "console_here": "Консоль Tulpar (управление платформой) — на этом узле:",
        "console_there": "Консоль Tulpar (управление платформой):",
        "console_none": "Консоль Tulpar: этот узел ещё не введён в кластер Tulpar.",
        "service_console": "сервисная консоль (копии, диагностика)",
        "node_address": "Адрес узла (сеть управления):",
        "no_ip": "У узла нет адреса IPv4 — настройте сеть управления (F2).",
        "via": "{iface}, шлюз {gw}",
        "fingerprints": "Отпечатки — сверьте их, когда добавляете узел в консоли:",
        "state_ok": "Состояние: в порядке",
        "state_bad": "Требует внимания:",
        "guests": "Работают: ВМ {vms}, контейнеров {cts}",
        "footer_main": "<F2> Настроить систему, журналы     <F12> Выключить, перезагрузить",
        "footer_menu": "<Вверх/Вниз> выбор   <Enter> открыть   <Esc> назад",
        "footer_form": "<Tab/Вниз> следующее поле   <Enter> применить   <Esc> отмена",
        "footer_pager": "<Вверх/Вниз/PgUp/PgDn> листать   <Esc> назад",
        "footer_any": "<Enter> продолжить",
        "footer_wait": "Подождите…",
        "auth_title": "Пароль root",
        "auth_prompt": "Введите пароль root этого узла:",
        "auth_bad": "Неверный пароль.",
        "auth_locked": "Три неверных пароля подряд: подождите {s} с.",
        "custom_title": "Настройка системы",
        "power_title": "Выключить или перезагрузить",
        "m_password": "Пароль root",
        "m_password_d": "Сменить пароль root этого узла (вход в консоль, на этот экран и по SSH).",
        "m_network": "Сеть управления",
        "m_network_d": "Адрес и маска, шлюз, DNS, имя узла. Только для узла вне кластера.",
        "m_netrestart": "Перезапустить сеть управления",
        "m_netrestart_d": "Применить /etc/network/interfaces заново (ifreload -a).",
        "m_nettest": "Проверить сеть управления",
        "m_nettest_d": "Доступны ли шлюз, серверы DNS и консоль Tulpar.",
        "m_services": "Перезапустить службы управления",
        "m_services_d": "api, stats, spice и консоль Tulpar, если она здесь; пустые или отсутствующие "
                        "ключи и сертификаты узла вне кластера создаются заново. Виртуальные машины "
                        "не затрагиваются.",
        "m_logs": "Журналы",
        "m_logs_d": "Предупреждения и ошибки с последней загрузки.",
        "m_shell": "Командная строка",
        "m_shell_d": "Оболочка root на этом экране. Выход — exit.",
        "m_reboot": "Перезагрузить",
        "m_reboot_d": "Перезагрузить сервер.",
        "m_poweroff": "Выключить",
        "m_poweroff_d": "Выключить сервер.",
        "pw_new": "Новый пароль:",
        "pw_again": "Ещё раз:",
        "pw_short": "Пароль короче 8 символов.",
        "pw_simple": "Пароль слишком простой.",
        "pw_differ": "Пароли не совпадают.",
        "pw_chars": "В пароле не может быть «:» и перевода строки.",
        "pw_done": "Пароль root изменён.",
        "f_cidr": "Адрес и маска",
        "f_gateway": "Шлюз",
        "f_dns": "DNS (через пробел)",
        "f_fqdn": "Полное имя узла",
        "addr_bad": "Адрес и маска: например 10.10.0.14/24.",
        "addr_net": "Это адрес сети или широковещательный адрес.",
        "addr_special": "Этот адрес нельзя дать узлу.",
        "gw_bad": "Шлюз — адрес в подсети узла, не равный адресу узла.",
        "dns_bad": "DNS — от одного до трёх адресов IPv4.",
        "fqdn_bad": "Имя: латинские буквы, цифры, дефис, с доменом (evi04.dc1.local).",
        "rename_guests": "На узле есть ВМ или контейнеры: имя такого узла не меняется.",
        "in_cluster": "Узел в кластере {arg}: его адрес меняется только через консоль Tulpar (узел выводят из "
                      "кластера, меняют адрес и вводят снова). Здесь изменить нельзя.",
        "layout": "Сеть управления этого узла настроена не мостом vmbr0 со статическим адресом — измените её в "
                  "консоли или в /etc/network/interfaces.",
        "failed": "Не удалось: {arg}",
        "net_confirm": "Применить? Связь с узлом по прежнему адресу прервётся.",
        "net_done": "Сеть управления изменена. Новый адрес: {cidr}.",
        "netrestart_done": "Сеть управления перезапущена.",
        "netrestart_bad": "Перезапуск сети не удался — см. журналы.",
        "test_title": "Проверка сети управления",
        "test_gateway": "Шлюз",
        "test_dns": "Сервер DNS",
        "test_console": "Консоль Tulpar",
        "test_ok": "доступен",
        "test_bad": "НЕ ДОСТУПЕН",
        "services_done": "Службы перезапущены: {list}.",
        "services_not_restarted": "Службы не перезапущены.",
        "console_restart": "Перезапуск консоли запущен — она откроется снова через минуту.",
        "console_restart_failed": "Перезапуск консоли не запущен — подробности в журналах (F2).",
        "keys_healed": "Ключи и сертификаты узла были пусты или отсутствовали — созданы заново: {list}.",
        "keys_failed": "Ключи и сертификаты узла не созданы заново: {why}.",
        "keys_busy": "EVI сейчас создаёт ключи узла — службы не перезапущены (перезапуск прервал бы создание "
                     "ключа). Повторите через несколько минут.",
        "keys_busy_lock": "Ключи узла сейчас проверяет первая загрузка или развёртывание — службы не перезапущены. "
                          "Повторите через несколько минут.",
        "keys_no_pmxcfs": "Файловая система конфигурации EVI (cluster-fs) не работает: ключи узла не проверены, "
                          "служба API EVI без неё не заработает. Перезагрузите узел; если не поможет — журналы "
                          "(cluster-fs).",
        "services_running": "Проверка ключей и сертификатов узла и перезапуск служб управления… Это может занять до "
                            "минуты.",
        "logs_empty": "Предупреждений и ошибок с последней загрузки нет.",
        "yes_no": "<Enter> да   <Esc> нет",
        "power_guests": "На узле работают ВМ ({vms}) и контейнеры ({cts}). Они будут остановлены, если их не "
                        "перенесёт HA. Чтобы продолжить, введите имя узла ({name}):",
        "power_confirm": "{what} сервер {name}?",
        "power_wrong": "Имя не совпало — ничего не сделано.",
        "rebooting": "Сервер перезагружается…",
        "powering_off": "Сервер выключается…",
        "p_services_down": "службы EVI не работают: {arg}",
        "p_units_failed": "не запустились: {arg}",
        "p_root_full": "корневая файловая система заполнена на {arg} %",
        "p_time": "время не синхронизировано (NTP)",
        "p_no_virt": "виртуализация процессора выключена в BIOS (VT-x / AMD-V)",
        "p_no_quorum": "нет кворума в кластере {arg}",
        "p_no_address": "у узла нет адреса IPv4",
    },
    "kk": {
        "cpu": "Процессор: {cpu}",
        "cores": "ядролар: {cores}, ағындар: {threads}",
        "virt_on": "виртуализация {v}",
        "memory": "Жад: {mem}",
        "gib": "{n} ГиБ",
        "node_cluster": "{name} түйіні — {cluster} кластері: түйіндер {nodes}, желіде {online}, {quorum}",
        "quorum_yes": "кворум бар",
        "quorum_no": "КВОРУМ ЖОҚ",
        "node_alone": "{name} түйіні — кластерде емес",
        "console_here": "Tulpar консолі (платформаны басқару) — осы түйінде:",
        "console_there": "Tulpar консолі (платформаны басқару):",
        "console_none": "Tulpar консолі: бұл түйін Tulpar кластеріне әлі енгізілмеген.",
        "service_console": "сервистік консоль (көшірмелер, диагностика)",
        "node_address": "Түйін мекенжайы (басқару желісі):",
        "no_ip": "Түйінде IPv4 мекенжайы жоқ — басқару желісін баптаңыз (F2).",
        "via": "{iface}, шлюз {gw}",
        "fingerprints": "Іздер — түйінді консольге қосқанда оларды салыстырыңыз:",
        "state_ok": "Күйі: қалыпты",
        "state_bad": "Назар аударуды қажет етеді:",
        "guests": "Жұмыс істейді: ВМ {vms}, контейнерлер {cts}",
        "footer_main": "<F2> Жүйені баптау, журналдар     <F12> Сөндіру, қайта жүктеу",
        "footer_menu": "<Жоғары/Төмен> таңдау   <Enter> ашу   <Esc> артқа",
        "footer_form": "<Tab/Төмен> келесі өріс   <Enter> қолдану   <Esc> болдырмау",
        "footer_pager": "<Жоғары/Төмен/PgUp/PgDn> парақтау   <Esc> артқа",
        "footer_any": "<Enter> жалғастыру",
        "footer_wait": "Күте тұрыңыз…",
        "auth_title": "root құпиясөзі",
        "auth_prompt": "Осы түйіннің root құпиясөзін енгізіңіз:",
        "auth_bad": "Құпиясөз қате.",
        "auth_locked": "Қатарынан үш қате құпиясөз: {s} с күтіңіз.",
        "custom_title": "Жүйені баптау",
        "power_title": "Сөндіру немесе қайта жүктеу",
        "m_password": "root құпиясөзі",
        "m_password_d": "Осы түйіннің root құпиясөзін өзгерту (консольге, осы экранға және SSH арқылы кіру).",
        "m_network": "Басқару желісі",
        "m_network_d": "Мекенжай мен маска, шлюз, DNS, түйін атауы. Тек кластерден тыс түйін үшін.",
        "m_netrestart": "Басқару желісін қайта іске қосу",
        "m_netrestart_d": "/etc/network/interfaces файлын қайта қолдану (ifreload -a).",
        "m_nettest": "Басқару желісін тексеру",
        "m_nettest_d": "Шлюз, DNS серверлері және Tulpar консолі қолжетімді ме.",
        "m_services": "Басқару қызметтерін қайта іске қосу",
        "m_services_d": "api, stats, spice және Tulpar консолі (егер ол осында болса); кластерден тыс "
                        "түйіннің бос немесе жоқ кілттері мен сертификаттары қайта жасалады. Виртуалды "
                        "машиналарға әсер етпейді.",
        "m_logs": "Журналдар",
        "m_logs_d": "Соңғы жүктелуден бергі ескертулер мен қателер.",
        "m_shell": "Пәрмен жолы",
        "m_shell_d": "Осы экрандағы root қабықшасы. Шығу — exit.",
        "m_reboot": "Қайта жүктеу",
        "m_reboot_d": "Серверді қайта жүктеу.",
        "m_poweroff": "Сөндіру",
        "m_poweroff_d": "Серверді сөндіру.",
        "pw_new": "Жаңа құпиясөз:",
        "pw_again": "Тағы бір рет:",
        "pw_short": "Құпиясөз 8 таңбадан қысқа.",
        "pw_simple": "Құпиясөз тым қарапайым.",
        "pw_differ": "Құпиясөздер сәйкес келмейді.",
        "pw_chars": "Құпиясөзде «:» және жол ауыстыру болмауы керек.",
        "pw_done": "root құпиясөзі өзгертілді.",
        "f_cidr": "Мекенжай мен маска",
        "f_gateway": "Шлюз",
        "f_dns": "DNS (бос орын арқылы)",
        "f_fqdn": "Түйіннің толық атауы",
        "addr_bad": "Мекенжай мен маска: мысалы, 10.10.0.14/24.",
        "addr_net": "Бұл желі мекенжайы немесе кеңтаратымдық мекенжай.",
        "addr_special": "Бұл мекенжайды түйінге беруге болмайды.",
        "gw_bad": "Шлюз — түйін ішкі желісіндегі, түйін мекенжайына тең емес мекенжай.",
        "dns_bad": "DNS — бірден үшке дейін IPv4 мекенжайы.",
        "fqdn_bad": "Атау: латын әріптері, сандар, дефис, доменімен (evi04.dc1.local).",
        "rename_guests": "Түйінде ВМ немесе контейнерлер бар: мұндай түйіннің атауы өзгертілмейді.",
        "in_cluster": "Түйін {arg} кластерінде: оның мекенжайы тек Tulpar консолі арқылы өзгертіледі (түйінді "
                      "кластерден шығарып, мекенжайын өзгертіп, қайта енгізеді). Мұнда өзгертуге болмайды.",
        "layout": "Осы түйіннің басқару желісі статикалық мекенжайы бар vmbr0 көпірімен бапталмаған — оны консольде "
                  "немесе /etc/network/interfaces файлында өзгертіңіз.",
        "failed": "Сәтсіз: {arg}",
        "net_confirm": "Қолдану керек пе? Түйінмен бұрынғы мекенжай бойынша байланыс үзіледі.",
        "net_done": "Басқару желісі өзгертілді. Жаңа мекенжай: {cidr}.",
        "netrestart_done": "Басқару желісі қайта іске қосылды.",
        "netrestart_bad": "Желіні қайта іске қосу сәтсіз — журналдарды қараңыз.",
        "test_title": "Басқару желісін тексеру",
        "test_gateway": "Шлюз",
        "test_dns": "DNS сервері",
        "test_console": "Tulpar консолі",
        "test_ok": "қолжетімді",
        "test_bad": "ҚОЛЖЕТІМСІЗ",
        "services_done": "Қызметтер қайта іске қосылды: {list}.",
        "services_not_restarted": "Қызметтер қайта іске қосылмады.",
        "console_restart": "Консольді қайта іске қосу басталды — ол бір минуттан кейін қайта ашылады.",
        "console_restart_failed": "Консольді қайта іске қосу басталмады — толығырақ журналдарда (F2).",
        "keys_healed": "Түйіннің кілттері мен сертификаттары бос немесе жоқ болды — қайта жасалды: {list}.",
        "keys_failed": "Түйіннің кілттері мен сертификаттары қайта жасалмады: {why}.",
        "keys_busy": "EVI қазір түйін кілттерін жасауда — қызметтер қайта іске қосылмады (қайта іске қосу кілтті "
                     "жасауды үзер еді). Бірнеше минуттан кейін қайталаңыз.",
        "keys_busy_lock": "Түйін кілттерін қазір алғашқы жүктелу немесе өрістету тексеруде — қызметтер қайта іске "
                          "қосылмады. Бірнеше минуттан кейін қайталаңыз.",
        "keys_no_pmxcfs": "EVI конфигурация файлдық жүйесі (cluster-fs) жұмыс істемейді: түйін кілттері "
                          "тексерілмеді, EVI API қызметі онсыз жұмыс істемейді. Түйінді қайта жүктеңіз; "
                          "көмектеспесе — журналдар (cluster-fs).",
        "services_running": "Түйін кілттері мен сертификаттарын тексеру және басқару қызметтерін қайта іске қосу… "
                            "Бұл бір минутқа дейін созылуы мүмкін.",
        "logs_empty": "Соңғы жүктелуден бері ескертулер мен қателер жоқ.",
        "yes_no": "<Enter> иә   <Esc> жоқ",
        "power_guests": "Түйінде ВМ ({vms}) және контейнерлер ({cts}) жұмыс істейді. HA оларды тасымалдамаса, "
                        "олар тоқтатылады. Жалғастыру үшін түйін атауын ({name}) енгізіңіз:",
        "power_confirm": "{what} — {name} сервері?",
        "power_wrong": "Атау сәйкес келмеді — ештеңе жасалмады.",
        "rebooting": "Сервер қайта жүктелуде…",
        "powering_off": "Сервер сөндірілуде…",
        "p_services_down": "EVI қызметтері жұмыс істемейді: {arg}",
        "p_units_failed": "іске қосылмады: {arg}",
        "p_root_full": "түбірлік файлдық жүйе {arg} % толы",
        "p_time": "уақыт синхрондалмаған (NTP)",
        "p_no_virt": "процессор виртуализациясы BIOS-та өшірулі (VT-x / AMD-V)",
        "p_no_quorum": "{arg} кластерінде кворум жоқ",
        "p_no_address": "түйінде IPv4 мекенжайы жоқ",
    },
    "en": {
        "cpu": "Processor: {cpu}",
        "cores": "{cores} cores, {threads} threads",
        "virt_on": "virtualization {v}",
        "memory": "Memory: {mem}",
        "gib": "{n} GiB",
        "node_cluster": "Node {name} — cluster {cluster}: {nodes} nodes, {online} online, {quorum}",
        "quorum_yes": "quorate",
        "quorum_no": "NO QUORUM",
        "node_alone": "Node {name} — not in a cluster",
        "console_here": "Tulpar console (manages the platform) — on this node:",
        "console_there": "Tulpar console (manages the platform):",
        "console_none": "Tulpar console: this node has not joined a Tulpar cluster yet.",
        "service_console": "service console (backups, diagnostics)",
        "node_address": "Node address (management network):",
        "no_ip": "The node has no IPv4 address — configure the management network (F2).",
        "via": "{iface}, gateway {gw}",
        "fingerprints": "Fingerprints — compare them when you add the node in the console:",
        "state_ok": "State: OK",
        "state_bad": "Needs attention:",
        "guests": "Running: {vms} VMs, {cts} containers",
        "footer_main": "<F2> Customize system, logs     <F12> Shut down, restart",
        "footer_menu": "<Up/Down> select   <Enter> open   <Esc> back",
        "footer_form": "<Tab/Down> next field   <Enter> apply   <Esc> cancel",
        "footer_pager": "<Up/Down/PgUp/PgDn> scroll   <Esc> back",
        "footer_any": "<Enter> continue",
        "footer_wait": "Please wait…",
        "auth_title": "Root password",
        "auth_prompt": "Enter the root password of this node:",
        "auth_bad": "Wrong password.",
        "auth_locked": "Three wrong passwords in a row: wait {s} s.",
        "custom_title": "Customize system",
        "power_title": "Shut down or restart",
        "m_password": "Root password",
        "m_password_d": "Change the root password of this node (console, this screen and SSH).",
        "m_network": "Management network",
        "m_network_d": "Address and prefix, gateway, DNS, node name. Only for a node outside a cluster.",
        "m_netrestart": "Restart management network",
        "m_netrestart_d": "Apply /etc/network/interfaces again (ifreload -a).",
        "m_nettest": "Test management network",
        "m_nettest_d": "Whether the gateway, the DNS servers and the Tulpar console answer.",
        "m_services": "Restart management services",
        "m_services_d": "api, stats, spice and the Tulpar console when it is here; empty or missing keys "
                        "and certificates of a node not in a cluster are made again. Virtual machines are "
                        "not touched.",
        "m_logs": "Logs",
        "m_logs_d": "Warnings and errors since the last boot.",
        "m_shell": "Command line",
        "m_shell_d": "A root shell on this screen. Leave it with exit.",
        "m_reboot": "Restart",
        "m_reboot_d": "Restart the server.",
        "m_poweroff": "Shut down",
        "m_poweroff_d": "Power the server off.",
        "pw_new": "New password:",
        "pw_again": "Again:",
        "pw_short": "The password is shorter than 8 characters.",
        "pw_simple": "The password is too simple.",
        "pw_differ": "The passwords differ.",
        "pw_chars": "A password cannot hold \":\" or a line break.",
        "pw_done": "The root password is changed.",
        "f_cidr": "Address/prefix",
        "f_gateway": "Gateway",
        "f_dns": "DNS (space separated)",
        "f_fqdn": "Node FQDN",
        "addr_bad": "Address and prefix, e.g. 10.10.0.14/24.",
        "addr_net": "This is the network or the broadcast address.",
        "addr_special": "This address cannot be given to a node.",
        "gw_bad": "The gateway is an address in the node's subnet, other than the node's.",
        "dns_bad": "DNS: one to three IPv4 addresses.",
        "fqdn_bad": "The name: latin letters, digits, hyphens, with a domain (evi04.dc1.local).",
        "rename_guests": "The node has VMs or containers: its name is not changed.",
        "in_cluster": "The node is in cluster {arg}: its address is changed in the Tulpar console only (the node "
                      "leaves the cluster, gets the address and joins again). It cannot be changed here.",
        "layout": "The management network of this node is not the bridge vmbr0 with a static address — change it in "
                  "the console or in /etc/network/interfaces.",
        "failed": "Failed: {arg}",
        "net_confirm": "Apply? The connection to the node by its old address will break.",
        "net_done": "The management network is changed. New address: {cidr}.",
        "netrestart_done": "The management network is restarted.",
        "netrestart_bad": "The restart of the network failed — see the logs.",
        "test_title": "Management network test",
        "test_gateway": "Gateway",
        "test_dns": "DNS server",
        "test_console": "Tulpar console",
        "test_ok": "reachable",
        "test_bad": "NOT REACHABLE",
        "services_done": "Services restarted: {list}.",
        "services_not_restarted": "The services were not restarted.",
        "console_restart": "The console's restart is started — it opens again in a minute.",
        "console_restart_failed": "The console's restart was not started — see the logs (F2).",
        "keys_healed": "The node's keys and certificates were empty or missing — made again: {list}.",
        "keys_failed": "The node's keys and certificates were not made again: {why}.",
        "keys_busy": "EVI is making the node's keys right now — the services were not restarted (a restart would cut "
                     "the making of a key short). Try again in a few minutes.",
        "keys_busy_lock": "The first boot or the deployment is checking the node's keys right now — the services were "
                          "not restarted. Try again in a few minutes.",
        "keys_no_pmxcfs": "EVI's configuration file system (cluster-fs) is not running: the node's keys were not "
                          "checked, EVI's API service cannot work without it. Restart the node; if that does not "
                          "help — the logs (cluster-fs).",
        "services_running": "Checking the node's keys and certificates and restarting the management services… This "
                            "may take up to a minute.",
        "logs_empty": "No warnings or errors since the last boot.",
        "yes_no": "<Enter> yes   <Esc> no",
        "power_guests": "{vms} VMs and {cts} containers run on the node. They stop unless HA moves them. To go on, "
                        "type the node name ({name}):",
        "power_confirm": "{what} server {name}?",
        "power_wrong": "The name did not match — nothing done.",
        "rebooting": "The server restarts…",
        "powering_off": "The server shuts down…",
        "p_services_down": "EVI services are down: {arg}",
        "p_units_failed": "failed to start: {arg}",
        "p_root_full": "the root file system is {arg} % full",
        "p_time": "the time is not synchronized (NTP)",
        "p_no_virt": "processor virtualization is off in the BIOS (VT-x / AMD-V)",
        "p_no_quorum": "no quorum in cluster {arg}",
        "p_no_address": "the node has no IPv4 address",
    },
}


class Text:
    def __init__(self, lang: str):
        self.lang = lang if lang in M else "en"

    def __call__(self, key: str, **kw) -> str:
        s = M[self.lang].get(key) or M["en"].get(key) or key
        return s.format(**kw) if kw else s


def gib(t: Text, n: int | None) -> str:
    if not n:
        return "?"
    g = n / 2**30
    return t("gib", n=f"{g:.0f}" if g >= 10 else f"{g:.1f}")


def main_lines(f: Facts, t: Text) -> list[tuple[str, str]]:
    """The body of the main screen: (style, text); styles: text, strong, url, dim, ok, warn, blank."""
    out: list[tuple[str, str]] = []
    if f.server:
        out.append(("strong", f.server))
    if f.cpu:
        out.append(("text", t("cpu", cpu=f.cpu)))
        extra = []
        if f.cores and f.threads:
            extra.append(t("cores", cores=f.cores, threads=f.threads))
        if f.virtualization:
            extra.append(t("virt_on", v=f.virtualization))
        if extra:
            out.append(("text", "    " + ", ".join(extra)))
    out.append(("text", t("memory", mem=gib(t, f.memory_bytes))))
    out.append(("blank", ""))
    name = f.fqdn or f.hostname
    if f.cluster:
        c = f.cluster
        out.append(("strong" if c["quorate"] else "warn",
                    t("node_cluster", name=name, cluster=c["name"], nodes=c["nodes"], online=c["online"],
                      quorum=t("quorum_yes") if c["quorate"] else t("quorum_no"))))
    else:
        out.append(("strong", t("node_alone", name=name)))
    if f.vms_running or f.cts_running:
        out.append(("text", t("guests", vms=f.vms_running, cts=f.cts_running)))
    out.append(("blank", ""))
    if f.console_url:
        out.append(("text", t("console_here") if f.console_here else t("console_there")))
        out.append(("url", "    " + f.console_url))
        if f.console_url.endswith(":8443/"):          # the service console of the same controller (STAGE18 §6)
            out.append(("dim", "    " + f.console_url[:-len("8443/")] + "5480/  — " + t("service_console")))
    else:
        out.append(("dim", t("console_none")))
    # the base system has no web interface (closed in 1.18.0, gone in 1.22.0 — docs/STAGE22.md): the address to add
    # the node by in the console, nothing to open in a browser
    if f.ip:
        out.append(("text", t("node_address")))
        via = t("via", iface=f.iface or "?", gw=f.gateway or "—")
        out.append(("url", f"    {f.cidr}   ({via})"))
    else:
        out.append(("warn", t("no_ip")))
    if f.ssh_keys or f.cert_sha256:
        out.append(("blank", ""))
        out.append(("text", t("fingerprints")))
        for kind, fp in f.ssh_keys[:1]:
            out.append(("dim", f"    SSH {kind}: {fp}"))
        if f.cert_sha256:
            # 32 bytes as 95 characters do not fit a line of 80: two halves, one under the other
            half = f.cert_sha256[:47], f.cert_sha256[48:]
            out.append(("dim", f"    TLS SHA-256: {half[0]}"))
            out.append(("dim", f"                 {half[1]}"))
    out.append(("blank", ""))
    if f.problems:
        out.append(("warn", t("state_bad")))
        for key, arg in f.problems:
            out.append(("warn", "  • " + t(f"p_{key}", arg=arg)))
    else:
        out.append(("ok", t("state_ok")))
    return out

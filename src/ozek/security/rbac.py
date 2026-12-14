# SPDX-License-Identifier: BUSL-1.1
"""Role-based access control of the console and the API (docs/STAGE5.md §2).

A *privilege* is one kind of action (``vm.power``); a *role* is a set of privileges; a *binding* gives a role to a
subject — a user ``user:<name>@<provider>``, a directory group ``group:<name>@<provider>`` or (1.24.0) an application
of the API ``app:<name>`` — at a *scope*: ``/`` (everything), ``/cluster/<name>``, ``/site/<name>`` or
``/cluster/<name>/pool/<pool>`` (1.14.0: a resource pool of the cluster and the pools below it), and since 1.24.0 one
node ``/cluster/<name>/node/<node>``, one guest ``/cluster/<name>/vm/<vmid>``, a folder ``/folder/<id>`` (and the
folders below it) or a tag ``/tag/<tag>``. An object (a guest, a node) lies in the scopes of its cluster and of its
site, a guest also in those of its pool and of the pools above it, of its node, of itself, of its folder and the
folders above it, and of its tags; a privilege is granted when a binding of the user or of one of their groups grants
it at ``/`` or at one of the object's scopes. Privileges about the platform as a whole (``GLOBAL``) count only at
``/``.

1.24.0 (the integration API, docs/superpowers/specs/2026-11-30-integration-api-design.md §6.3): privileges per
operation. ``OPERATIONS`` maps an operation's privilege (``vm.read``) to its group — a privilege of the console
(``view``): a role holding the group holds its operations, a role may hold an operation alone. A group is granted only
as a group (the console's checks), an operation — by itself or by its group.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from tulpar import realms

PRIVILEGES: dict[str, tuple[str, str]] = {
    "view": ("Просмотр", "все разделы консоли и данные мониторинга (кроме журнала аудита и настроек безопасности)"),
    "audit.read": ("Журнал аудита", "чтение и выгрузка журнала аудита, проверка его целостности"),
    "vm.power": ("Питание ВМ", "запуск, выключение, перезагрузка, приостановка ВМ и контейнеров"),
    "vm.console": ("Консоль ВМ", "консоль ВМ и контейнеров"),
    "vm.config": ("Конфигурация ВМ", "процессоры, память, диски, сетевые адаптеры, параметры"),
    "vm.allocate": ("Создание и удаление ВМ", "создание, клонирование, перенос между узлами, шаблоны, удаление"),
    "vm.snapshot": ("Снимки ВМ", "создание, откат и удаление снимков"),
    "vm.backup": ("Резервные копии", "резервное копирование и восстановление, задания резервного копирования"),
    "storage.manage": ("Хранилища", "содержимое хранилищ, загрузка образов, СХД и multipath"),
    "network.manage": ("Сеть", "SDN (зоны, VNet, подсети), VLAN, фабрика EVPN, межсетевой экран кластеров и узлов, "
                               "сеть узлов (мосты, агрегаты, VLAN, MTU) с автоматическим откатом"),
    "ha.manage": ("Высокая доступность", "группы доступности, правила HA, обслуживание узлов"),
    "node.power": ("Питание узлов", "перезагрузка и выключение узлов EVI"),
    # 1.56.0: a whole cluster powered off in order and started again
    "cluster.power": ("Питание кластеров", "выключение кластера целиком по порядку и его запуск"),
    "k8s.manage": ("Kubernetes", "создание, размер и удаление кластера Kubernetes"),
    "k8s.ingress": ("Ingress", "маршруты и middleware Traefik"),
    "components.manage": ("Компоненты", "включение, повторное применение, отключение и удаление компонентов"),
    "site.manage": ("Площадка", "seed и его версии, площадки и кластеры, оптимизация узлов"),
    "acceptance.run": ("Проверки и ПСИ", "запуск проверок компонентов и ПСИ"),
    "jobs.manage": ("Задания", "отмена выполняющихся заданий"),
    "alerts.ack": ("Оповещения", "подтверждение оповещений"),
    # 1.45.0 (docs/STAGE45.md): the migrator's waves — the cutover and the sources by rights of their own
    # 1.51.0: the wizard is the step «Размещение» of a group; reports
    "migrate.run": ("Миграция: запуск", "группы миграции: создание и размещение ВМ, запуск, отмена, дорепликация, "
                                         "тест реплики, отчёты"),
    "migrate.cutover": ("Миграция: переключение", "переключение онлайн-переноса на EVI"),
    "migrate.sources": ("Миграция: источники", "источники миграции и их учётные данные"),
    "settings.manage": ("Настройки консоли", "пороги, уведомления, расписания отчётов"),
    "security.manage": ("Безопасность", "каталоги LDAP/AD, роли, назначения ролей, журнал и его пересылка"),
    # stage 6 (docs/STAGE6.md §8)
    "metrics.explore": ("Обозреватель метрик", "произвольные запросы MetricsQL ко всем метрикам своей области"),
    "ai.use": ("ИИ-ассистент", "вопросы ИИ-ассистенту, объяснение инцидентов и аномалий"),
    "automation.approve": ("Автоматизация", "подтверждение, запуск и отклонение предложенных действий"),
    "drs.manage": ("DRS", "настройки и правила DRS, применение рекомендаций, обслуживание узла с эвакуацией"),
    # stage 8 (docs/STAGE8.md)
    "vdi.manage": ("VDI: настройка", "пулы рабочих мест, RDS-фермы, приложения и назначения своих кластеров; "
                                     "на «/» — также портал, шлюз и вход"),
    "vdi.sessions": ("VDI: сеансы", "сеансы и рабочие места своих кластеров: завершение, пересоздание, питание, "
                                    "обслуживание, закрепление; на «/» — входы пользователей и блокировки"),
    "vdi.devices": ("VDI: устройства", "тонкие клиенты: коды регистрации, политики, команды, блокировка и удаление"),
    # stage 11 (docs/STAGE11.md §5)
    "services.manage": ("Сервисы", "развёртывание, повторное применение и удаление экземпляров сервисов (PostgreSQL, "
                                   "MariaDB, Redis, Valkey, RabbitMQ, Keycloak, OpenBao), переключение лидера"),
    "services.secrets": ("Сервисы: учётные данные", "показ паролей администраторов сервисов, инициализация и "
                                                     "распечатка OpenBao"),
    "cm.manage": ("Конфигурации и CI/CD: настройка", "Ansible, Puppet и Jenkins: инвентари, учётные данные, проекты, "
                                                     "шаблоны, расписания, разовые команды, классификация и "
                                                     "сертификаты узлов Puppet, конвейеры Jenkins"),
    "cm.run": ("Конфигурации и CI/CD: запуск", "запуск готовых шаблонов Ansible, запусков Puppet и сборок Jenkins, "
                                               "их отмена"),
    # stage 14 (docs/STAGE14.md §5)
    "pool.manage": ("Пулы ресурсов", "создание, изменение и удаление пулов ресурсов, их квоты и приоритет; на пуле — "
                                     "пулы ниже него"),
    "inventory.manage": ("Папки и цвета меток", "дерево папок ВМ и шаблонов и цвета меток (на всю платформу)"),
    # stage 16 (docs/STAGE16.md §4): who is called at night — and their phone numbers (personal data)
    "oncall.manage": ("Дежурство", "графики дежурств, телефоны дежурных, эскалация, АТС и тестовые звонки"),
    # 1.17.0 (docs/STAGE17.md §3): the keys of the licence of the site
    "licence.manage": ("Лицензия", "загрузка и удаление ключей лицензии площадки"),
    "updates.manage": ("Обновления", "источник и выпуски обновлений, обновление площадки и откат узла"),
    "gsm.manage": ("GSM", "модем, шлюз или провайдер SMS, номера оповещений, команды по SMS, проверки, сброс PIN "
                          "дежурных"),
    # stage 9 (docs/STAGE9.md §10)
    "backup.manage": ("Резервное копирование: настройка", "копирования на S3, диски и ленты, проверки "
                                                          "восстановлением, ленты и сменные диски, удаление копий, "
                                                          "ключ шифрования"),
    # 1.24.0 (the integration API): webhooks of one's own events
    "events.subscribe": ("Подписки на события", "webhook-подписки на события своей области"),
}
# 1.24.0: an operation's privilege → its group (a privilege above); the API's operations declare these
OPERATIONS: dict[str, str] = {
    "site.read": "view", "cluster.read": "view", "node.read": "view", "vm.read": "view", "container.read": "view",
    "storage.read": "view", "network.read": "view", "task.read": "view", "event.read": "view", "alert.read": "view",
    "metrics.read": "view", "hardware.read": "view", "component.read": "view", "licence.read": "view",
    "updates.read": "view",
    # 1.25.0 (stage 2a): the management of guests — a container is a guest: the same operations, as in the console
    **{f"vm.power.{a}": "vm.power" for a in ("start", "shutdown", "reboot", "stop", "suspend", "resume", "reset")},
    **{f"vm.config.{a}": "vm.config" for a in ("resources", "options", "live", "disk", "cdrom", "network",
                                               "cloudinit")},       # cloudinit — 1.31.0 (IaC)
    **{f"vm.snapshot.{a}": "vm.snapshot" for a in ("create", "rollback", "delete")},
    **{f"vm.{a}": "vm.allocate" for a in ("create", "clone", "migrate", "template", "delete")},
    # 1.26.0 (stage 2b): the content of storages, the power of nodes and the EVI tasks, the SDN of clusters, the
    # components and their jobs
    **{f"storage.content.{a}": "storage.manage" for a in ("delete", "download", "upload")},
    **{f"node.power.{a}": "node.power" for a in ("reboot", "shutdown")},
    **{f"cluster.power.{a}": "cluster.power" for a in ("shutdown", "start")},      # 1.56.0
    "task.stop": "vm.power",
    **{f"network.sdn.{a}": "network.manage" for a in ("zone", "vnet", "subnet", "apply")},
    "components.run": "components.manage",
    "jobs.cancel": "jobs.manage",
    # 1.27.0 (stage 2c): the firewall of clusters, nodes and guests, the network of nodes, HA, the availability groups
    # and DRS — a guest's firewall is the console's «vm.config», as its page
    **{f"network.firewall.{a}": "network.manage" for a in ("options", "rule", "group", "ipset", "alias", "platform")},
    "vm.config.firewall": "vm.config",
    **{f"network.node.{a}": "network.manage" for a in ("iface", "apply")},
    **{f"ha.{a}": "ha.manage" for a in ("resource", "maintenance", "group")},
    **{f"drs.{a}": "drs.manage" for a in ("refresh", "apply", "dismiss", "settings", "rule", "maintenance")},
    # 1.28.0 (stage 2d): Tulpar's own services — the automation's proposals, the AI duty, reports
    "automation.read": "view", "automation.proposal.approve": "automation.approve",
    "automation.proposal.reject": "automation.approve",
    "ai.duty.read": "view", "ai.duty.settings": "settings.manage", "ai.duty.procedure.run": "settings.manage",
    "report.read": "view", "report.build": "view",
    # 1.29.0 (stage 3a): a backup session of a third-party system (Veeam, Bacula/Bareos) — the console's backups' group
    "vm.backup.session": "vm.backup",
    "vm.restore.session": "vm.backup",                 # 1.30.0: the same backup systems restore what they keep
    # 1.31.0 (IaC): the pools of resources — read, managed («Пулы ресурсов»), their guests moved as the console moves
    # them («Создание и удаление ВМ»)
    "pool.read": "view", "pool.write": "pool.manage", "pool.members": "vm.allocate",
    # 1.31.0 (IaC): the folder tree and the colours of tags («Папки и цвета меток»), read by everyone who sees guests
    "inventory.read": "view", "inventory.folder": "inventory.manage", "inventory.tag": "inventory.manage",
    "network.ipam": "network.manage",                  # the IPAM of the fabric (closed): one for the site, at «/»
}
# the operations of the guests' core (ozek.guests): its action → the operation's privilege
GUEST_OPS: dict[str, str] = {
    **{f"power.{a}": f"vm.power.{a}" for a in ("start", "shutdown", "reboot", "stop", "suspend", "resume", "reset")},
    **{f"config.{a}": f"vm.config.{a}" for a in ("resources", "options", "live", "disk", "cdrom", "network",
                                                 "cloudinit")},
    **{f"snapshot.{a}": f"vm.snapshot.{a}" for a in ("create", "rollback", "delete")},
    **{a: f"vm.{a}" for a in ("create", "clone", "migrate", "template", "delete")},
}
# 1.26.0: the operations of the platform's objects (ozek.manage): the core's action → the operation's privilege
PLATFORM_OPS: dict[str, str] = {
    "storage.delete": "storage.content.delete", "storage.download": "storage.content.download",
    "storage.upload": "storage.content.upload", "node.reboot": "node.power.reboot",
    "node.shutdown": "node.power.shutdown", "task.stop": "task.stop", "sdn.zone": "network.sdn.zone",
    "sdn.vnet": "network.sdn.vnet", "sdn.subnet": "network.sdn.subnet", "sdn.apply": "network.sdn.apply",
    "components.run": "components.run", "jobs.cancel": "jobs.cancel",
    # 1.27.0 (stage 2c)
    **{f"fw.{a}": f"network.firewall.{a}" for a in ("options", "rule", "group", "ipset", "alias", "platform")},
    "fw.guest": "vm.config.firewall", "node.iface": "network.node.iface", "node.apply": "network.node.apply",
    **{f"ha.{a}": f"ha.{a}" for a in ("resource", "maintenance", "group")},
    **{f"drs.{a}": f"drs.{a}" for a in ("refresh", "apply", "dismiss", "settings", "rule", "maintenance")},
    # 1.28.0 (stage 2d)
    "automation.approve": "automation.proposal.approve", "automation.reject": "automation.proposal.reject",
    # 1.31.0 (IaC)
    "pool.write": "pool.write", "pool.members": "pool.members",
    "inventory.folder": "inventory.folder", "inventory.tag": "inventory.tag", "network.ipam": "network.ipam",
    # 1.56.0: a whole cluster's power
    "cluster.shutdown": "cluster.power.shutdown", "cluster.start": "cluster.power.start",
}
OPERATION_TITLES: dict[str, tuple[str, str]] = {
    "site.read": ("Чтение площадок", "площадки и их кластеры"),
    "cluster.read": ("Чтение кластеров", "кластеры, кворум, узлы в сети"),
    "node.read": ("Чтение узлов", "узлы, их состояние и загрузка"),
    "vm.read": ("Чтение ВМ", "виртуальные машины, их состояние и ресурсы"),
    "container.read": ("Чтение контейнеров", "контейнеры, их состояние и ресурсы"),
    "storage.read": ("Чтение хранилищ", "хранилища узлов и общие, их заполнение"),
    "network.read": ("Чтение сетей", "зоны, VNet и подсети SDN"),
    "task.read": ("Чтение заданий", "задания и их журналы"),
    "event.read": ("Чтение событий", "события площадки и их поток"),
    "alert.read": ("Чтение оповещений", "оповещения мониторинга"),
    "metrics.read": ("Чтение метрик", "метрики в формате Prometheus/OpenMetrics"),
    "hardware.read": ("Чтение оборудования", "оборудование узлов, порты FC, идентификаторы iSCSI и NVMe"),
    "component.read": ("Чтение компонентов", "компоненты платформы и их состояние"),
    "licence.read": ("Чтение лицензии", "режим лицензии, сроки и сокеты — без текста ключей"),
    "updates.read": ("Чтение обновлений", "выпуски узлов, доступные выпуски, ход обновления"),
    "vm.power.start": ("Запуск ВМ", "запуск ВМ и контейнеров"),
    "vm.power.shutdown": ("Выключение ВМ", "выключение ВМ и контейнеров средствами гостевой ОС (ACPI)"),
    "vm.power.reboot": ("Перезагрузка ВМ", "перезагрузка ВМ и контейнеров"),
    "vm.power.stop": ("Принудительная остановка ВМ", "остановка ВМ и контейнеров без гостевой ОС"),
    "vm.power.suspend": ("Приостановка ВМ", "приостановка ВМ"),
    "vm.power.resume": ("Продолжение ВМ", "продолжение приостановленной ВМ"),
    "vm.power.reset": ("Сброс ВМ", "аппаратный сброс ВМ (reset)"),
    "vm.config.resources": ("Изменение ресурсов ВМ", "процессоры и память ВМ и контейнеров"),
    "vm.config.options": ("Изменение параметров ВМ", "имя, автозапуск, защита, метки, заметки, тип ОС"),
    "vm.config.live": ("Изменение ВМ на лету", "процессоры, память и лимиты работающих ВМ без перезапуска"),
    "vm.config.disk": ("Изменение дисков ВМ", "добавление, увеличение, перенос, отключение и удаление дисков"),
    "vm.config.cdrom": ("Смена образа привода", "образ ISO в приводе ВМ"),
    "vm.config.network": ("Изменение сетевых адаптеров", "добавление, изменение и удаление адаптеров ВМ"),
    "vm.config.cloudinit": ("Облачная инициализация ВМ", "пользователь, ключи SSH, пароль, адреса и DNS облачной "
                                                          "инициализации ВМ"),
    "vm.snapshot.create": ("Создание снимков", "снимки ВМ и контейнеров"),
    "vm.snapshot.rollback": ("Откат к снимку", "возврат ВМ к снимку"),
    "vm.snapshot.delete": ("Удаление снимков", "удаление снимков ВМ и контейнеров"),
    "vm.create": ("Создание ВМ", "создание ВМ и контейнеров"),
    "vm.clone": ("Клонирование ВМ", "клоны ВМ и контейнеров, копии шаблонов"),
    "vm.migrate": ("Перенос ВМ", "перенос ВМ и контейнеров на другой узел"),
    "vm.template": ("Преобразование в шаблон", "превращение остановленной ВМ в шаблон"),
    "vm.delete": ("Удаление ВМ", "удаление ВМ и контейнеров с их дисками"),
    "storage.content.delete": ("Удаление содержимого хранилищ", "образы ISO, шаблоны и резервные копии на хранилищах"),
    "storage.content.download": ("Загрузка в хранилища по адресу", "узел сам скачивает образ или шаблон по адресу"),
    "storage.content.upload": ("Загрузка файлов в хранилища", "образы ISO, шаблоны контейнеров и образы дисков"),
    "node.power.reboot": ("Перезагрузка узлов", "перезагрузка узлов EVI с проверкой кворума и работающих ВМ"),
    "node.power.shutdown": ("Выключение узлов", "выключение узлов EVI с проверкой кворума и работающих ВМ"),
    "cluster.power.shutdown": ("Выключение кластеров", "выключение кластера целиком по порядку: HA, гости, Ceph, узлы, "
                                                      "узел консоли последним; остановка выключения"),
    "cluster.power.start": ("Запуск кластеров", "запуск кластера, выключенного консолью: узлы, Ceph, HA, гости"),
    "task.stop": ("Остановка задач EVI", "остановка задачи EVI на ВМ или узле"),
    "network.sdn.zone": ("Зоны SDN", "создание, изменение и удаление зон SDN"),
    "network.sdn.vnet": ("VNet SDN", "создание, изменение и удаление VNet"),
    "network.sdn.subnet": ("Подсети SDN", "создание, изменение и удаление подсетей VNet"),
    "network.sdn.apply": ("Применение и откат SDN", "применение отложенных изменений SDN кластера и их откат"),
    "components.run": ("Действия с компонентами", "план, включение, повторное применение, отключение и удаление"),
    "jobs.cancel": ("Отмена заданий", "отмена выполняющихся заданий платформы"),
    "network.firewall.options": ("Межсетевой экран: параметры", "включение и политики межсетевого экрана кластеров "
                                                                "и узлов"),
    "network.firewall.rule": ("Межсетевой экран: правила", "правила кластеров, групп безопасности и узлов"),
    "network.firewall.group": ("Межсетевой экран: группы безопасности", "создание и удаление групп безопасности"),
    "network.firewall.ipset": ("Межсетевой экран: наборы IP", "наборы IP кластеров и их адреса"),
    "network.firewall.alias": ("Межсетевой экран: псевдонимы", "псевдонимы адресов кластеров"),
    "network.firewall.platform": ("Межсетевой экран: группа платформы", "группа и набор адресов платформы — узлы и "
                                                                        "сети платформы, консоль, шлюзы VDI"),
    "vm.config.firewall": ("Межсетевой экран ВМ", "параметры, правила и наборы IP межсетевого экрана ВМ и "
                                                  "контейнеров"),
    "network.node.iface": ("Сеть узлов: интерфейсы", "мосты, агрегаты, VLAN и MTU узлов (отложенные изменения)"),
    "network.node.apply": ("Сеть узлов: применение", "применение сети узла с автоматическим откатом, отмена "
                                                     "отложенного и возврат к сохранённой конфигурации"),
    "ha.resource": ("HA ВМ", "включение ВМ и контейнеров в HA, их состояние в HA и исключение из HA"),
    "ha.maintenance": ("Обслуживание узлов (HA)", "режим обслуживания узла: HA переносит с него HA-ресурсы"),
    "ha.group": ("Группы доступности", "создание, изменение, удаление и согласование групп доступности"),
    "drs.refresh": ("DRS: пересчёт", "пересчёт баланса и рекомендаций DRS"),
    "drs.apply": ("DRS: применение рекомендаций", "запуск переносов ВМ по рекомендациям DRS"),
    "drs.dismiss": ("DRS: скрытие рекомендаций", "скрытие рекомендации DRS на сутки"),
    "drs.settings": ("DRS: настройки", "уровень автоматизации, порог, запасы и ограничения DRS кластера"),
    "drs.rule": ("DRS: правила", "правила размещения DRS: ВМ вместе, раздельно, ВМ — узлы"),
    "drs.maintenance": ("DRS: обслуживание узла", "эвакуация ВМ с узла и его вывод из обслуживания"),
    "automation.read": ("Чтение предложений автоматизации", "предложения DRS, инцидентов и ИИ-ассистента и их судьба"),
    "automation.proposal.approve": ("Подтверждение предложений", "запуск предложенного действия (нужно и право "
                                                                 "самого действия в области его объекта)"),
    "automation.proposal.reject": ("Отклонение предложений", "отклонение предложенного действия с комментарием"),
    "ai.duty.read": ("Чтение ИИ-дежурного", "здоровье площадки по обходу, запуски навыков, регламенты"),
    "ai.duty.settings": ("Настройки ИИ-дежурного", "навыки и регламенты: включение, расписание, рассылка"),
    "ai.duty.procedure.run": ("Запуск регламента", "выполнить регламент при следующем проходе службы ozek-ai"),
    "report.read": ("Чтение отчётов", "отчёты о работе платформы и их файлы (с событиями журнала — с правом «Журнал "
                                      "аудита»)"),
    "report.build": ("Построение отчётов", "отчёт о работе платформы за период"),
    "vm.backup.session": ("Сеансы резервного копирования СРК", "сторонняя система резервного копирования читает "
                                                              "диски ВМ: целиком или изменённые блоки"),
    "vm.restore.session": ("Сеансы восстановления СРК", "сторонняя система резервного копирования перезаписывает "
                                                        "диски остановленной ВМ из своей копии"),
    "pool.read": ("Чтение пулов", "пулы ресурсов, их квоты, приоритет и занятые ресурсы"),
    "pool.write": ("Изменение пулов", "создание, изменение и удаление пулов ресурсов, взятие пула EVI под управление; "
                                      "на пуле — пулы ниже него"),
    "pool.members": ("Перенос гостей между пулами", "перенос ВМ и контейнеров в пул (с проверкой квоты) и вывод из "
                                                    "пулов"),
    "inventory.read": ("Чтение папок и меток", "дерево папок, метки гостей и их цвета"),
    "inventory.folder": ("Папки", "создание, переименование, перенос и удаление папок (на всю платформу)"),
    "inventory.tag": ("Цвета меток", "цвета меток и их перенос при переименовании метки (на всю платформу)"),
    "network.ipam": ("IPAM фабрики", "пулы адресов и VNI, выделение, изменение и освобождение сегментов, закрепление "
                                     "адресов, применение SDN во всех кластерах (на всю платформу)"),
}
# privileges about the platform as a whole: only a binding at «/» grants them
GLOBAL = frozenset({"audit.read", "components.manage", "site.manage", "settings.manage", "security.manage",
                    "migrate.run", "migrate.cutover", "migrate.sources", "jobs.manage", "alerts.ack", "acceptance.run",
                    "k8s.manage", "k8s.ingress",
                    "vdi.devices", "backup.manage", "services.manage", "services.secrets", "cm.manage", "cm.run",
                    "inventory.manage", "oncall.manage", "licence.manage", "updates.manage", "gsm.manage"})
# privileges a binding at a pool grants (on the guests of the pool; ``pool.manage`` — on the pools below it): the rest
# of a role given at a pool is of no object of the pool
POOL_PRIVILEGES = frozenset({"view", "vm.power", "vm.console", "vm.config", "vm.allocate", "vm.snapshot", "vm.backup",
                             "pool.manage"})
# 1.24.0: what a binding at one node grants (its guests too), and at one guest, a folder or a tag
NODE_PRIVILEGES = (POOL_PRIVILEGES - {"pool.manage"}) | {"node.power"}
GUEST_PRIVILEGES = POOL_PRIVILEGES - {"pool.manage"}

_OPERATOR = ["view", "vm.power", "vm.console", "vm.snapshot", "vm.backup", "alerts.ack", "jobs.manage", "ai.use"]
BUILTIN_ROLES: dict[str, dict] = {
    "Administrator": {"title": "Администратор", "privileges": sorted(PRIVILEGES)},
    "Operator": {"title": "Оператор", "privileges": _OPERATOR},
    "VMAdmin": {"title": "Администратор ВМ", "privileges": _OPERATOR + ["vm.config", "vm.allocate", "drs.manage",
                                                                     "inventory.manage"]},
    "PoolAdmin": {"title": "Администратор пула", "privileges": ["view", "vm.power", "vm.console", "vm.snapshot",
                                                                "vm.backup", "vm.config", "vm.allocate",
                                                                "pool.manage"]},
    "NetworkAdmin": {"title": "Администратор сети", "privileges": ["view", "network.manage"]},
    "StorageAdmin": {"title": "Администратор хранилищ", "privileges": ["view", "storage.manage", "vm.backup"]},
    "KubernetesAdmin": {"title": "Администратор Kubernetes", "privileges": ["view", "k8s.manage", "k8s.ingress"]},
    "Auditor": {"title": "Аудитор", "privileges": ["view", "audit.read", "metrics.explore"]},
    "VDIAdmin": {"title": "Администратор VDI", "privileges": ["view", "vdi.manage", "vdi.sessions", "vdi.devices",
                                                              "vm.console"]},
    "VDIHelpdesk": {"title": "Служба поддержки VDI", "privileges": ["view", "vdi.sessions"]},
    "BackupAdmin": {"title": "Администратор резервного копирования", "privileges": ["view", "vm.backup",
                                                                                     "backup.manage"]},
    "BackupOperator": {"title": "Оператор резервного копирования", "privileges": ["view", "vm.backup"]},
    "ServicesAdmin": {"title": "Администратор сервисов", "privileges": ["view", "services.manage",
                                                                         "services.secrets", "acceptance.run"]},
    "AutomationAdmin": {"title": "Администратор конфигураций и CI/CD", "privileges": ["view", "cm.manage", "cm.run"]},
    "AutomationOperator": {"title": "Оператор конфигураций и CI/CD", "privileges": ["view", "cm.run"]},
    "ReadOnly": {"title": "Только просмотр", "privileges": ["view"]},
    # 1.24.0: the first clients of the API (spec §6.8): the CMDB of an EDMS, an external monitoring
    "CmdbReader": {"title": "Интеграция: CMDB", "privileges": [
        "site.read", "cluster.read", "node.read", "vm.read", "container.read", "storage.read", "network.read",
        "event.read", "alert.read", "events.subscribe"]},
    "MetricsReader": {"title": "Внешний мониторинг", "privileges": [
        "metrics.read", "cluster.read", "node.read", "vm.read", "container.read", "storage.read", "alert.read"]},
    # 1.25.0: the requests of an EDMS (spec §6.8) — a VM from a template, its resources, power, a snapshot
    "GuestProvisioner": {"title": "Интеграция: заявки на ВМ", "privileges": [
        "cluster.read", "node.read", "vm.read", "container.read", "storage.read", "network.read", "task.read",
        "event.read", "events.subscribe", "vm.create", "vm.clone", "vm.config.resources", "vm.config.options",
        "vm.power.start", "vm.power.shutdown", "vm.power.stop", "vm.power.reboot", "vm.snapshot.create"]},
}
BREAK_GLASS = "root@pam"  # always Administrator at «/»: the way in when the directory or the policy is broken

NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,47}$")
POOL_PATH = r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,31}){0,2}"
NODE_NAME = r"[a-z0-9][a-z0-9-]{0,62}"
TAG = r"[A-Za-z0-9_][A-Za-z0-9_.+-]{0,63}"
SCOPE_RE = re.compile(rf"^/(?:cluster/[a-z][a-z0-9-]{{0,30}}(?:/pool/{POOL_PATH}|/node/{NODE_NAME}"
                      rf"|/vm/[1-9][0-9]{{0,8}})?|site/[a-z][a-z0-9-]{{0,30}}|folder/[1-9][0-9]{{0,5}}|tag/{TAG})?$")
APP_NAME = r"[a-z][a-z0-9-]{1,31}"
# a user name as PVE writes it (no spaces, «:» or «/»); a directory group may have spaces («Domain Admins»);
# never control characters; an application of the API has no directory (1.24.0)
SUBJECT_RE = re.compile(r"^(?:(?:(?P<kind>user):(?P<user>[^\s:/@\x00-\x1f\x7f]{1,256})"
                        r"|(?P<gkind>group):(?P<group>[^\s@\x00-\x1f\x7f][^@\x00-\x1f\x7f]{0,255}))"
                        r"@(?P<provider>[a-z][a-z0-9_-]{0,31})"
                        rf"|app:(?P<app>{APP_NAME}))$")


class PolicyError(ValueError):
    pass


def known(priv: str) -> bool:
    """A privilege of the console (a group) or an operation's (1.24.0)."""
    return priv in PRIVILEGES or priv in OPERATIONS


def is_global(priv: str) -> bool:
    """Granted only at «/»: a privilege about the platform as a whole, or an operation of one."""
    return priv in GLOBAL or OPERATIONS.get(priv) in GLOBAL


def expand(privs: Iterable[str]) -> frozenset[str]:
    """The privileges and the operations of each group among them."""
    out = set(privs)
    out |= {op for op, group in OPERATIONS.items() if group in out}
    return frozenset(out)


def operations_of(group: str) -> tuple[str, ...]:
    """The operations of a group (1.25.0): ``vm.power`` → ``vm.power.start``, …"""
    return tuple(op for op, g in OPERATIONS.items() if g == group)


def title(priv: str) -> str:
    """The privilege's name for people (a msgid)."""
    return (PRIVILEGES.get(priv) or OPERATION_TITLES.get(priv) or (priv, ""))[0]


def catalogue() -> dict[str, tuple[str, str]]:
    """Every privilege a role may hold: the console's (groups), then the operations' — (name, what it allows)."""
    return {**PRIVILEGES, **{op: OPERATION_TITLES[op] for op in OPERATIONS}}


def _scope_limit(scope: str) -> frozenset[str] | None:
    """What a binding at ``scope`` may grant at all (None: all its role's privileges)."""
    parts = scope.split("/")
    if len(parts) >= 5 and parts[1] == "cluster":
        kind = parts[3]
        if kind == "pool":            # of a role given at a pool only what is about guests and pools (1.14.0)
            return expand(POOL_PRIVILEGES)
        if kind == "node":
            return expand(NODE_PRIVILEGES)
        if kind == "vm":
            return expand(GUEST_PRIVILEGES)
    if scope.startswith(("/folder/", "/tag/")):
        return expand(GUEST_PRIVILEGES)
    return None


@dataclass(frozen=True)
class Grants:
    """What one session may do: privileges per scope (``/`` and ``/cluster/…``, ``/site/…``)."""
    by_scope: dict[str, frozenset[str]] = field(default_factory=dict)
    roles: tuple[str, ...] = ()

    def allowed(self, priv: str, scopes: tuple[str, ...] | list[str] = ("/",)) -> bool:
        if not known(priv):
            raise KeyError(priv)
        if priv in self.by_scope.get("/", ()):
            return True
        if is_global(priv):
            return False
        return any(priv in self.by_scope.get(s, ()) for s in scopes if s != "/")

    def anywhere(self, priv: str) -> bool:
        """Granted at some scope (a page that lists objects of several scopes is shown, the list is filtered)."""
        return any(priv in privs for scope, privs in self.by_scope.items() if scope == "/" or not is_global(priv))

    def pool_scopes(self, cluster: str | None, priv: str | None = None) -> tuple[str, ...]:
        """The pool scopes of the cluster the session is bound at (granting ``priv``, if given)."""
        if not cluster or (priv is not None and is_global(priv)):
            return ()
        head = f"/cluster/{cluster}/pool/"
        return tuple(s for s, privs in self.by_scope.items() if s.startswith(head) and (priv is None or priv in privs))

    def object_scopes(self, cluster: str | None, priv: str | None = None) -> tuple[str, ...]:
        """The session's scopes at a node or a guest of ``cluster`` and at any folder or tag (1.28.0), granting
        ``priv`` when given: the console lets a route of such an object through, its handler decides precisely."""
        if priv is not None and is_global(priv):
            return ()
        heads = (f"/cluster/{cluster}/node/", f"/cluster/{cluster}/vm/") if cluster else ()
        return tuple(s for s, privs in self.by_scope.items()
                     if (s.startswith(("/folder/", "/tag/")) or any(s.startswith(h) for h in heads))
                     and (priv is None or priv in privs))

    def pools(self, cluster: str | None, priv: str) -> tuple[str, ...]:
        """The pools of the cluster where ``priv`` is granted by a binding at the pool (the pools below them too)."""
        n = len(f"/cluster/{cluster}/pool/")
        return tuple(s[n:] for s in self.pool_scopes(cluster, priv))

    @property
    def empty(self) -> bool:
        return not any(self.by_scope.values())


def role_table(policy: dict | None) -> dict[str, dict]:
    """Built-in roles (fixed) and the custom roles of the policy."""
    out = {k: dict(v, builtin=True) for k, v in BUILTIN_ROLES.items()}
    for name, r in ((policy or {}).get("roles") or {}).items():
        if name not in BUILTIN_ROLES:
            out[name] = {"title": r.get("title") or name, "privileges": sorted(set(r.get("privileges") or [])),
                         "builtin": False}
    return out


def _bound(subjects: set[str], policy: dict | None) -> tuple[dict[str, set[str]], list[str]]:
    """The privileges the bindings of ``subjects`` (canonical, case-folded) grant per scope, and their roles."""
    roles = role_table(policy)
    by_scope: dict[str, set[str]] = {}
    names: list[str] = []
    for b in (policy or {}).get("bindings") or []:   # «@evi» in a binding is the platform's directory too
        if realms.canonical(str(b.get("subject", ""))).casefold() not in subjects:
            continue
        role = roles.get(b.get("role"))
        if role is None:
            continue
        scope = b.get("scope") or "/"
        privs = expand(role["privileges"])
        limit = _scope_limit(scope)
        if limit is not None:
            privs &= limit
        by_scope.setdefault(scope, set()).update(privs)
        names.append(b["role"])
    return by_scope, names


def grants_for(user: str, groups: list[str] | tuple[str, ...], policy: dict | None) -> Grants:
    """Grants of ``user`` (``name@provider``) who belongs to ``groups`` (``name@provider``)."""
    subjects = {realms.canonical(f"user:{user}").casefold()} | \
        {realms.canonical(f"group:{g}").casefold() for g in groups}
    by_scope, names = _bound(subjects, policy)
    if user.casefold() == BREAK_GLASS:
        by_scope.setdefault("/", set()).update(expand(PRIVILEGES))
        names.append("Administrator")
    return Grants({k: frozenset(v) for k, v in by_scope.items()}, tuple(dict.fromkeys(names)))


def grants_for_app(name: str, policy: dict | None) -> Grants:
    """Grants of the API's application ``name`` (the subject ``app:<name>``, 1.24.0)."""
    by_scope, names = _bound({f"app:{name}".casefold()}, policy)
    return Grants({k: frozenset(v) for k, v in by_scope.items()}, tuple(dict.fromkeys(names)))


def validate(policy: dict, *, clusters: list[str] | None = None, sites: list[str] | None = None,
             providers: list[str] | None = None, nodes: list[str] | None = None,
             folders: list[int] | None = None) -> list[str]:
    """Russian problems of a policy (roles and bindings); an empty list is a valid policy."""
    errs: list[str] = []
    roles = policy.get("roles") or {}
    if not isinstance(roles, dict):
        return ["roles: ожидается словарь «имя: роль»"]
    for name, r in roles.items():
        if name in BUILTIN_ROLES:
            errs.append(f"роль {name}: встроенную роль нельзя переопределить")
        elif not NAME_RE.fullmatch(str(name)):
            errs.append(f"роль «{name}»: латиница, цифры, «_», «.», «-», с буквы, до 48 символов")
        unknown = sorted(p for p in set((r or {}).get("privileges") or []) if not known(str(p)))
        if unknown:
            errs.append(f"роль {name}: неизвестные права {', '.join(unknown)}")
        if not (r or {}).get("privileges"):
            errs.append(f"роль {name}: нет ни одного права")
    role_names = set(BUILTIN_ROLES) | set(roles)
    apps = policy.get("apps") if isinstance(policy.get("apps"), dict) else {}
    seen = set()
    for i, b in enumerate(policy.get("bindings") or []):
        where = f"назначение {i + 1}"
        m = SUBJECT_RE.fullmatch(str(b.get("subject", "")))
        if not m:
            errs.append(f"{where}: субъект «{b.get('subject')}» — user:имя@каталог, group:группа@каталог или "
                        f"app:приложение")
        elif m["app"]:
            if m["app"] not in apps:
                errs.append(f"{where}: приложение {m['app']} не создано")
        elif providers is not None and realms.realm_canonical(m["provider"]) not in providers:
            errs.append(f"{where}: каталог «{m['provider']}» не настроен")
        if b.get("role") not in role_names:
            errs.append(f"{where}: неизвестная роль «{b.get('role')}»")
        scope = b.get("scope") or "/"
        parts = scope.split("/")
        if not SCOPE_RE.fullmatch(scope):
            errs.append(f"{where}: область «{scope}» — «/», «/cluster/имя», «/site/имя», «/cluster/имя/pool/пул», "
                        f"«/cluster/имя/node/узел», «/cluster/имя/vm/номер», «/folder/номер» или «/tag/метка»")
        elif scope.startswith("/cluster/") and clusters is not None and parts[2] not in clusters:
            errs.append(f"{where}: нет кластера {parts[2]}")
        elif scope.startswith("/site/") and sites is not None and parts[2] not in sites:
            errs.append(f"{where}: нет площадки {parts[2]}")
        elif len(parts) == 5 and parts[3] == "node" and nodes is not None and parts[4] not in nodes:
            errs.append(f"{where}: нет узла {parts[4]}")
        elif scope.startswith("/folder/") and folders is not None and int(parts[2]) not in folders:
            errs.append(f"{where}: нет папки {parts[2]}")
        key = (realms.canonical(str(b.get("subject", ""))).casefold(), b.get("role"), scope)
        if key in seen:
            errs.append(f"{where}: повторяет другое назначение")
        seen.add(key)
    return errs


def scopes_of(cluster: str | None = None, site: str | None = None, pool: str | None = None, *,
              node: str | None = None, vmid: int | str | None = None, folders: Iterable[int | str] = (),
              tags: Iterable[str] = ()) -> tuple[str, ...]:
    """Scopes an object lies in (its cluster and its site; a guest — its pool and the pools above it; 1.24.0: its node,
    itself, its folder and the folders above it — the caller names them — and its tags), besides «/»."""
    out = []
    if cluster:
        out.append(f"/cluster/{cluster}")
    if site:
        out.append(f"/site/{site}")
    if cluster and pool:
        parts = str(pool).split("/")
        out += [f"/cluster/{cluster}/pool/{'/'.join(parts[:i + 1])}" for i in range(len(parts))]
    if cluster and node:
        out.append(f"/cluster/{cluster}/node/{node}")
    if cluster and vmid is not None and str(vmid) != "":
        out.append(f"/cluster/{cluster}/vm/{vmid}")
    out += [f"/folder/{f}" for f in folders if f]
    out += [f"/tag/{t}" for t in tags if t]
    return tuple(out)

# SPDX-License-Identifier: BUSL-1.1
"""Alert rules: metadata for the UI/help (``RULES``) and deterministic evaluation.

``conditions()`` is a pure function of (snapshot, stored history, settings, now, component states): it
returns the conditions that hold now. ``evaluate()`` applies them to the store: new (rule, key) → a new
firing alert, existing → updated in place (severity escalation resets the acknowledgement), gone →
resolved. Alerts whose data source is missing in this snapshot are left untouched (no data ≠ resolved).

Alert keys (used by the UI to attach alerts to components): ``cluster`` / ``cluster:<node>`` (cluster and
node rules), ``storage:<storage>`` (shared) / ``storage:<storage>@<node>``, ``ceph``, ``<component>`` and
``<component>:<vmid>`` (guests), ``collector``; node reports: ``san:…``, ``fc:…``, ``hw:…``, ``tuning:<node>``,
``sdn:<node>:wg|bgp|vni`` (fabric, attached to the component SDN). Another cluster of the site (OPS-04):
``cluster@<cluster>``, ``ceph@<cluster>``, ``storage:<cluster>/<storage>`` (shared), ``collector@<cluster>``; its
nodes and the storages of its nodes are named on the site, as above.
"""
from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from tulpar import ext

from ..metrics.rules import RULE_IDS as METRIC_RULE_IDS
from ..metrics.rules import RULE_META as METRIC_RULE_META

SEVERITY_LEVEL = {"warning": 1, "critical": 2}

RULES: list[dict] = [
    {"id": "node_offline", "title": "Узел недоступен", "severity": "critical", "severities": ["critical"],
     "description": "Узел EVI не в сети (нет в кворуме corosync или не отвечает) дольше порога "
                    "«Недоступность узла или ВМ». ВМ узла, не защищённые HA, остановлены.",
     "settings": ["node_offline_minutes"]},
    {"id": "quorum_lost", "title": "Нет кворума кластера", "severity": "critical", "severities": ["critical"],
     "description": "Кластер EVI потерял кворум: конфигурация кластера доступна только для чтения, "
                    "ВМ не запускаются и не мигрируют, HA не работает.", "settings": []},
    {"id": "storage_usage", "title": "Хранилище заполняется", "severity": "critical",
     "severities": ["warning", "critical"],
     "description": "Заполнение хранилища EVI выше порога предупреждения или критичного порога. Общее "
                    "хранилище (Ceph RBD, NFS, …) проверяется один раз, локальное — на каждом узле.",
     "settings": ["storage_warn_pct", "storage_crit_pct"]},
    {"id": "storage_unavailable", "title": "Хранилище недоступно", "severity": "warning", "severities": ["warning"],
     "description": "Включённое хранилище не активно на работающем узле (не смонтировано, нет связи с "
                    "сервером) дольше порога «Недоступность узла или ВМ».",
     "settings": ["node_offline_minutes"]},
    {"id": "rootfs_usage", "title": "Заполнен корневой раздел узла", "severity": "critical",
     "severities": ["warning", "critical"],
     "description": "Корневая файловая система узла EVI заполнена выше порога. При полном заполнении "
                    "перестают работать кластерная файловая система, журналы и обновления.",
     "settings": ["rootfs_warn_pct", "rootfs_crit_pct"]},
    {"id": "node_memory", "title": "Мало оперативной памяти на узле", "severity": "warning", "severities": ["warning"],
     "description": "Использование оперативной памяти узла выше порога: возможен вызов OOM killer и "
                    "остановка ВМ.", "settings": ["mem_warn_pct"]},
    {"id": "node_cpu", "title": "Высокая загрузка процессора узла", "severity": "warning", "severities": ["warning"],
     "description": "Загрузка процессора узла держится выше порога дольше заданного времени.",
     "settings": ["cpu_warn_pct", "cpu_warn_minutes"]},
    {"id": "ceph_health", "title": "Состояние Ceph", "severity": "critical", "severities": ["warning", "critical"],
     "description": "Ceph сообщает HEALTH_ERR (критично, сразу) или держится в HEALTH_WARN дольше порога "
                    "(предупреждение). В сообщении — проверки Ceph (OSD, PG, MON, место).",
     "settings": ["ceph_warn_minutes"]},
    {"id": "guest_down", "title": "Служебная ВМ остановлена", "severity": "critical", "severities": ["critical"],
     "description": "ВМ или контейнер включённого компонента Tulpar (DNS, AD, балансировщик, PBS, Kubernetes) "
                    "не запущен дольше порога «Недоступность узла или ВМ». ВМ, отключённые через "
                    "консоль (метка tulpar-disabled), не учитываются.", "settings": ["node_offline_minutes"]},
    {"id": "component_failed", "title": "Ошибка операции с компонентом", "severity": "critical",
     "severities": ["critical"],
     "description": "Последнее включение, отключение или повторное применение компонента завершилось "
                    "ошибкой (состояние «ошибка»). Повторите действие в разделе «Компоненты».", "settings": []},
    {"id": "check_failed", "title": "Периодическая проверка не пройдена", "severity": "warning",
     "severities": ["warning"],
     "description": "Последний запуск периодических проверок компонента (сценарий check/*) содержит "
                    "непройденные проверки; в сообщении — их идентификаторы (см. ПМИ).", "settings": []},
    {"id": "collector_error", "title": "Ошибка сбора данных мониторинга", "severity": "warning",
     "severities": ["warning", "critical"],
     "description": "Служба мониторинга не смогла получить часть данных (API EVI, ceph, отчёты узлов других "
                    "кластеров по SSH, запись в базу монитора): показатели могут быть неполными. Критично, если "
                    "кластер не отвечает вовсе (ни об узлах, ни о кворуме) дольше порога «Недоступность узла или "
                    "ВМ»: подтверждение тогда сбрасывается, и уведомление приходит снова.",
     "settings": ["node_offline_minutes"]},
    {"id": "update_stalled", "title": "Обновление площадки остановлено", "severity": "warning",
     "severities": ["warning", "critical"],
     "description": "Обновление узлов остановилось на ошибке, или его служба tulpar-update не работает. Пока оно "
                    "стоит, узел может оставаться в режиме обслуживания, а флаг noout Ceph — выставленным: тогда "
                    "Ceph не восстанавливает данные отказавших OSD. Критично, если noout, выставленный обновлением, "
                    "держится "
                    "дольше порога. На странице «Обновления» обновление продолжают, узел откатывают или исключают, "
                    "обновление закрывают.", "settings": ["update_stalled_minutes"]},
    # stage 20: the multi-controller (docs/STAGE20.md §6)
    {"id": "controller_failover", "title": "Контроллер переключился после отказа", "severity": "warning",
     "severities": ["warning"],
     "description": "Активный контроллер вышел из строя или потерял кворум, и роль взял резервный: консоль работает "
                    "на другом узле. Данные за последние секунды перед отказом могли не дойти до него — в журнале "
                    "аудита это видно по записи controller.takeover. Проверьте прежний узел. Оповещение держится "
                    "сутки; плановая передача роли его не вызывает.", "settings": []},
    {"id": "controller_standby_stale", "title": "Резервный контроллер отстаёт", "severity": "warning",
     "severities": ["warning"],
     "description": "Резервный контроллер не получает реплику состояния активного дольше порога «Отставание "
                    "резервного контроллера»: он не возьмёт роль при отказе, пока реплика не дойдёт. В сообщении — "
                    "возраст последней реплики и ошибка rsync или SSH.",
     "settings": ["controller_standby_stale_minutes"]},
    {"id": "controller_no_standby", "title": "Нет готового резервного контроллера", "severity": "critical",
     "severities": ["critical"],
     "description": "Ни один резервный контроллер не получил свежую реплику: при отказе узла активного контроллера "
                    "консоль, мониторинг и оповещения остановятся. Причина — в оповещениях «Резервный контроллер "
                    "отстаёт» или в остановленной службе реплики tulpar-controller-replica на активном узле.",
     "settings": ["controller_standby_stale_minutes"]},
    # stage 2: node reports (hardware.json, san.json, tuning.json — ozek.nodereports)
    {"id": "san_path_degraded", "title": "Деградация путей к СХД", "severity": "warning",
     "severities": ["warning", "critical"],
     "description": "У LUN multipath на узле меньше рабочих путей, чем storage.san.min_paths (по умолчанию 2), или "
                    "есть отказавший путь — дольше порога «Деградация путей к СХД». Критично, если у LUN не "
                    "осталось ни одного рабочего пути. В сообщении — LUN, число путей и отказавшие устройства.",
     "settings": ["san_path_minutes"]},
    {"id": "san_boot_not_multipath", "title": "Загрузка с СХД без multipath", "severity": "critical",
     "severities": ["warning", "critical"],
     "description": "Корневой раздел узла находится на LUN СХД, но работает без multipath (предупреждение: отказ "
                    "единственного пути остановит узел) или перевод на multipath завершился ошибкой (критично). "
                    "Не формируется, если в seed storage.san.boot_multipath: off.", "settings": []},
    {"id": "fc_port_down", "title": "Порт FC не в сети", "severity": "warning", "severities": ["warning"],
     "description": "Порт HBA Fibre Channel, который раньше был в сети, не в состоянии Online (Linkdown, Offline …) "
                    "дольше порога «Деградация путей к СХД». Неподключённые порты, ни разу не бывшие в сети, "
                    "оповещений не вызывают.", "settings": ["san_path_minutes"]},
    {"id": "hw_missing_driver", "title": "Устройство без драйвера", "severity": "warning", "severities": ["warning"],
     "description": "Узел сообщает устройство PCI, которому нужен драйвер ядра, но драйвер не загружен (сетевая "
                    "карта, контроллер хранения, HBA). В сообщении — адрес, модель и подсказка, что проверить.",
     "settings": ["hw_alerts"]},
    {"id": "hw_firmware_error", "title": "Ошибка загрузки микропрограммы", "severity": "warning",
     "severities": ["warning"],
     "description": "В журнале ядра текущей загрузки узла есть ошибки загрузки микропрограмм (firmware) устройств: "
                    "устройство может работать с ограничениями. Подсказка — в сообщении (обычно пакет "
                    "микропрограмм узла).", "settings": ["hw_alerts"]},
    {"id": "tuning_pending", "title": "Оптимизация не применена", "severity": "warning", "severities": ["warning"],
     "description": "Включённые правила оптимизации узла не применены (значение отличается, ждёт перезагрузки или "
                    "применение завершилось ошибкой) дольше порога «Неприменённая оптимизация». Примените компонент "
                    "«Оптимизация узлов» (раздел «Оптимизация узлов»).", "settings": ["tuning_pending_minutes"]},
    # stage 3: network fabric (fabric.json — ozek.nodereports)
    {"id": "fabric_tunnel_down", "title": "Сетевая фабрика: туннель WireGuard без рукопожатия", "severity": "warning",
     "severities": ["warning", "critical"],
     "description": "У туннеля WireGuard между узлами фабрики нет рукопожатия дольше порога «Сетевая фабрика: нет "
                    "рукопожатия WireGuard» (по умолчанию 300 с): трафик ВМ и сессии BGP между этими узлами не "
                    "идут. Критично, если у узла не осталось ни одного работающего туннеля — узел отрезан от "
                    "фабрики. В сообщении — узлы-соседи, их адреса и время последнего рукопожатия.",
     "settings": ["fabric_handshake_s"]},
    {"id": "fabric_bgp_down", "title": "Сетевая фабрика: сессия BGP не установлена", "severity": "warning",
     "severities": ["warning", "critical"],
     "description": "Сессия BGP EVPN узла с другим узлом кластера (между адресами loopback) не в состоянии "
                    "Established или отсутствует дольше порога «Сетевая фабрика: сессии BGP и VNI» (по умолчанию 2 "
                    "мин): узел не получает маршруты и MAC-адреса ВМ этого соседа. Критично, если у узла не "
                    "установлена ни одна сессия. Пока узел не может прочитать состояние BGP (нет vtysh), оповещение не "
                    "меняется.", "settings": ["fabric_minutes"]},
    {"id": "fabric_vni_missing", "title": "Сетевая фабрика: нет VNI на узле", "severity": "warning",
     "severities": ["warning"],
     "description": "На узле нет VNI (VNet фабрики или L3 VNI зоны), которые есть на других узлах кластера, дольше "
                    "порога «Сетевая фабрика: сессии BGP и VNI»: ВМ этих сетей на узле работать не будут. Примените "
                    "компонент SDN повторно (раздел «Сетевая фабрика»).", "settings": ["fabric_minutes"]},
    # 1.23.0 (защита кода): the node's packages no longer match the vendor's signed file list
    {"id": "integrity_broken", "title": "Целостность пакета нарушена", "severity": "critical",
     "severities": ["critical"],
     "description": "Файлы установленного пакета Tulpar на узле не совпадают с подписанным перечнем поставщика "
                    "(изменены, отсутствуют или лишние) — закрытые функции на узле выключаются. В сообщении — узел, "
                    "файл и что сделать: изменённый или пропавший файл восстанавливает переустановка пакета того "
                    "же выпуска из его файла (ISO выпуска, зеркало обновлений консоли), посторонний файл удаляют. "
                    "Проверка на узле — tulpar verify.",
     "settings": []},
    # 1.56.3: the base system updated the guests' firmware and the brand did not follow (tulpar.fwbrand «stale»)
    {"id": "vm_firmware_stale", "title": "Прошивка ВМ устарела", "severity": "warning", "severities": ["warning"],
     "description": "Платформа обновила прошивку ВМ (UEFI), а логотип Tulpar на неё не нанесён: ВМ загружаются с "
                    "прежней прошивкой, без исправлений обновления. Обычно пакет узла наносит логотип сам в конце "
                    "того же запуска обновления, поэтому оповещение поднимается, только если прошивка устарела "
                    "дольше 10 минут. В сообщении — узел и файлы прошивки; выполните на узле tulpar firmware brand "
                    "(проверка — tulpar firmware status). Работающие ВМ получат прошивку при следующем включении.",
     "settings": []},
]
# stage 5: the security journal and its forwarding (ozek.security)
RULES += [
    {"id": "audit_unavailable", "title": "Журнал безопасности недоступен или заполняется", "severity": "critical",
     "severities": ["warning", "critical"],
     "description": "Каталог журнала безопасности (/var/lib/tulpar/audit) недоступен для записи (критично: консоль "
                    "запрещает изменения, пока запись в журнал невозможна) или на его томе осталось меньше 5% или "
                    "1 ГиБ (предупреждение). Освободите место или увеличьте том.", "settings": []},
    {"id": "forward_failing", "title": "Пересылка журналов не работает", "severity": "warning",
     "severities": ["warning"],
     "description": "Приёмник журналов (syslog или HTTPS) не принимает записи дольше 10 минут: записи копятся и "
                    "будут отправлены после восстановления. В сообщении — приёмник и последняя ошибка "
                    "(«Безопасность → Пересылка журналов»).", "settings": []},
]
# stage 9: backup (docs/STAGE9.md §10), from the status the backup service of the console publishes
RULES += [
    {"id": "backup_job_failed", "title": "Задание резервного копирования EVI завершилось с ошибкой",
     "severity": "warning", "severities": ["warning"],
     "description": "Задача резервного копирования EVI за последние сутки завершилась с ошибкой (не все ВМ "
                    "скопированы). В сообщении — "
                    "кластер, узел, ответ EVI и ВМ, которые не скопированы; журнал задачи — «Задачи». Оповещение "
                    "снимается, когда эти ВМ скопированы позже (повтор — навык ИИ-дежурного, следующий запуск "
                    "задания) или когда неудачная задача старше суток.", "settings": []},
    {"id": "backup_stale", "title": "ВМ без свежей резервной копии", "severity": "warning",
     "severities": ["warning", "critical"],
     "description": "У ВМ, которую копирует задание EVI, нет копии новее backup.rpo_hours (по умолчанию 26 ч); "
                    "критично — вдвое дольше. Проверьте задание, хранилище копий и журнал задач.", "settings": []},
    {"id": "backup_copy_failed", "title": "Копирование на S3, диски или ленты не выполнено", "severity": "warning",
     "severities": ["warning"],
     "description": "Последний запуск копирования завершился ошибкой или частично: в сообщении — причина (цель "
                    "недоступна, нет диска набора, нет свободных лент, архив не читается).", "settings": []},
    {"id": "backup_tape_media", "title": "В пуле лент нет свободных носителей", "severity": "warning",
     "severities": ["warning"],
     "description": "Следующее копирование в пул не найдёт ленту: загрузите новые носители (штрихкоды пула) или "
                    "дождитесь истечения срока хранения наборов.", "settings": []},
    {"id": "backup_usb_rotation", "title": "Сменный диск не меняли", "severity": "warning", "severities": ["warning"],
     "description": "Копии набора дольше backup.rotate_days пишутся на один и тот же диск: отвезите его вне площадки "
                    "и подключите другой диск набора.", "settings": []},
    {"id": "backup_restore_test_failed", "title": "Проверка восстановлением не пройдена", "severity": "critical",
     "severities": ["critical"],
     "description": "Последняя проверка восстановлением не смогла восстановить или запустить ВМ из копии: копии "
                    "этой цели, возможно, не восстановимы. Причина — в сообщении и в «Резервное копирование → "
                    "Проверки».", "settings": []},
    {"id": "backup_key_not_exported", "title": "Ключ шифрования копий не выгружен вне площадки",
     "severity": "warning", "severities": ["warning"],
     "description": "Без ключа копии на S3, дисках и лентах не восстановить, если контроллер потерян. Выгрузите ключ "
                    "(«Резервное копирование → Ключ») и храните распечатку в сейфе.", "settings": []},
]
BACKUP_RULES = {r["id"] for r in RULES if r["id"].startswith("backup_")}
# stage 14: resource pools (docs/STAGE14.md §2.4), from the status the inventory service of the console publishes
RULES += [
    {"id": "pool_quota", "title": "Пул ресурсов у предела квоты", "severity": "warning",
     "severities": ["warning", "critical"],
     "description": "Пул ресурсов использует квоту (vCPU, память, диск или число гостей) на порог пула (по умолчанию "
                    "90 %) и больше — предупреждение; больше квоты — критично (гость создан или изменён в EVI в "
                    "обход консоли, или квота уменьшена). Увеличьте квоту или освободите ресурсы пула («Пулы "
                    "ресурсов»).", "settings": []},
]
POOL_STATUS_MAX_AGE = 3600
# stage 15: the autopilot of provisioning (docs/STAGE15.md §4), from servers.json of provisioning
RULES += [
    {"id": "provision_autopilot", "title": "Автопилот провиженинга остановился или ждёт решения",
     "severity": "warning", "severities": ["warning"],
     "description": "Сервер, который автопилот готовит к работе узлом: шаг не удался после всех попыток, "
                    "оборудование не прошло проверку и ждёт решения («Принять как есть» или «Проверить снова») или "
                    "шаг просрочен больше чем на 10 минут — автопилот не работает (выключен в seed или служба консоли "
                    "остановлена). Причина — в сообщении и в «Управление → Серверы»; сервер на паузе оповещений не "
                    "даёт.", "settings": []},
]
# stage 16: the AI on duty (docs/STAGE16.md §4), from the skill runs a person must take (snap["skills"])
RULES += [
    {"id": "skill_not_fixed", "title": "Навык ИИ-дежурного не помог", "severity": "critical",
     "severities": ["critical"],
     "description": "Навык ИИ-дежурного выполнил своё действие (или не смог его выполнить), а сигнал, ради которого он "
                    "работал, не снят. Нужен человек: страница «ИИ-дежурный» показывает, что навык проверил и сделал. "
                    "Оповещение снимается, когда сигнал проходит или следующий ход навыка исправляет неполадку; "
                    "подтверждение оповещения останавливает вызовы дежурных.", "settings": []},
]
# 1.17.0: the licence of the site (docs/STAGE17.md §3), from snap["licence"] (ozek.licensing.Status)
RULES += [
    {"id": "licence_expiring", "title": "Лицензия скоро закончится", "severity": "warning",
     "severities": ["warning", "critical"],
     "description": "До конца пробного периода или лицензий площадки осталось 90, 30 или 7 дней (за 7 дней — "
                    "критично). После конца — льготный срок 30 дней, затем бесплатная редакция (до 6 сокетов) или "
                    "только чтение. Ключ загружается в разделе «Лицензирование».", "settings": []},
    {"id": "licence_grace", "title": "Лицензия закончилась: льготный срок", "severity": "critical",
     "severities": ["critical"],
     "description": "Пробный период или лицензии закончились, идёт льготный срок: всё работает, оповещение "
                    "повторяется каждый день. После него площадка до 6 сокетов работает как бесплатная редакция, "
                    "больше — только чтение (HA, копии, мониторинг и дежурство останавливаются).", "settings": []},
    {"id": "licence_over", "title": "Сокетов больше, чем по лицензиям", "severity": "warning",
     "severities": ["warning"],
     "description": "Установлено больше процессорных сокетов, чем покрывают действующие лицензии: новые узлы и "
                    "развёртывание серверов ждут ключ, остальное работает.", "settings": []},
    {"id": "licence_clock", "title": "Часы контроллера расходятся со временем лицензии", "severity": "warning",
     "severities": ["warning"],
     "description": "Часы контроллера показывают время раньше, чем консоль уже видела (сроки лицензии считаются по "
                    "самому позднему времени), или впереди времени лицензии больше чем на сутки без синхронизации "
                    "(время лицензии догоняет часы медленно, лицензия, начинающаяся позже, ещё не действует). "
                    "Проверьте синхронизацию времени (NTP); часы верны без NTP — «ozek licence clock-reset».",
     "settings": []},
    {"id": "licence_suspension", "title": "HA и копии не переключены по лицензии", "severity": "warning",
     "severities": ["warning"],
     "description": "Монитор не смог выключить или вернуть ресурс HA или задание резервного копирования EVI при смене "
                    "режима лицензии (кластер не ответил, запрос отклонён). Попытка повторяется каждый цикл; имена — "
                    "в сообщении.", "settings": []},
]
LICENCE_RULES = {"licence_expiring", "licence_grace", "licence_over", "licence_clock", "licence_suspension"}
# 1.17.0 review: GSM (docs/STAGE17.md §7), from snap["gsm"] — the worker of ozek-monitor (ozek.gsm.service.Worker)
GSM_STUCK_S = 900
RULES += [
    {"id": "gsm_outbox_stuck", "title": "SMS не уходят", "severity": "warning", "severities": ["warning"],
     "description": "В очереди GSM есть SMS дольше 15 минут: модем, шлюз или провайдер не принимают их. Через час "
                    "SMS снимается с очереди, а уровень дежурства, который его ждал, отмечается неотправленным. "
                    "Ошибка — на странице «GSM».", "settings": []},
    {"id": "gsm_pin_locked", "title": "Приём оповещений по SMS закрыт", "severity": "warning",
     "severities": ["warning"],
     "description": "Пять неверных PIN в команде «принял» за час: приём по SMS для дежурного закрыт на час, а после "
                    "трёх таких часов за сутки — до смены PIN. Кто-то мог подбирать PIN с чужого номера: ответы "
                    "уходят на телефон дежурного.", "settings": []},
    # the audit of 1.18.0, EXT-08: a rotation that starts later, or a person on duty with no way to reach them, was
    # silent — the levels «to the person on duty» were marked done and called nobody
    {"id": "oncall_nobody", "title": "Дежурного некому или нечем вызвать", "severity": "warning",
     "severities": ["warning"],
     "description": "Дежурство включено, но оповещение сейчас никого не вызовет вовремя: по графику никто не дежурит "
                    "(график начинается позже) или у дежурного нет телефона, а Telegram выключен или не привязан. "
                    "Уровни «дежурному» тогда отмечаются выполненными, но никого не вызывают. Что именно — в "
                    "сообщении и на странице «Дежурство».", "settings": []},
]
# the rules of the commercial functions: not evaluated in the free edition (their alerts resolve)
PRO_RULES = {"san_path_degraded", "san_boot_not_multipath", "fc_port_down", "tuning_pending", "fabric_tunnel_down",
             "fabric_bgp_down", "fabric_vni_missing", "backup_job_failed", "backup_stale", "backup_copy_failed",
             "backup_tape_media", "backup_usb_rotation", "backup_restore_test_failed", "backup_key_not_exported",
             "provision_autopilot", "skill_not_fixed", "metrics_bgp_down", "metrics_wg_stale", "metrics_iscsi_down",
             "metrics_hoststore_down", "metrics_hoststore_degraded", "metrics_hoststore_capacity",
             "metrics_hoststore_unplaced", "gsm_outbox_stuck", "gsm_pin_locked", "oncall_nobody",
             "controller_failover", "controller_standby_stale", "controller_no_standby"}
# stage 6: rules over the TSDB (ozek.metrics.catalog.RULES, evaluated by ozek.metrics.rules)
RULES += METRIC_RULE_META
RULE_BY_ID = {r["id"]: r for r in RULES}
FORWARD_FAIL_S = 600
# rules evaluated from snap["node_reports"] and the report kind each one needs
NODE_RULES = {"san_path_degraded": "san", "san_boot_not_multipath": "san", "fc_port_down": "san",
              "hw_missing_driver": "hardware", "hw_firmware_error": "hardware", "tuning_pending": "tuning",
              "fabric_tunnel_down": "fabric", "fabric_bgp_down": "fabric", "fabric_vni_missing": "fabric",
              "integrity_broken": "integrity", "vm_firmware_stale": "integrity"}
FC_HISTORY_S = 90 * 86400
FW_STALE_HOLD_S = 600       # vm_firmware_stale: the brand follows the base system's update in the same apt run
SINCE_LOOKBACK_S = 7 * 86400   # how far back «с …» of the fabric alerts is searched in the raw samples


@dataclass
class Evaluation:
    conds: dict[tuple[str, str], dict] = field(default_factory=dict)
    unknown_rules: set[str] = field(default_factory=set)     # source missing: keep these alerts as they are
    unknown_keys: set[tuple[str, str]] = field(default_factory=set)
    unknown_prefixes: set[tuple[str, str]] = field(default_factory=set)   # (rule, key prefix): a source of many keys

    def add(self, rule: str, key: str, severity: str, message: str, title: str | None = None,
            causes: list[str] | None = None) -> None:
        """``causes``: the codes of the problems under one key (Ceph's checks), written into the message as
        «CODE: …» — a new one clears an acknowledgement (OPS-08)."""
        self.conds[(rule, key)] = {"rule": rule, "key": key, "severity": severity,
                                   "title": title or RULE_BY_ID[rule]["title"], "message": message[:2000],
                                   **({"causes": sorted(set(causes))} if causes else {})}


def run_start(points: list[tuple[int, float]], pred: Callable[[float], bool]) -> int | None:
    """Timestamp where the current run of samples satisfying ``pred`` began (None if the last one does not)."""
    if not points or not pred(points[-1][1]):
        return None
    start = points[-1][0]
    for ts, v in reversed(points):
        if not pred(v):
            break
        start = ts
    return start


def held_for(store, kind: str, key: str, metric: str, pred: Callable[[float], bool], seconds: float,
             now: float) -> bool:
    """``pred`` held for every stored sample during the last ``seconds`` (the current sample included)."""
    lookback = max(3600.0, seconds * 2 + 600)
    pts = store.samples(kind, key, metric, int(now - lookback), int(now))
    start = run_start(pts, pred)
    return start is not None and now - start >= seconds


def held_since(store, kind: str, key: str, metric: str, pred: Callable[[float], bool], seconds: float,
               now: float) -> int | None:
    """Start of the current run of samples satisfying ``pred`` when it has lasted ``seconds`` (else None); the run
    is searched up to SINCE_LOOKBACK_S back, so «с …» of a long incident is its real beginning."""
    if not held_for(store, kind, key, metric, pred, seconds, now):
        return None
    pts = store.samples(kind, key, metric, int(now - max(SINCE_LOOKBACK_S, seconds * 2)), int(now))
    return run_start(pts, pred)


def _comp_state(v: Any) -> tuple[str, str | None]:
    if isinstance(v, dict):
        return str(v.get("state") or "disabled"), v.get("error")
    return str(v or "disabled"), None


def _fmt_time(ts: float | None) -> str:
    return time.strftime("%d.%m.%Y %H:%M", time.localtime(ts)) if ts else "—"


def conditions(store, snap: dict, settings: dict, now: float, components: dict | None = None) -> Evaluation:
    """Conditions that hold now (pure: reads the snapshot, stored samples/check runs, settings)."""
    th = settings["thresholds"]
    ev = Evaluation()
    firing = store.alerts_firing()
    src = snap.get("sources") or {}
    res_ok = src.get("resources", "ok") == "ok"
    st_ok = src.get("status", "ok") == "ok"
    off_s = th["node_offline_minutes"] * 60

    # -- the controller's cluster: quorum, nodes, storages, Ceph
    _platform(ev, store, snap, th, now, firing)
    # -- the other clusters of the site, through their own APIs (OPS-04, the audit of 1.18.0)
    for name, part in sorted((snap.get("clusters") or {}).items()):
        if isinstance(part, dict):
            _other_cluster(ev, store, str(name), part, th, now, firing)

    # -- components and their guests
    states = {k: _comp_state(v) for k, v in (components or {}).items()}
    if components is None:
        ev.unknown_rules.add("component_failed")
    for name, (state, error) in states.items():
        if state == "failed":
            ev.add("component_failed", name, "critical",
                   f"Компонент «{name}» в состоянии «ошибка»: {error}" if error else
                   f"Компонент «{name}» в состоянии «ошибка».")
    for g in snap.get("guests") or []:
        comp = g.get("component")
        if not comp or g.get("template") or g.get("disabled"):
            continue
        if components is not None and states.get(comp, ("disabled", None))[0] != "enabled":
            continue
        key = f"{comp}:{g['vmid']}"
        status = g.get("status")
        if status == "running":
            continue
        if status in ("unknown", "", None):
            ev.unknown_keys.add(("guest_down", key))
            continue
        if held_for(store, "guest", str(g["vmid"]), "running", lambda v: v < 0.5, off_s, now):
            kind = "контейнер" if g.get("type") == "lxc" else "ВМ"
            ev.add("guest_down", key, "critical",
                   f"{kind} {g['vmid']} ({g.get('name') or '—'}) компонента «{comp}» на узле {g.get('node')} "
                   f"в состоянии «{status}» дольше {th['node_offline_minutes']} мин.")
        else:
            ev.unknown_keys.add(("guest_down", key))

    # -- periodic checks
    try:
        last = store.last_checks()
    except Exception:  # noqa: BLE001 - keep check alerts untouched when the store cannot be read
        last = None
        ev.unknown_rules.add("check_failed")
    for comp, run in (last or {}).items():
        if components is not None and comp != "cluster" and states.get(comp, ("disabled", None))[0] != "enabled":
            continue
        if run.get("failed"):
            ids = run.get("failed_ids") or [c.get("id") for c in run.get("checks") or []
                                            if c.get("status") == "failed"]
            ev.add("check_failed", comp, "warning",
                   f"Проверки компонента «{comp}» от {_fmt_time(run.get('ts'))}: не пройдено {run['failed']} из "
                   f"{run.get('total', 0)} — {', '.join(map(str, ids[:30]))}.")

    # -- node reports (stage 2)
    _node_reports(ev, store, snap.get("node_reports"), th, now, firing)

    # -- the security journal and its forwarding (stage 5)
    _security(ev, snap, now)

    # -- backup (stage 9)
    _backup(ev, snap, now)

    # -- resource pools (stage 14)
    _pools(ev, snap, now)

    # -- the autopilot of provisioning (stage 15)
    _provision(ev, snap, now)

    # -- the AI on duty (stage 16)
    _skills(ev, snap, now)

    # -- collector
    errors = snap.get("errors") or []
    if errors:
        # OPS-03 (the audit of 1.18.0): the whole cluster gone — no node, no quorum known — was a warning, and after its
        # acknowledgement silence. Past the node threshold it is critical: the escalation clears the acknowledgement.
        a = firing.get(("collector_error", "collector"))
        dark = not res_ok and not st_ok and a is not None and now - float(a.get("first_ts") or now) >= off_s
        problems = "; ".join(errors)
        if dark:
            ev.add("collector_error", "collector", "critical",
                   f"Кластер не отвечает монитору дольше {th['node_offline_minutes']} мин: нет данных ни об узлах, ни "
                   f"о кворуме. Не удалось получить данные: {problems}")
        else:
            ev.add("collector_error", "collector", "warning", "Не удалось получить данные: " + problems)
    _metrics(ev, snap, now, firing)

    # -- the licence (1.17.0)
    _licence(ev, snap)

    # -- the rolling update (OPS-05)
    _update(ev, snap, now, th)
    _controller(ev, snap, now, th)
    _gsm(ev, snap)
    _oncall(ev, snap)
    return ev



def _platform(ev: Evaluation, store, snap: dict, th: dict, now: float, firing: dict,
              cluster: str | None = None) -> None:
    """Quorum, nodes, storages and Ceph of one cluster. ``cluster`` None — the controller's (the keys as before 1.19);
    another cluster of the site — its quorum, Ceph and shared storages under keys of their own (``cluster@<name>``,
    ``ceph@<name>``, ``storage:<name>/<storage>``); nodes and the storages of a node are named on the site anyway."""
    src = snap.get("sources") or {}
    res_ok = src.get("resources", "ok") == "ok"
    st_ok = src.get("status", "ok") == "ok"
    off_s = th["node_offline_minutes"] * 60
    ckey = "cluster" if cluster is None else f"cluster@{cluster}"
    cephkey = "ceph" if cluster is None else f"ceph@{cluster}"

    # -- cluster / nodes
    if not res_ok and not st_ok:
        ev.unknown_rules |= {"node_offline", "quorum_lost"}
    cl = snap.get("cluster") or {}
    if cl.get("quorate") is False:
        ev.add("quorum_lost", ckey, "critical",
               f"Кластер {cl.get('name') or ''} без кворума: в сети {cl.get('nodes_online', 0)} из "
               f"{cl.get('nodes_total', 0)} узлов.".replace("  ", " "))
    elif cl.get("quorate") is None and not st_ok:
        ev.unknown_rules.add("quorum_lost")
    if not res_ok:
        ev.unknown_rules |= {"rootfs_usage", "node_memory", "node_cpu", "storage_usage", "storage_unavailable",
                             "guest_down"}
    for n in snap.get("nodes") or []:
        name, key = n["name"], f"cluster:{n['name']}"
        st = n.get("status")
        if st == "offline":
            if held_for(store, "node", name, "online", lambda v: v < 0.5, off_s, now):
                ev.add("node_offline", key, "critical",
                       f"Узел {name} не в сети дольше {th['node_offline_minutes']} мин.")
            else:
                ev.unknown_keys.add(("node_offline", key))
        elif st != "online":
            ev.unknown_keys.add(("node_offline", key))
        has_stats = st == "online" and n.get("stats", (n.get("mem_total") or 0) > 0)
        if not has_stats:
            ev.unknown_keys |= {("rootfs_usage", key), ("node_memory", key), ("node_cpu", key)}
            continue
        rp = float(n.get("rootfs_pct") or 0)
        if rp >= th["rootfs_crit_pct"] or rp >= th["rootfs_warn_pct"]:
            sev = "critical" if rp >= th["rootfs_crit_pct"] else "warning"
            ev.add("rootfs_usage", key, sev, f"Корневой раздел узла {name} заполнен на {rp:.1f}% "
                   f"(порог {th['rootfs_crit_pct' if sev == 'critical' else 'rootfs_warn_pct']}%).")
        mp = float(n.get("mem_pct") or 0)
        if mp >= th["mem_warn_pct"]:
            ev.add("node_memory", key, "warning", f"Память узла {name} занята на {mp:.1f}% "
                   f"(порог {th['mem_warn_pct']}%).")
        cpu_s = th["cpu_warn_minutes"] * 60
        if float(n.get("cpu_pct") or 0) >= th["cpu_warn_pct"] and held_for(
                store, "node", name, "cpu_pct", lambda v: v >= th["cpu_warn_pct"], cpu_s, now):
            ev.add("node_cpu", key, "warning", f"Загрузка процессора узла {name} — {float(n['cpu_pct']):.0f}%, "
                   f"выше {th['cpu_warn_pct']}% дольше {th['cpu_warn_minutes']} мин.")

    # -- storages
    shared: dict[str, list[dict]] = {}
    for s in snap.get("storages") or []:
        if s.get("shared"):
            shared.setdefault(s["storage"], []).append(s)
        else:
            _storage_usage(ev, th, f"storage:{s['id']}", [s])
        key = f"storage:{s['id']}"
        if s.get("status") == "unavailable":
            if held_for(store, "storage", s["id"], "available", lambda v: v < 0.5, off_s, now):
                ev.add("storage_unavailable", key, "warning",
                       f"Хранилище {s['storage']} ({s.get('type') or '—'}) не активно на узле {s['node']} дольше "
                       f"{th['node_offline_minutes']} мин.")
            else:
                ev.unknown_keys.add(("storage_unavailable", key))
        elif s.get("status") != "available":
            ev.unknown_keys.add(("storage_unavailable", key))
    for name, items in shared.items():
        _storage_usage(ev, th, f"storage:{name}" if cluster is None else f"storage:{cluster}/{name}", items)

    # -- ceph
    ceph = snap.get("ceph")
    if src.get("ceph") == "error":
        ev.unknown_rules.add("ceph_health")
    elif ceph:
        health = ceph.get("health")
        checks = [c for c in ceph.get("checks") or [] if c.get("code")]
        # every code in the message — the causes of the alert are read back from it (OPS-08); the summaries of six
        details = "; ".join(f"{c['code']}: {c.get('summary') or ''}" if i < CEPH_SUMMARIES else f"{c['code']}: …"
                            for i, c in enumerate(checks))
        tail = f" {details}" if details else ""
        codes = [c["code"] for c in checks]
        if health == "HEALTH_ERR":
            ev.add("ceph_health", cephkey, "critical", f"Ceph: HEALTH_ERR.{tail}" if cluster is None else
                   f"Ceph кластера {cluster}: HEALTH_ERR.{tail}", causes=codes)
        elif health == "HEALTH_WARN":
            ongoing = ("ceph_health", cephkey) in firing  # e.g. HEALTH_ERR → HEALTH_WARN: same incident, lower level
            if ongoing or held_for(store, "ceph", cephkey, "health", lambda v: v >= 0.5,
                                   th["ceph_warn_minutes"] * 60, now):
                ev.add("ceph_health", cephkey, "warning", _ceph_warn(cluster, ongoing, th["ceph_warn_minutes"], tail),
                       causes=codes)
            else:
                ev.unknown_keys.add(("ceph_health", cephkey))


def _ceph_warn(cluster: str | None, ongoing: bool, ceph_warn_minutes: int, tail: str) -> str:
    if cluster is None:
        return f"Ceph в состоянии HEALTH_WARN дольше {ceph_warn_minutes} мин.{tail}" if not ongoing else \
            f"Ceph в состоянии HEALTH_WARN.{tail}"
    return f"Ceph кластера {cluster} в состоянии HEALTH_WARN дольше {ceph_warn_minutes} мин.{tail}" if not ongoing \
        else f"Ceph кластера {cluster} в состоянии HEALTH_WARN.{tail}"


def _of_cluster(key: str, cluster: str, members: set[str]) -> bool:
    """Is the alert key one of that cluster's (its quorum, Ceph, collector, shared storages, its nodes)?"""
    if key in (f"cluster@{cluster}", f"ceph@{cluster}", f"collector@{cluster}"):
        return True
    if key.startswith(f"storage:{cluster}/"):
        return True
    if key.startswith("cluster:"):
        return key.removeprefix("cluster:") in members
    if key.startswith("storage:") and "@" in key:
        return key.rpartition("@")[2] in members
    return False


def _other_cluster(ev: Evaluation, store, cluster: str, part: dict, th: dict, now: float, firing: dict) -> None:
    """OPS-04 (the audit of 1.18.0): another cluster of the site — the rules of the controller's cluster on its snapshot
    (``collect.collect_cluster``). What its snapshot lacks keeps that cluster's alerts as they are, never the alerts of
    the other clusters: the «unknown» of a whole rule is narrowed down to the keys of this cluster. ``pending`` — no
    answer yet since the monitor started: nothing changes. The collector's errors — ``collector@<name>``, critical
    once neither the nodes nor the quorum are known for longer than the threshold of a node offline."""
    members = {str(n) for n in part.get("members") or []}
    sub = Evaluation()
    pending = bool(part.get("pending"))
    if not pending:
        _platform(sub, store, part, th, now, firing, cluster)
    for rule, key in firing:
        if _of_cluster(key, cluster, members) and (pending or rule in sub.unknown_rules):
            ev.unknown_keys.add((rule, key))
    ev.conds.update(sub.conds)
    ev.unknown_keys |= sub.unknown_keys
    ev.unknown_prefixes |= sub.unknown_prefixes
    key = f"collector@{cluster}"
    errors = [str(e) for e in part.get("errors") or []]
    if pending:
        ev.unknown_keys.add(("collector_error", key))
        return
    if not errors:
        return
    src = part.get("sources") or {}
    a = firing.get(("collector_error", key))
    dark = src.get("resources") == "error" and src.get("status") == "error" and a is not None and \
        now - float(a.get("first_ts") or now) >= th["node_offline_minutes"] * 60
    problems = "; ".join(errors)
    node_offline_minutes = th["node_offline_minutes"]
    if dark:
        ev.add("collector_error", key, "critical",
               f"Кластер {cluster} не отвечает монитору дольше {node_offline_minutes} мин: нет данных ни об узлах, ни "
               f"о кворуме. Не удалось получить данные: {problems}")
    else:
        ev.add("collector_error", key, "warning", f"Кластер {cluster}: не удалось получить данные: {problems}")

def _gsm(ev: Evaluation, snap: dict) -> None:
    """GSM's alerts over ``snap["gsm"]`` (no GSM running: none, the alerts resolve)."""
    g = snap.get("gsm")
    if not isinstance(g, dict):
        return
    if int(g.get("oldest_s") or 0) > GSM_STUCK_S:
        minutes, queued, why = int(g["oldest_s"]) // 60, g.get("outbox"), g.get("error")
        ev.add("gsm_outbox_stuck", "gsm", "warning",
               f"SMS в очереди {minutes} мин (в очереди {queued}): {why}" if why else
               f"SMS в очереди {minutes} мин (в очереди {queued})")
    for user, kind in sorted((g.get("locked") or {}).items()):
        ev.add("gsm_pin_locked", f"user:{user}", "warning",
               f"Приём оповещений по SMS для {user} закрыт до смены PIN: неверный PIN трижды за сутки" if kind == "pin"
               else f"Приём оповещений по SMS для {user} закрыт на час: неверный PIN 5 раз")


def _oncall(ev: Evaluation, snap: dict) -> None:
    """Duty that would wake nobody now (EXT-08) over ``snap["oncall"]``: not read — the alert stays as it is."""
    oc = snap.get("oncall")
    if not isinstance(oc, dict):
        ev.unknown_rules.add("oncall_nobody")
        return
    holes = [str(h) for h in oc.get("holes") or []]
    if holes:
        ev.add("oncall_nobody", "oncall", "warning", "; ".join(holes[:5]))


def _licence(ev: Evaluation, snap: dict) -> None:
    """The licence's alerts over ``snap["licence"]``; in the free edition the commercial functions' alerts go (their
    functions stopped). No status — the licence's alerts stay as they are."""
    lic = snap.get("licence")
    if not isinstance(lic, dict) or not lic.get("mode"):
        ev.unknown_rules.update(LICENCE_RULES)
        return
    mode, left, warn = lic["mode"], lic.get("days_left"), lic.get("warn")
    what = "Пробный период" if mode == "trial" else "Лицензия"
    if mode == "grace":
        # one alert a day: the reminder is notified anew every day of the grace period
        ev.add("licence_grace", f"site:{lic.get('today')}", "critical",
               f"{lic.get('reason') or 'лицензия закончилась'}. Осталось дней льготного срока: {left}.")
    elif warn and mode in ("trial", "licensed", "over"):
        ev.add("licence_expiring", f"site:{warn}", "critical" if warn <= 7 else "warning",
               f"{what} кончается {lic.get('ends')} — осталось {left} дн. Загрузите ключ в разделе «Лицензирование».")
    if mode == "over":
        ev.add("licence_over", "site", "warning", f"{lic.get('reason')}.")
    if lic.get("clock_back"):
        ev.add("licence_clock", "site", "warning", "Часы контроллера отстают от времени, которое консоль уже видела.")
    elif lic.get("clock_ahead"):        # SUP-02: the other way — unsynchronized, the effective time lags behind
        ev.add("licence_clock", "site", "warning",
               f"Часы контроллера впереди времени лицензирования на {lic['clock_ahead']} дн. и не синхронизированы: "
               "настройте NTP или выполните «ozek licence clock-reset».")
    sus = lic.get("suspension") or {}
    if isinstance(sus, dict) and sus.get("errors"):     # 1.17.0 review: a restore that failed was silent
        failed = ", ".join((sus.get("failed") or [])[:10]) or "кластер не ответил"
        ev.add("licence_suspension", "site", "warning",
               f"HA и задания копий EVI не переключены по режиму лицензии: {failed} — повтор каждый цикл")
    if mode == "free":
        for key in [k for k in ev.conds if k[0] in PRO_RULES]:
            del ev.conds[key]
        ev.unknown_rules -= PRO_RULES
        ev.unknown_keys = {k for k in ev.unknown_keys if k[0] not in PRO_RULES}
        ev.unknown_prefixes = {k for k in ev.unknown_prefixes if k[0] not in PRO_RULES}


def _security(ev: Evaluation, snap: dict, now: float) -> None:
    au = snap.get("audit")
    if not isinstance(au, dict):
        ev.unknown_rules.add("audit_unavailable")
    elif not au.get("writable", True):
        ev.add("audit_unavailable", "audit", "critical",
               f"Журнал безопасности недоступен для записи ({au.get('error') or au.get('dir')}): изменения в консоли "
               f"запрещены.")
    elif au.get("free_bytes") is not None and (au["free_bytes"] < 1 << 30 or (au.get("free_pct") or 100) < 5):
        ev.add("audit_unavailable", "audit", "warning",
               f"На томе журнала безопасности ({au.get('dir')}) свободно {au['free_bytes'] / (1 << 30):.1f} ГиБ "
               f"({au.get('free_pct', 0):.1f}%).")
    fw = snap.get("forward")
    if not isinstance(fw, dict):
        ev.unknown_rules.add("forward_failing")
        return
    for name, st in fw.items():
        since = st.get("failing_since")
        if st.get("fails") and since and now - since >= FORWARD_FAIL_S:
            ev.add("forward_failing", f"forward:{name}", "warning",
                   f"Приёмник «{name}» не принимает записи с {_fmt_time(since)}: {st.get('last_error') or 'ошибка'}"
                   f" (попыток {st['fails']}); записи копятся и будут отправлены после восстановления.")


def _pools(ev: Evaluation, snap: dict, now: float) -> None:
    """``pool_quota`` over ``snap["inventory"]`` (the status of the console's inventory service). No status, an old
    one or a cluster not read — its alerts stay as they are."""
    from ..inventory import pools as P
    inv = snap.get("inventory")
    if not isinstance(inv, dict) or now - float(inv.get("time") or 0) > POOL_STATUS_MAX_AGE:
        ev.unknown_rules.add("pool_quota")
        return
    for cluster, c in sorted((inv.get("clusters") or {}).items()):
        if c.get("error"):
            ev.unknown_prefixes.add(("pool_quota", f"pool:{cluster}:"))
            continue
        for name, p in sorted((c.get("pools") or {}).items()):
            quota, usage = p.get("quota") or {}, p.get("usage") or {}
            limit = int(p.get("alert_pct") or 90)
            for k in P.KEYS:
                if not quota.get(k):
                    continue
                pct = 100.0 * float(usage.get(k) or 0) / float(quota[k])
                if pct < limit:
                    continue
                sev = "critical" if pct > 100.0 + 1e-9 else "warning"
                ev.add("pool_quota", f"pool:{cluster}:{name}:{k}", sev,
                       f"Пул «{name}» (кластер {cluster}): {P.TITLE[k]} {P.fmt(float(usage.get(k) or 0), k)} из "
                       f"{P.fmt(float(quota[k]), k)} — {pct:.0f} %" + (" (больше квоты)" if sev == "critical" else "")
                       + ".")


def _provision(ev: Evaluation, snap: dict, now: float) -> None:
    """``provision_autopilot`` over ``snap["provision"]`` (tulpar.autopilot.status). Not read — its alerts stay."""
    p = snap.get("provision")
    if not isinstance(p, dict) or now - float(p.get("time") or 0) > 3600:
        ev.unknown_rules.add("provision_autopilot")
        return
    for a in p.get("alerts") or []:
        ev.add("provision_autopilot", str(a["key"]), "warning", str(a["message"]))


def _skills(ev: Evaluation, snap: dict, now: float) -> None:
    """``skill_not_fixed`` over ``snap["skills"]`` (ozek.ai.duty.monitor_status): one alert per skill run a person
    must take, while its signal lasts. No status (or an old one) — its alerts stay as they are."""
    duty = ext.module("ozek.ai.duty")       # the AI on duty: a closed module (docs/STAGE17.md §4)
    conds = duty.alert_conditions(snap.get("skills"), now) if duty is not None else None
    if conds is None:
        ev.unknown_rules.add("skill_not_fixed")
        return
    for rule, key, severity, message in conds:
        ev.add(rule, key, severity, message)
    for key in duty.alert_unknown(snap.get("skills")):      # the patrol is old: neither raised anew nor cleared
        ev.unknown_keys.add((duty.SKILL_RULE_ID, key))


def _backup(ev: Evaluation, snap: dict, now: float) -> None:
    """Rules over ``snap["backup"]`` (the status of the console's backup service). No status → the alerts stay;
    the component off → none."""
    b = snap.get("backup")
    if not isinstance(b, dict) or now - float(b.get("time") or 0) > 3600:
        ev.unknown_rules |= BACKUP_RULES
        return
    if not b.get("enabled"):
        return
    for j in b.get("jobs_failed") or []:
        why = j.get("why") or {}
        failed = ", ".join(f"{v}" + (f" ({why[str(v)][:80]})" if why.get(str(v)) else "")
                           for v in (j.get("failed_vmids") or [])[:10])
        ev.add("backup_job_failed", f"backup:job:{j.get('cluster')}:{j.get('upid')}", "warning",
               f"Кластер {j.get('cluster')}, узел {j.get('node')}: задача резервного копирования от "
               f"{_fmt_time(j.get('starttime'))} — «{j.get('status')}»."
               + (f" Не скопированы ВМ: {failed}." if failed else ""))
    rpo = int(b.get("rpo_hours") or 0)
    for g in b.get("stale") or []:
        last = g.get("last")
        sev = "critical" if not last or now - last > 2 * rpo * 3600 else "warning"
        ev.add("backup_stale", f"backup:stale:{g.get('cluster')}:{g.get('vmid')}", sev,
               f"ВМ «{g.get('guest') or g.get('vmid')}» (кластер {g.get('cluster')}): последняя копия "
               f"{_fmt_time(last) if last else 'не найдена'}, допустимо не старше {rpo} ч.")
    for name, p in (b.get("policies") or {}).items():
        if p.get("enabled", True) and p.get("last_run") and not p.get("ok"):
            ev.add("backup_copy_failed", f"backup:copy:{name}", "warning",
                   f"Копирование «{name}» в «{p.get('target')}» от {_fmt_time(p.get('last_run'))}: "
                   f"{p.get('error') or 'ошибка'}. Последнее успешное — {_fmt_time(p.get('last_ok'))}.")
    for name, t in (b.get("tape") or {}).items():
        if t.get("scratch", 0) == 0:
            ev.add("backup_tape_media", f"backup:tape:{name}", "warning",
                   f"Пул «{name}»: свободных лент нет (носителей пула {t.get('media', 0)}).")
    rot = int(b.get("rotate_days") or 7)
    for name, u in (b.get("usb") or {}).items():
        since = u.get("same_disk_since")
        if since and now - since > rot * 86400:
            ev.add("backup_usb_rotation", f"backup:usb:{name}", "warning",
                   f"Набор «{name}»: копии пишутся на диск №{u.get('current')} с {_fmt_time(since)} — смените диск.")
    for name, t in (b.get("tests") or {}).items():
        if t.get("ok") is False:
            ev.add("backup_restore_test_failed", f"backup:test:{name}", "critical",
                   f"Проверка «{name}» от {_fmt_time(t.get('at'))}: {t.get('error') or 'не пройдена'}.")
    k = b.get("key") or {}
    if k.get("current") and not k.get("exported"):
        ev.add("backup_key_not_exported", "backup:key", "warning",
               f"Ключ {k['current']} не выгружен: без него копии вне площадки не восстановить.")


def _metrics(ev: Evaluation, snap: dict, now: float, firing: dict) -> None:
    """Conditions from the TSDB (snap["metrics"], ozek.metrics.rules.evaluate): a condition becomes an alert once
    it has held for its rule's duration (or right away when the alert already fires: a restarted monitor does not
    resolve and re-raise it). No TSDB answer → the metric alerts stay as they are."""
    m = snap.get("metrics")
    if not isinstance(m, dict):
        ev.unknown_rules.update(METRIC_RULE_IDS)
        return
    ev.unknown_rules.update(m.get("failed") or [])
    model = _model_nodes(snap)
    for c in m.get("conds") or []:
        if c.get("rule") not in METRIC_RULE_IDS:
            continue
        if c.get("gone") and model is not None and c.get("node") not in model:
            continue          # silent longer than the look-back and gone from the model: decommissioned, resolved
        if now - float(c.get("since") or now) >= float(c.get("for_s") or 0) or (c["rule"], c["key"]) in firing:
            ev.add(c["rule"], c["key"], c["severity"], c["message"], c.get("title"))


def _model_nodes(snap: dict) -> set[str] | None:
    """The nodes of the model in this snapshot (None: the monitor had no model to list them from)."""
    nodes = snap.get("model_nodes")
    return set(nodes) if isinstance(nodes, list) else None


def _key_node(key: str) -> str:
    """Node of a node-report alert key: ``san:<node>``, ``san:<node>:boot``, ``fc:<node>:<host>``, ``hw:<node>``,
    ``hw:<node>:firmware``, ``tuning:<node>``, ``sdn:<node>:wg|bgp|vni`` (fabric — component SDN),
    ``integrity:<node>[:<file>]``, ``vmfirmware:<node>``."""
    parts = key.split(":")
    return parts[1] if len(parts) > 1 else ""


def _fresh(part: Any) -> bool:
    return isinstance(part, dict) and not part.get("stale")


def _node_reports(ev: Evaluation, store, nr: Any, th: dict, now: float, firing: dict) -> None:
    """Rules of the node reports. A node whose report of the needed kind is missing or stale, or whose cluster could
    not be read, keeps its alerts as they are; a node removed from the model resolves them."""
    if not isinstance(nr, dict):
        ev.unknown_rules |= set(NODE_RULES)
        return
    san_s = float(th.get("san_path_minutes", 2)) * 60
    tun_s = float(th.get("tuning_pending_minutes", 30)) * 60
    hw_on = bool(th.get("hw_alerts", True))
    usable: dict[str, dict[str, bool]] = {}  # node -> rule -> its data is present, fresh and complete
    for c in (nr.get("clusters") or {}).values():
        ok = bool(c.get("ok"))
        for node, n in (c.get("nodes") or {}).items():
            hw = n.get("hardware")
            fresh = {k: ok and _fresh(n.get(k)) for k in ("san", "hardware", "tuning", "fabric", "integrity")}
            usable[node] = {rule: fresh[kind] for rule, kind in NODE_RULES.items()}
            # a source the node could not read (``complete`` of hardware.json) is no data for its rule
            usable[node]["hw_missing_driver"] = fresh["hardware"] and hw.get("missing") is not None
            usable[node]["hw_firmware_error"] = fresh["hardware"] and hw.get("firmware") is not None
            fab = n.get("fabric")
            if fresh["fabric"] and fab.get("managed"):  # BGP / EVPN state the node could not read (no vtysh)
                usable[node]["fabric_bgp_down"] = (fab.get("bgp") or {}).get("available") is True
                usable[node]["fabric_vni_missing"] = (fab.get("evpn") or {}).get("available") is True
            if not ok:
                continue
            if fresh["san"]:
                _san_rules(ev, store, node, n["san"], c, san_s, now, firing)
            if fresh["hardware"] and hw_on:
                _hw_rules(ev, node, hw)
            t = n.get("tuning")
            if fresh["tuning"] and t.get("pending"):
                key = f"tuning:{node}"
                if held_for(store, "tuning", node, "pending", lambda v: v >= 0.5, tun_s, now):
                    ev.add("tuning_pending", key, "warning", _tuning_text(node, t["pending"], th))
                else:
                    ev.unknown_keys.add(("tuning_pending", key))
            if fresh["fabric"] and fab.get("managed"):
                _fabric_rules(ev, store, node, fab, th, now)
            if fresh["integrity"]:
                _integrity_rules(ev, node, n["integrity"])
                _vm_firmware_rules(ev, node, n["integrity"], now)
    for (rule, key) in firing:
        if rule not in NODE_RULES or (rule.startswith("hw_") and not hw_on):  # switched off: resolve
            continue
        st = usable.get(_key_node(key))
        if st is not None and not st[rule]:  # node of the model without usable data: keep the alert
            ev.unknown_keys.add((rule, key))


_INTEGRITY_FILE = re.compile(r"(usr/lib/python3/dist-packages/\S+)")


def _integrity_file(problem: str) -> str:
    """The installed file a guard problem names (the problem itself when it names none)."""
    m = _INTEGRITY_FILE.search(problem)
    return m.group(1) if m else problem


def _integrity_rules(ev: Evaluation, node: str, doc: dict) -> None:
    """integrity_broken: one critical alert per (node, file) the node's verdict reports as broken. A clean verdict
    adds no key, so a node with a fresh clean report resolves its alerts."""
    if doc.get("ok") is not False:
        return
    problems = doc.get("problems") or []
    from tulpar.pkgfiles import remedy
    if not problems:                                   # broken but no file named: one alert for the node
        hint = remedy("", doc.get("release"))
        ev.add("integrity_broken", f"integrity:{node}", "critical",
               f"Целостность пакета нарушена на узле {node}. {hint}")
        return
    for p in problems:
        path = _integrity_file(p)
        hint = remedy(p, doc.get("release"))
        ev.add("integrity_broken", f"integrity:{node}:{path}", "critical",
               f"Целостность пакета нарушена на узле {node}: {path}. {hint}")


def _vm_firmware_rules(ev: Evaluation, node: str, doc: dict, now: float) -> None:
    """vm_firmware_stale: one warning a node whose guests' firmware the base system updated without the brand
    following. A report with nothing stale adds no key, so the alert resolves. 1.56.5: only after FW_STALE_HOLD_S
    since the node first saw it — the package's trigger brands an update at the end of the same apt run, a report taken
    in between is no alert (a node before 1.56.5 does not say since when: its report counts at once)."""
    stale = doc.get("vm_firmware_stale") or []
    since = doc.get("vm_firmware_stale_since")
    if stale and (since is None or now - float(since) >= FW_STALE_HOLD_S):
        ev.add("vm_firmware_stale", f"vmfirmware:{node}", "warning",
               f"Прошивка ВМ на узле {node} устарела ({', '.join(stale)}): платформа обновила её, а логотип Tulpar "
               f"не нанесён — ВМ загружаются с прежней прошивкой. Выполните на узле tulpar firmware brand.")


def _san_rules(ev: Evaluation, store, node: str, s: dict, c: dict, san_s: float, now: float, firing: dict) -> None:
    deg = s.get("degraded") or []
    key = f"san:{node}"
    if deg:
        if held_for(store, "san", node, "degraded", lambda v: v >= 0.5, san_s, now):
            sev = "critical" if any(d.get("severity") == "critical" for d in deg) else "warning"
            items = []
            for d in deg[:10]:
                what = f"{d['name']}" + (" — загрузочный LUN" if d.get("boot") else "")
                items.append(f"{what}: " + "; ".join(d.get("reasons") or [f"рабочих путей {d.get('usable')} из "
                                                                          f"{d.get('total')}"]))
            more = f" и ещё {len(deg) - 10}" if len(deg) > 10 else ""
            ev.add("san_path_degraded", key, sev, f"Узел {node}: деградация путей к СХД (нужно не меньше "
                   f"{c.get('min_paths', 2)} рабочих путей) — " + " | ".join(items) + more + ".")
        else:
            ev.unknown_keys.add(("san_path_degraded", key))
    b = s.get("boot") or {}
    if b.get("problem") and not (b.get("problem") == "warning" and c.get("boot_multipath") == "off"):
        wwid = f" (WWID {b['wwid']})" if b.get("wwid") else ""
        detail = f": {b['detail']}" if b.get("detail") else ""
        if b["problem"] == "critical":
            ev.add("san_boot_not_multipath", f"san:{node}:boot", "critical",
                   f"Узел {node}: перевод корневого раздела на multipath не удался{wwid}{detail}. Узел работает "
                   f"по одному пути — отказ этого пути остановит узел; см. «СХД (SAN)» и tulpar san boot-convert.")
        else:
            state = (b.get("badge") or ("", b.get("state") or ""))[1]
            todo = ("перезагрузите узел в окно обслуживания — после перезагрузки перевод проверяется автоматически"
                    if b.get("state") == "converted" else
                    "выполните на узле tulpar san boot-convert --plan, затем --yes в окно обслуживания")
            ev.add("san_boot_not_multipath", f"san:{node}:boot", "warning",
                   f"Узел {node}: корневой раздел на LUN СХД{wwid} работает без multipath (состояние: {state})"
                   f"{detail}. Отказ единственного пути остановит узел; {todo}.")
    for p in s.get("fc") or []:
        if p.get("online"):
            continue
        pkey = f"fc:{node}:{p['host']}"
        series = f"{node}:{p['host']}"
        if (("fc_port_down", pkey) in firing or _was_online(store, series, now)) and \
                held_for(store, "fc", series, "online", lambda v: v < 0.5, san_s, now):
            port, wwpn, state = p["host"], p.get("wwpn"), p.get("state") or "unknown"
            ev.add("fc_port_down", pkey, "warning",
                   f"Узел {node}: порт FC {port} (WWPN {wwpn}) в состоянии {state}, раньше был в сети. Проверьте "
                   f"кабель, модуль SFP и порт коммутатора фабрики; пути к LUN через этот порт недоступны." if wwpn
                   else f"Узел {node}: порт FC {port} в состоянии {state}, раньше был в сети. Проверьте кабель, модуль "
                        f"SFP и порт коммутатора фабрики; пути к LUN через этот порт недоступны.")
        else:
            ev.unknown_keys.add(("fc_port_down", pkey))


def _was_online(store, series: str, now: float) -> bool:
    """The FC port was Online at some point of the stored history (raw samples and hourly rollups, 90 days)."""
    try:
        pts = store.series("fc", series, "online", int(now - FC_HISTORY_S), int(now), max_points=500)
    except Exception:  # noqa: BLE001 - a store without the series API: no history
        return False
    return any(v > 0 for _ts, v in pts)


def _hw_rules(ev: Evaluation, node: str, hw: dict) -> None:
    missing = hw.get("missing")
    if missing:
        items = [f"{m['slot']} {m['name']}" + (f" [{m['ids']}]" if m.get("ids") else "") +
                 (f" — {m['text']}" if m.get("text") else "") for m in missing[:10]]
        hint = missing[0].get("hint") or ""
        ev.add("hw_missing_driver", f"hw:{node}", "warning",
               f"Узел {node}: устройства без драйвера — " + "; ".join(items) + (f". {hint}" if hint else "."))
    fw = hw.get("firmware")
    if fw:
        items = [(f"{x['driver']}: " if x.get("driver") else "") + x["text"] +
                 (f" ({x['file']})" if x.get("file") else "") for x in fw[:10]]
        hint = fw[0].get("hint") or ""
        ev.add("hw_firmware_error", f"hw:{node}:firmware", "warning",
               f"Узел {node}: ошибки загрузки микропрограмм — " + "; ".join(items) + (f". {hint}" if hint else "."))


def _tuning_text(node: str, pending: list[dict], th: dict) -> str:
    words = {"pending": "не применено", "reboot": "нужна перезагрузка", "failed": "ошибка"}
    items = []
    for r in pending[:12]:
        val = ""
        if r.get("change") and (not r.get("reason") or r.get("status") == "failed"):
            val = f" {r['change']}"  # a pending rule's reason from the node already names both values
        reason = f" ({r['reason']})" if r.get("reason") else ""
        items.append(f"{r['id']}: {words.get(r.get('status'), r.get('status'))}{val}{reason}")
    return (f"Узел {node}: правила оптимизации не применены дольше {th.get('tuning_pending_minutes', 30)} мин — "
            + "; ".join(items) + ". Примените компонент «Оптимизация узлов» (раздел «Оптимизация узлов»).")


def _secs(s: float) -> str:
    s = int(s)
    return f"{s // 60} мин" if s >= 60 and s % 60 == 0 else f"{s} с"


def _who(p: dict, addr_key: str) -> str:
    """«evi02 (10.250.1.2)», or whichever of the node name and the address is known."""
    node, addr = p.get("node"), p.get(addr_key)
    if node and addr:
        return f"{node} ({addr})"
    return str(node or addr or "?")


def _more(items: list, shown: int) -> str:
    return f" и ещё {len(items) - shown}" if len(items) > shown else ""


def _fabric_rules(ev: Evaluation, store, node: str, f: dict, th: dict, now: float) -> None:
    """fabric_tunnel_down / fabric_bgp_down / fabric_vni_missing of one node with a fresh, managed fabric report.
    Keys ``sdn:<node>:wg|bgp|vni`` (the fabric belongs to the component SDN)."""
    hs = float(th.get("fabric_handshake_s", 300))
    fab_s = float(th.get("fabric_minutes", 2)) * 60
    wg = f.get("wg")
    if isinstance(wg, dict) and wg.get("peers"):
        # the handshake age itself is the hold time; a peer that never shook hands must stay so for ``hs``
        peers = wg["peers"]
        working = [p for p in peers if p.get("age_s") is not None and p["age_s"] <= hs]
        old = [p for p in peers if p.get("age_s") is not None and p["age_s"] > hs]
        never = [p for p in peers if p.get("age_s") is None]
        since = held_since(store, "fabric", node, "wg_never", lambda v: v >= 0.5, hs, now) if never else None
        down = old + (never if since is not None else [])
        key = f"sdn:{node}:wg"
        if down:
            items = [_who(p, "endpoint") + (f": рукопожатий не было (наблюдается с {_fmt_time(since)})"
                                            if p.get("age_s") is None else
                                            f": последнее рукопожатие {_fmt_time(p.get('handshake'))}")
                     for p in down[:12]]
            text = (f"Узел {node}: туннели WireGuard фабрики без рукопожатия дольше {_secs(hs)} — "
                    + "; ".join(items) + _more(down, 12) + ".")
            if not working:
                text += " Работающих туннелей у узла не осталось: узел отрезан от фабрики."
            ev.add("fabric_tunnel_down", key, "warning" if working else "critical",
                   text + " Проверьте связь с адресами соседей по UDP (порт WireGuard), межсетевые экраны между "
                          "площадками и «tulpar fabric status» на узлах.")
        elif never:
            ev.unknown_keys.add(("fabric_tunnel_down", key))
    b = f.get("bgp")
    if isinstance(b, dict) and b.get("available") is True:
        peers = b.get("peers") or []
        down = [p for p in peers if not p.get("established")]
        missing = b.get("missing") or []
        key = f"sdn:{node}:bgp"
        if down or missing:
            since = held_since(store, "fabric", node, "bgp_down", lambda v: v >= 0.5, fab_s, now)
            if since is not None:
                items = [f"{_who(p, 'peer')}: {p.get('state') or 'unknown'}" for p in down[:12]] + \
                        [f"{_who(p, 'peer')}: сессии нет (сосед не настроен)" for p in missing[:12]]
                established = any(p.get("established") for p in peers)
                text = (f"Узел {node}: сессии BGP EVPN не установлены с {_fmt_time(since)} — " + "; ".join(items)
                        + _more(down, 12) + _more(missing, 12) + ".")
                if not established:
                    text += " Ни одна сессия узла не установлена: узел не получает маршруты фабрики."
                ev.add("fabric_bgp_down", key, "warning" if established else "critical",
                       text + " Проверьте туннели между узлами, службу frr и «vtysh -c 'show bgp l2vpn evpn "
                              "summary'» на узле.")
            else:
                ev.unknown_keys.add(("fabric_bgp_down", key))
    e = f.get("evpn")
    if isinstance(e, dict) and e.get("available") is True and e.get("missing"):
        key = f"sdn:{node}:vni"
        since = held_since(store, "fabric", node, "vni_missing", lambda v: v >= 0.5, fab_s, now)
        if since is not None:
            items = []
            for x in e["missing"][:20]:
                what = f"VNet {x['vnet']}" if x.get("vnet") else (f"L3, VRF {x['vrf']}" if x.get("vrf")
                                                                  else str(x.get("type") or "L2"))
                items.append(f"{x.get('vni')} ({what}; есть на {', '.join(x.get('on') or []) or '—'})")
            ev.add("fabric_vni_missing", key, "warning",
                   f"Узел {node}: нет VNI, которые есть на других узлах кластера, с {_fmt_time(since)} — "
                   + "; ".join(items) + _more(e["missing"], 20) + ". ВМ этих сетей на узле работать не будут: "
                   "примените компонент SDN повторно (раздел «Сетевая фабрика») и проверьте «tulpar fabric status» на "
                   "узле.")
        else:
            ev.unknown_keys.add(("fabric_vni_missing", key))


def _storage_usage(ev: Evaluation, th: dict, key: str, items: list[dict]) -> None:
    avail = [s for s in items if s.get("status") == "available" and (s.get("total") or 0) > 0]
    if not avail:
        ev.unknown_keys.add(("storage_usage", key))
        return
    s = max(avail, key=lambda x: float(x.get("used_pct") or 0))
    pct = float(s.get("used_pct") or 0)
    if pct < th["storage_warn_pct"]:
        return
    sev = "critical" if pct >= th["storage_crit_pct"] else "warning"
    where = "общее" if s.get("shared") else f"узел {s['node']}"
    ev.add("storage_usage", key, sev, f"Хранилище {s['storage']} ({where}) заполнено на {pct:.1f}% "
           f"(порог {th['storage_crit_pct' if sev == 'critical' else 'storage_warn_pct']}%).")


# what a stopped update holds (OPS-05): a message each — (noout of its own, a node in maintenance)
STALL_NOTES = {
    (True, True): "Ceph noout выставлен обновлением — данные отказавших OSD не восстанавливаются; узел в режиме "
                  "обслуживания.",
    (True, False): "Ceph noout выставлен обновлением — данные отказавших OSD не восстанавливаются.",
    (False, True): "Узел в режиме обслуживания.",
}


def _update(ev: Evaluation, snap: dict, now: float, th: dict) -> None:
    """OPS-05 (the audit of 1.18.0): a rolling update stopped — on an error, or its runner gone — is said; critical
    while the noout it set holds Ceph's recovery back past the threshold (it stood for days, seen on «Обновления»
    only). The key names the release: a new update is a new alert."""
    if (snap.get("sources") or {}).get("update") == "error":
        ev.unknown_rules.add("update_stalled")
        return
    u = snap.get("update")
    if not u or (u.get("state") != "failed" and u.get("runner")):
        return
    minutes = max(0, int((now - float(u.get("since") or now)) // 60))
    why = str(u.get("error") or "служба tulpar-update не работает: процесс прерван или узел контроллера "
                                "перезагружен вне обновления").rstrip(". ")
    note = STALL_NOTES.get((bool(u.get("noout")), bool(u.get("maintenance"))), "")
    release, node = u.get("release") or "?", u.get("node") or "—"
    held = bool(u.get("noout")) and minutes >= int(th["update_stalled_minutes"])
    if note:
        message = f"Обновление {release} стоит {minutes} мин на узле {node}: {why}. {note}"
    else:
        message = f"Обновление {release} стоит {minutes} мин на узле {node}: {why}."
    ev.add("update_stalled", f"update:{release}", "critical" if held else "warning", message)


CONTROLLER_RULES = ("controller_failover", "controller_standby_stale", "controller_no_standby")
FAILOVER_HOLD_S = 24 * 3600


def _controller(ev: Evaluation, snap: dict, now: float, th: dict) -> None:
    """Stage 20 (docs/STAGE20.md §6): a takeover after a failure (not a handover) — for a day; a standby whose
    replica is older than the threshold; no standby with a fresh one — critical: a failure now leaves the site
    without its console."""
    if (snap.get("sources") or {}).get("controller") == "error":
        ev.unknown_rules.update(CONTROLLER_RULES)
        return
    c = snap.get("controller")
    if not c:
        return
    epoch, active = int(c.get("epoch") or 0), c.get("active")
    last = c.get("last") or {}
    if last.get("from") and last.get("from") != last.get("node") and not last.get("planned") and \
            now - float(last.get("at") or 0) < FAILOVER_HOLD_S:
        ev.add("controller_failover", f"controller:{epoch}", "warning",
               f"Роль контроллера перешла с узла {last['from']} на {last['node']} после отказа (эпоха {epoch}). "
               f"Проверьте узел {last['from']}: вернувшись, он станет резервным.")
    limit = int(th["controller_standby_stale_minutes"]) * 60
    # the epoch began with its takeover: a standby has the first replica of it after a round of rsync (the first is
    # the longest) — until the threshold has passed, one without it is not behind yet (a handover is no alarm)
    young = now - float(last.get("at") or 0) <= limit
    standbys = [n for n in c.get("candidates") or [] if n != active]
    fresh = 0
    for name in standbys:
        row = (c.get("standbys") or {}).get(name) or {}
        error = row.get("error")
        if not row.get("ok_at") and young:
            fresh += 1
            continue
        if not row.get("ok_at"):
            if error:
                ev.add("controller_standby_stale", f"controller-standby:{name}", "warning",
                       f"Резервный контроллер {name} не получил реплику в эпохе {epoch}: {error}")
            else:
                ev.add("controller_standby_stale", f"controller-standby:{name}", "warning",
                       f"Резервный контроллер {name} не получил реплику в эпохе {epoch}")
            continue
        minutes = int(max(0.0, now - float(row["ok_at"])) // 60)
        if now - float(row["ok_at"]) <= limit:
            fresh += 1
        elif error:
            ev.add("controller_standby_stale", f"controller-standby:{name}", "warning",
                   f"Реплика на резервном контроллере {name} не обновлялась {minutes} мин: {error}")
        else:
            ev.add("controller_standby_stale", f"controller-standby:{name}", "warning",
                   f"Реплика на резервном контроллере {name} не обновлялась {minutes} мин")
    if standbys and not fresh:
        ev.add("controller_no_standby", "controller", "critical",
               f"Нет готового резервного контроллера: при отказе узла {active} роль принять некому")


CEPH_SUMMARIES = 6        # the checks of Ceph said in full in its alert; the others by their code
CAUSE_RE = re.compile(r"\b([A-Z][A-Z0-9_]{2,}):")


def causes_of(message: str) -> set[str]:
    """The codes a message names as «CODE: …» (Ceph's checks)."""
    return set(CAUSE_RE.findall(message))


def apply(store, ev: Evaluation, now: float, ack_s: float = 0.0) -> dict:
    """Write the evaluation into the store; returns {"fired", "resolved", "active"}. ``ack_s``: how long an
    acknowledgement lasts (0 — until the alert is resolved or escalates)."""
    fired: list[dict] = []
    resolved: list[dict] = []
    firing = store.alerts_firing()
    for (rule, key), a in firing.items():
        c = ev.conds.get((rule, key))
        if c is None:
            if rule in ev.unknown_rules or (rule, key) in ev.unknown_keys or \
                    any(rule == r and key.startswith(pre) for r, pre in ev.unknown_prefixes):
                continue
            r = store.alert_resolve(a["id"], now)
            if r:
                resolved.append(dict(r, event="resolved"))
            continue
        upd: dict[str, Any] = {"last_ts": int(now), "message": c["message"], "title": c["title"]}
        escalated = SEVERITY_LEVEL.get(c["severity"], 1) > SEVERITY_LEVEL.get(a["severity"], 1)
        # OPS-08: one key, another problem — an acknowledged HEALTH_WARN (noout set) hid the next one (an OSD down)
        if c.get("causes") and not set(c["causes"]) <= causes_of(a.get("message") or ""):
            escalated = True
        if c["severity"] != a["severity"]:
            upd["severity"] = c["severity"]
        if escalated:  # a new, worse situation: notify again, the old acknowledgement no longer applies
            upd.update(acked_by=None, acked_ts=None, ack_comment=None)
        elif ack_s > 0 and a.get("acked_by") and now - float(a.get("acked_ts") or now) >= ack_s:
            # OPS-08: an acknowledgement has its term — then the alert is unacknowledged again and the reminders of
            # «Повтор уведомлений» resume (acknowledged once, it was silent for as long as it stood)
            upd.update(acked_by=None, acked_ts=None, ack_comment=None)
        r = store.alert_update(a["id"], **upd)
        if escalated and r:
            fired.append(dict(r, event="escalated"))
    for (rule, key), c in ev.conds.items():
        if (rule, key) not in firing:
            fired.append(dict(store.alert_open(rule, key, c["severity"], c["title"], c["message"], now),
                              event="fired"))
    return {"fired": fired, "resolved": resolved, "active": store.alerts_active()}


def evaluate(store, snap: dict, settings: dict, now: float, components: dict | None = None) -> dict:
    """Evaluate every rule for ``snap`` (already written to ``store``) and update the alerts table.

    ``components``: lifecycle states ``{name: {"state": …, "error": …}}`` (or ``{name: "enabled"}``);
    None → component rules keep their current alerts and every Tulpar guest is expected to run.
    """
    ack_s = float(((settings or {}).get("notify") or {}).get("ack_hours") or 0) * 3600
    return apply(store, conditions(store, snap, settings, now, components), now, ack_s)

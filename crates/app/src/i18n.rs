//! All user-visible text, in Ukrainian and English (RingScan's pattern).
//!
//! Every string lives in one [`Strings`] table per language. A struct (not
//! a key → string map) makes a missing translation a compile error, so the
//! Ukrainian UI can never leak an English string. Text with numbers goes
//! through the helper methods on [`Tr`], which pick the right plural form
//! (Ukrainian has three: 1 пристрій, 2 пристрої, 5 пристроїв, via
//! `lanring_core::format::uk_plural`) and the number formatting of
//! `lanring_core::format` (no-break space thousands, decimal comma).
//!
//! The UI reads the active table through [`Tr`], a `Copy` handle created
//! once per frame from the language setting.

use std::net::Ipv4Addr;

use lanring_core::addr::Scope;
use lanring_core::host::{DeviceKind, HostState};
use lanring_core::{Lang, format};
use lanring_engine::{Note, Phase, Progress, StartError};

use crate::colors::KindGroup;
use crate::model::Counts;

/// The text of one language.
pub struct Strings {
    pub app_name: &'static str,
    pub this_pc: &'static str,
    pub gateway: &'static str,

    // Toolbar.
    pub panel_toggle_tip: &'static str,
    pub range_hint: &'static str,
    pub range_tip: &'static str,
    pub adapter_auto: &'static str,
    pub adapter_auto_tip: &'static str,
    pub adapter_other: &'static str,
    pub adapter_tip: &'static str,
    pub no_adapters: &'static str,
    pub scan: &'static str,
    pub scan_tip: &'static str,
    pub stop: &'static str,
    pub stop_tip: &'static str,
    pub search_hint: &'static str,
    pub search_tip: &'static str,
    pub clear_search_tip: &'static str,
    pub colors_type: &'static str,
    pub colors_state: &'static str,
    pub color_mode_tip: &'static str,
    pub export: &'static str,
    pub export_tip: &'static str,
    pub export_csv: &'static str,
    pub export_json: &'static str,

    // Settings.
    pub settings: &'static str,
    pub language: &'static str,
    pub lang_auto: &'static str,
    pub theme: &'static str,
    pub theme_system: &'static str,
    pub theme_light: &'static str,
    pub theme_dark: &'static str,
    pub ring_layout: &'static str,
    pub ring_layout_compact: &'static str,
    pub ring_layout_uniform: &'static str,
    pub ring_layout_compact_tip: &'static str,
    pub ring_layout_uniform_tip: &'static str,
    pub sec_probing: &'static str,
    pub probe_ports: &'static str,
    pub probe_ports_tip: &'static str,
    pub ports: &'static str,
    pub ports_empty: &'static str,
    pub reset: &'static str,
    pub ports_reset_tip: &'static str,
    pub resolve_names: &'static str,
    pub resolve_names_tip: &'static str,
    pub allow_public_dns: &'static str,
    pub allow_public_dns_tip: &'static str,
    pub gentle: &'static str,
    pub gentle_tip: &'static str,
    pub icmp_timeout: &'static str,
    pub tcp_timeout: &'static str,
    pub auto: &'static str,
    pub tcp_auto_tip: &'static str,
    pub sweep: &'static str,
    pub sec_devices: &'static str,
    pub show_offline: &'static str,
    pub flag_new: &'static str,
    pub scan_on_start: &'static str,
    pub scan_on_start_tip: &'static str,
    pub exclude: &'static str,
    pub exclude_hint: &'static str,
    pub exclude_tip: &'static str,
    pub support_menu: &'static str,
    pub about_menu: &'static str,

    // Left panel.
    pub no_network: &'static str,
    pub card_ip: &'static str,
    pub card_mac: &'static str,
    pub card_gateway: &'static str,
    pub card_dns: &'static str,
    pub scope_private: &'static str,
    pub scope_cgnat: &'static str,
    pub scope_link_local: &'static str,
    pub scope_public: &'static str,
    pub chip_all: &'static str,
    pub chip_online: &'static str,
    pub chip_new: &'static str,
    pub chip_offline: &'static str,
    pub mark_all_known: &'static str,
    pub mark_all_known_tip: &'static str,
    pub legend: &'static str,
    pub legend_empty: &'static str,
    pub state_online: &'static str,
    pub state_new: &'static str,
    pub state_unconfirmed: &'static str,
    /// The State legend's row of unconfirmed hosts (a group, plural).
    pub legend_unconfirmed: &'static str,
    pub state_offline: &'static str,
    pub known_networks: &'static str,
    pub known_network_tip: &'static str,
    pub support: &'static str,

    // Status bar.
    pub st_idle: &'static str,
    pub notes: &'static str,
    pub toggle_left_tip: &'static str,
    pub toggle_table_tip: &'static str,

    // Ring and table.
    pub ring_empty: &'static str,
    pub no_response: &'static str,
    /// The center disc's "back to the overview" hint while zoomed.
    pub ring_overview: &'static str,
    /// The tooltip of an overview block.
    pub ring_zoom_in_tip: &'static str,
    /// A locally administered (randomized) MAC in the tooltip.
    pub tip_private_mac: &'static str,
    pub columns: &'static str,
    pub col_state: &'static str,
    pub col_ip: &'static str,
    pub col_name: &'static str,
    pub col_custom: &'static str,
    pub col_mac: &'static str,
    pub col_vendor: &'static str,
    pub col_latency: &'static str,
    pub col_services: &'static str,
    pub col_first_seen: &'static str,
    pub col_last_seen: &'static str,
    pub new_pill: &'static str,
    pub seen_now: &'static str,
    pub table_empty: &'static str,
    pub table_no_match: &'static str,
    pub table_no_hosts: &'static str,
    pub rename_hint: &'static str,

    // Host menu.
    pub menu_open_web: &'static str,
    pub menu_rdp: &'static str,
    pub menu_ssh: &'static str,
    pub menu_shares: &'static str,
    pub menu_ping: &'static str,
    pub menu_wake: &'static str,
    pub menu_rename: &'static str,
    pub menu_copy: &'static str,
    pub menu_copy_ip: &'static str,
    pub menu_copy_mac: &'static str,
    pub menu_copy_name: &'static str,
    pub menu_copy_row: &'static str,
    pub menu_reprobe: &'static str,
    pub menu_no_probe: &'static str,
    pub menu_no_probe_tip: &'static str,
    pub menu_mark_known: &'static str,
    pub menu_forget: &'static str,

    // Dialogs.
    pub dlg_public_title: &'static str,
    pub dlg_large_title: &'static str,
    pub dlg_forget_title: &'static str,
    pub btn_scan_anyway: &'static str,
    pub btn_forget: &'static str,
    pub cancel: &'static str,
    pub close: &'static str,
    pub about_text: &'static str,
    pub about_licenses: &'static str,

    // Support.
    pub support_title: &'static str,
    pub support_text: &'static str,
    pub support_jar: &'static str,
    pub support_jar_sub: &'static str,
    pub support_usdt_warn: &'static str,
    pub support_btc_warn: &'static str,
    pub support_copy: &'static str,
    pub support_all: &'static str,

    // Toasts.
    pub toast_copied: &'static str,
    pub toast_busy: &'static str,
    pub toast_script_skipped: &'static str,
    /// A `--live` script tried to scan without an exclude list.
    pub toast_live_needs_exclude: &'static str,
    pub toast_script_no_scan: &'static str,
    pub toast_bad_range: &'static str,
    pub toast_bad_exclude: &'static str,
    /// A re-probe or launcher aimed at a host of the exclude list.
    pub toast_excluded: &'static str,
    pub toast_known_failed: &'static str,
    pub toast_not_known_yet: &'static str,
    pub toast_launch_failed: &'static str,
    pub toast_export_failed: &'static str,
    pub toast_open_link_failed: &'static str,
}

pub static UK: Strings = Strings {
    app_name: "LanRing",
    this_pc: "Цей ПК",
    gateway: "Шлюз",

    panel_toggle_tip: "Показати або сховати панель",
    range_hint: "Діапазон",
    range_tip: "Що сканувати: мережа (192.168.1.0/24), діапазон (192.168.1.10-50) або одна адреса. Порожнє поле — мережа адаптера",
    adapter_auto: "Авто",
    adapter_auto_tip: "Найкращий адаптер з підключенням до мережі",
    adapter_other: "Інші",
    adapter_tip: "Мережевий адаптер",
    no_adapters: "Адаптерів не знайдено",
    scan: "Сканувати",
    scan_tip: "Знайти пристрої в мережі (F5)",
    stop: "Зупинити",
    stop_tip: "Зупинити сканування (Esc)",
    search_hint: "Пошук",
    search_tip: "IP, ім'я, MAC, виробник, сервіс або заголовок сторінки (Ctrl+F)",
    clear_search_tip: "Очистити пошук (Esc)",
    colors_type: "Тип",
    colors_state: "Стан",
    color_mode_tip: "Розфарбування кільця: за типом пристрою або за станом",
    export: "Експорт",
    export_tip: "Зберегти таблицю у файл",
    export_csv: "Таблиця CSV",
    export_json: "JSON",

    settings: "Налаштування",
    language: "Мова",
    lang_auto: "Як у системі",
    theme: "Тема",
    theme_system: "Як у системі",
    theme_light: "Світла",
    theme_dark: "Темна",
    ring_layout: "Розкладка кільця",
    ring_layout_compact: "Компактна",
    ring_layout_uniform: "Рівномірна",
    ring_layout_compact_tip: "Пристрої отримують більше місця, порожні адреси стискаються у вузькі проміжки (порядок адрес зберігається)",
    ring_layout_uniform_tip: "Кожна адреса займає однаковий кут, як на шкалі",
    sec_probing: "Перевірка",
    probe_ports: "Перевіряти порти автоматично",
    probe_ports_tip: "Вимкніть, щоб лише знаходити пристрої та їхні імена",
    ports: "Порти",
    ports_empty: "Потрібен хоча б один порт",
    reset: "Скинути",
    ports_reset_tip: "Повернути 20 типових портів",
    resolve_names: "Визначати імена",
    resolve_names_tip: "NetBIOS, mDNS, UPnP і зворотний DNS",
    allow_public_dns: "Запитувати імена в DNS поза локальною мережею",
    allow_public_dns_tip: "Типово імена (PTR) запитуються лише в DNS-серверів у вашій мережі, щоб адреси пристроїв не потрапляли до провайдера",
    gentle: "Щадний режим",
    gentle_tip: "Повільніше й тихіше: менше пакетів за раз",
    icmp_timeout: "Тайм-аут ping",
    tcp_timeout: "Тайм-аут портів",
    auto: "Авто",
    tcp_auto_tip: "400 мс у локальній мережі, 800 мс за маршрутизатором",
    sweep: "Тривалість пошуку",
    sec_devices: "Пристрої",
    show_offline: "Показувати відомі пристрої, яких немає в мережі",
    flag_new: "Позначати нові пристрої",
    scan_on_start: "Сканувати під час запуску",
    scan_on_start_tip: "Лише приватні мережі",
    exclude: "Нічого не надсилати цим вузлам",
    exclude_hint: "IP, діапазони, CIDR або MAC через кому",
    exclude_tip: "Ці вузли не отримають жодного пакета; їх видно лише пасивно, з таблиці сусідів",
    support_menu: "Підтримати LanRing…",
    about_menu: "Про програму",

    no_network: "Мережу ще не визначено",
    card_ip: "IP",
    card_mac: "MAC",
    card_gateway: "Шлюз",
    card_dns: "DNS",
    scope_private: "Приватна",
    scope_cgnat: "CGNAT",
    scope_link_local: "Локальна",
    scope_public: "Публічна",
    chip_all: "Усі",
    chip_online: "У мережі",
    chip_new: "Нові",
    chip_offline: "Не в мережі",
    mark_all_known: "Позначити всі як відомі",
    mark_all_known_tip: "Нові пристрої стануть відомими й більше не позначатимуться",
    legend: "Позначення",
    legend_empty: "Пристроїв ще немає",
    state_online: "У мережі",
    state_new: "Новий",
    state_unconfirmed: "Не підтверджено",
    legend_unconfirmed: "Непідтверджені",
    state_offline: "Не в мережі",
    known_networks: "Відомі мережі",
    known_network_tip: "Підставити цю мережу в поле діапазону",
    support: "Підтримати",

    st_idle: "Ще не скановано",
    notes: "Примітки",
    toggle_left_tip: "Показати або сховати ліву панель",
    toggle_table_tip: "Показати або сховати таблицю",

    ring_empty: "Натисніть «Сканувати», щоб побачити мережу",
    no_response: "немає відповіді",
    ring_overview: "Огляд",
    ring_zoom_in_tip: "Натисніть, щоб наблизити",
    tip_private_mac: "приватна (випадкова) адреса",
    columns: "Стовпці",
    col_state: "Стан",
    col_ip: "IP",
    col_name: "Ім'я",
    col_custom: "Своє ім'я",
    col_mac: "MAC",
    col_vendor: "Виробник",
    col_latency: "Затримка",
    col_services: "Сервіси",
    col_first_seen: "Уперше",
    col_last_seen: "Востаннє",
    new_pill: "новий",
    seen_now: "зараз",
    table_empty: "Натисніть «Сканувати», щоб знайти пристрої",
    table_no_match: "Жоден пристрій не відповідає фільтру",
    table_no_hosts: "Пристроїв не знайдено",
    rename_hint: "Ім'я пристрою",

    menu_open_web: "Відкрити в браузері",
    menu_rdp: "Віддалений робочий стіл",
    menu_ssh: "SSH",
    menu_shares: "Відкрити спільні папки",
    menu_ping: "Ping у консолі",
    menu_wake: "Увімкнути (Wake-on-LAN)",
    menu_rename: "Перейменувати…",
    menu_copy: "Копіювати",
    menu_copy_ip: "IP-адресу",
    menu_copy_mac: "MAC-адресу",
    menu_copy_name: "Ім'я",
    menu_copy_row: "Рядок таблиці",
    menu_reprobe: "Перевірити ще раз",
    menu_no_probe: "Не перевіряти",
    menu_no_probe_tip: "Лише ping: без імен, портів і заголовків сторінок",
    menu_mark_known: "Позначити як відомий",
    menu_forget: "Забути…",

    dlg_public_title: "Сканувати не приватну мережу?",
    dlg_large_title: "Сканувати великий діапазон?",
    dlg_forget_title: "Забути пристрій?",
    btn_scan_anyway: "Однаково сканувати",
    btn_forget: "Забути",
    cancel: "Скасувати",
    close: "Закрити",
    about_text: "Швидкий сканер локальної мережі для Windows. Без встановлення, без прав адміністратора, без запитів в інтернет.",
    about_licenses: "Ліцензія MIT. Використано eframe/egui, wgpu, serde, qrcodegen, rfd, png (MIT або Apache-2.0).",

    support_title: "Підтримати LanRing",
    support_text: "LanRing безкоштовний і з відкритим кодом. Якщо він вам допоміг, можна підтримати розробку.",
    support_jar: "Банка Monobank",
    support_jar_sub: "Картка, Apple Pay, Google Pay з будь-якої країни",
    support_usdt_warn: "Лише мережа TRON (TRC-20)",
    support_btc_warn: "Лише мережа Bitcoin",
    support_copy: "Копіювати адресу",
    support_all: "Усі способи на GitHub",

    toast_copied: "Скопійовано",
    toast_busy: "Дочекайтеся завершення сканування",
    toast_script_skipped: "Пропущено в режимі сценарію",
    toast_live_needs_exclude: "Сценарій у справжній мережі сканує лише зі списком винятків",
    toast_script_no_scan: "Справжнє сканування в режимі сценарію вимкнено",
    toast_bad_range: "Неправильний діапазон",
    toast_bad_exclude: "Виправте список винятків у налаштуваннях",
    toast_excluded: "Цей вузол у списку винятків: йому нічого не надсилається",
    toast_known_failed: "Не вдалося зберегти відомі пристрої",
    toast_not_known_yet: "Дочекайтеся завершення сканування: пристрій ще не запам'ятовано",
    toast_launch_failed: "Не вдалося запустити",
    toast_export_failed: "Не вдалося зберегти файл",
    toast_open_link_failed: "Не вдалося відкрити посилання",
};

pub static EN: Strings = Strings {
    app_name: "LanRing",
    this_pc: "This PC",
    gateway: "Gateway",

    panel_toggle_tip: "Show or hide the panel",
    range_hint: "Range",
    range_tip: "What to scan: a network (192.168.1.0/24), a range (192.168.1.10-50) or one address. Empty: the adapter's network",
    adapter_auto: "Auto",
    adapter_auto_tip: "The best adapter with a network connection",
    adapter_other: "Other",
    adapter_tip: "Network adapter",
    no_adapters: "No adapters found",
    scan: "Scan",
    scan_tip: "Find the devices on the network (F5)",
    stop: "Stop",
    stop_tip: "Stop scanning (Esc)",
    search_hint: "Search",
    search_tip: "IP, name, MAC, vendor, service or page title (Ctrl+F)",
    clear_search_tip: "Clear search (Esc)",
    colors_type: "Type",
    colors_state: "State",
    color_mode_tip: "Ring colors: by device type or by state",
    export: "Export",
    export_tip: "Save the table to a file",
    export_csv: "CSV spreadsheet",
    export_json: "JSON",

    settings: "Settings",
    language: "Language",
    lang_auto: "System default",
    theme: "Theme",
    theme_system: "System default",
    theme_light: "Light",
    theme_dark: "Dark",
    ring_layout: "Ring layout",
    ring_layout_compact: "Compact",
    ring_layout_uniform: "Uniform",
    ring_layout_compact_tip: "Devices get room, empty addresses shrink to thin gaps (the address order stays)",
    ring_layout_uniform_tip: "Every address takes the same angle, like a dial",
    sec_probing: "Probing",
    probe_ports: "Probe ports automatically",
    probe_ports_tip: "Switch off to find devices and their names only",
    ports: "Ports",
    ports_empty: "At least one port is needed",
    reset: "Reset",
    ports_reset_tip: "Back to the 20 default ports",
    resolve_names: "Resolve names",
    resolve_names_tip: "NetBIOS, mDNS, UPnP and reverse DNS",
    allow_public_dns: "Look up names with DNS servers outside the LAN",
    allow_public_dns_tip: "By default names (PTR) are only asked of DNS servers on your network, so your devices' addresses never reach your provider",
    gentle: "Gentle mode",
    gentle_tip: "Slower and quieter: fewer packets at once",
    icmp_timeout: "Ping timeout",
    tcp_timeout: "Port timeout",
    auto: "Auto",
    tcp_auto_tip: "400 ms on the local network, 800 ms behind a router",
    sweep: "Discovery time",
    sec_devices: "Devices",
    show_offline: "Show remembered devices that are offline",
    flag_new: "Mark new devices",
    scan_on_start: "Scan when LanRing starts",
    scan_on_start_tip: "Private networks only",
    exclude: "Never send anything to these hosts",
    exclude_hint: "IPs, ranges, CIDRs or MACs, separated by commas",
    exclude_tip: "These hosts get no packet at all; they only show up passively, from the neighbor table",
    support_menu: "Support LanRing…",
    about_menu: "About",

    no_network: "No network yet",
    card_ip: "IP",
    card_mac: "MAC",
    card_gateway: "Gateway",
    card_dns: "DNS",
    scope_private: "Private",
    scope_cgnat: "CGNAT",
    scope_link_local: "Link-local",
    scope_public: "Public",
    chip_all: "All",
    chip_online: "Online",
    chip_new: "New",
    chip_offline: "Offline",
    mark_all_known: "Mark all known",
    mark_all_known_tip: "The new devices become known and are no longer marked",
    legend: "Legend",
    legend_empty: "No devices yet",
    state_online: "Online",
    state_new: "New",
    state_unconfirmed: "Unconfirmed",
    legend_unconfirmed: "Unconfirmed",
    state_offline: "Offline",
    known_networks: "Known networks",
    known_network_tip: "Put this network into the range field",
    support: "Support",

    st_idle: "Not scanned yet",
    notes: "Notes",
    toggle_left_tip: "Show or hide the left panel",
    toggle_table_tip: "Show or hide the table",

    ring_empty: "Press Scan to see your network",
    no_response: "no response",
    ring_overview: "Overview",
    ring_zoom_in_tip: "Click to zoom in",
    tip_private_mac: "private (random) address",
    columns: "Columns",
    col_state: "State",
    col_ip: "IP",
    col_name: "Name",
    col_custom: "Custom name",
    col_mac: "MAC",
    col_vendor: "Vendor",
    col_latency: "Latency",
    col_services: "Services",
    col_first_seen: "First seen",
    col_last_seen: "Last seen",
    new_pill: "new",
    seen_now: "now",
    table_empty: "Press Scan to find the devices on your network",
    table_no_match: "No device matches the filter",
    table_no_hosts: "No devices found",
    rename_hint: "Device name",

    menu_open_web: "Open in browser",
    menu_rdp: "Remote Desktop",
    menu_ssh: "SSH",
    menu_shares: "Open shares",
    menu_ping: "Ping in a console",
    menu_wake: "Wake up (Wake-on-LAN)",
    menu_rename: "Rename…",
    menu_copy: "Copy",
    menu_copy_ip: "IP address",
    menu_copy_mac: "MAC address",
    menu_copy_name: "Name",
    menu_copy_row: "Table row",
    menu_reprobe: "Probe again",
    menu_no_probe: "Don't probe",
    menu_no_probe_tip: "Ping only: no names, ports or page titles",
    menu_mark_known: "Mark as known",
    menu_forget: "Forget…",

    dlg_public_title: "Scan a network that is not private?",
    dlg_large_title: "Scan a large range?",
    dlg_forget_title: "Forget this device?",
    btn_scan_anyway: "Scan anyway",
    btn_forget: "Forget",
    cancel: "Cancel",
    close: "Close",
    about_text: "A fast LAN scanner for Windows. No installer, no administrator rights, no internet requests.",
    about_licenses: "MIT license. Built with eframe/egui, wgpu, serde, qrcodegen, rfd and png (MIT or Apache-2.0).",

    support_title: "Support LanRing",
    support_text: "LanRing is free and open source. If it helped you, you can support its development.",
    support_jar: "Monobank jar",
    support_jar_sub: "Card, Apple Pay, Google Pay - any country",
    support_usdt_warn: "Only the TRON (TRC-20) network",
    support_btc_warn: "Only the Bitcoin network",
    support_copy: "Copy address",
    support_all: "All options on GitHub",

    toast_copied: "Copied",
    toast_busy: "Wait until the scan finishes",
    toast_script_skipped: "Skipped in script mode",
    toast_live_needs_exclude: "A script on the real network scans only with an exclude list",
    toast_script_no_scan: "Real scans are off in script mode",
    toast_bad_range: "Not a valid range",
    toast_bad_exclude: "Fix the exclude list in the settings",
    toast_excluded: "This host is on the exclude list: nothing is sent to it",
    toast_known_failed: "Could not save the known devices",
    toast_not_known_yet: "Wait until the scan finishes: the device is not remembered yet",
    toast_launch_failed: "Could not start",
    toast_export_failed: "Could not save the file",
    toast_open_link_failed: "Could not open the link",
};

/// Handle to the active language: the string table plus number helpers.
#[derive(Clone, Copy)]
pub struct Tr {
    pub lang: Lang,
    pub s: &'static Strings,
}

impl Tr {
    pub fn new(lang: Lang) -> Tr {
        Tr {
            lang,
            s: match lang {
                Lang::Uk => &UK,
                Lang::En => &EN,
            },
        }
    }

    fn uk(&self) -> bool {
        self.lang == Lang::Uk
    }

    /// `1 234` (no-break space) / `1,234`.
    pub fn count(&self, n: u64) -> String {
        format::count(n, self.lang)
    }

    /// "N noun" with the right plural form.
    fn counted(&self, n: u64, uk: [&str; 3], en: [&str; 2]) -> String {
        let word = match self.lang {
            Lang::Uk => uk[format::uk_plural(n)],
            Lang::En => en[usize::from(n != 1)],
        };
        format!("{} {}", self.count(n), word)
    }

    pub fn n_devices(&self, n: u64) -> String {
        self.counted(
            n,
            ["пристрій", "пристрої", "пристроїв"],
            ["device", "devices"],
        )
    }

    pub fn n_ports(&self, n: u64) -> String {
        self.counted(n, ["порт", "порти", "портів"], ["port", "ports"])
    }

    pub fn n_entries(&self, n: u64) -> String {
        self.counted(n, ["запис", "записи", "записів"], ["entry", "entries"])
    }

    pub fn n_notes(&self, n: u64) -> String {
        self.counted(n, ["примітка", "примітки", "приміток"], ["note", "notes"])
    }

    pub fn n_addresses(&self, n: u64) -> String {
        self.counted(n, ["адреса", "адреси", "адрес"], ["address", "addresses"])
    }

    pub fn n_new(&self, n: u64) -> String {
        self.counted(n, ["новий", "нові", "нових"], ["new", "new"])
    }

    /// "12.5 ms" / "12,5 мс".
    pub fn latency(&self, ms: f32) -> String {
        format::latency_ms(ms, self.lang)
    }

    /// "1000 ms" / "1000 мс" (settings sliders).
    pub fn millis(&self, ms: u32) -> String {
        if self.uk() {
            format!("{ms} мс")
        } else {
            format!("{ms} ms")
        }
    }

    /// Seconds with one decimal: "6.4 s" / "6,4 с".
    pub fn secs(&self, ms: u64) -> String {
        let v = format!("{:.1}", ms as f64 / 1000.0);
        if self.uk() {
            format!("{} с", v.replace('.', ","))
        } else {
            format!("{v} s")
        }
    }

    /// A duration estimate: "35 s" / "4 min".
    pub fn eta(&self, ms: u64) -> String {
        let s = ms.div_ceil(1000);
        match (s < 120, self.uk()) {
            (true, true) => format!("{s} с"),
            (true, false) => format!("{s} s"),
            (false, true) => format!("{} хв", s.div_ceil(60)),
            (false, false) => format!("{} min", s.div_ceil(60)),
        }
    }

    /// "3 h ago" / "3 год тому".
    pub fn ago(&self, seconds: i64) -> String {
        format::ago(seconds, self.lang)
    }

    /// Compact date for table cells: "12.03.2024" / "2024-03-12"; takes a
    /// local time (`platform::local_time` of a unix time).
    pub fn short_date(&self, local: i64) -> String {
        if local <= 0 {
            return "—".into();
        }
        let (y, m, d) = civil_from_days(local.div_euclid(86_400));
        if self.uk() {
            format!("{d:02}.{m:02}.{y}")
        } else {
            format!("{y}-{m:02}-{d:02}")
        }
    }

    /// "Scanning… 62%" (the ring's center while a scan runs).
    pub fn scanning_percent(&self, ratio: f64) -> String {
        let p = format::percent(ratio.clamp(0.0, 1.0), self.lang);
        let p = p.replace(".0", "").replace(",0", "");
        if self.uk() {
            format!("Сканування… {p}")
        } else {
            format!("Scanning… {p}")
        }
    }

    /// The word under the big number in the ring's center.
    pub fn online_word(&self, _n: u64) -> &'static str {
        if self.uk() {
            "у мережі"
        } else {
            "online"
        }
    }

    /// "Showing 3 of 39" (the status bar while a filter is active).
    pub fn shown_of(&self, n: u64, total: u64) -> String {
        if self.uk() {
            format!("Показано {} з {}", self.count(n), self.count(total))
        } else {
            format!("Showing {} of {}", self.count(n), self.count(total))
        }
    }

    /// "37 online · 3 new · 214 no response" (the status bar).
    pub fn counts_line(&self, c: Counts) -> String {
        let mut parts = vec![if self.uk() {
            format!("{} у мережі", self.count(u64::from(c.online)))
        } else {
            format!("{} online", self.count(u64::from(c.online)))
        }];
        if c.new > 0 {
            parts.push(self.n_new(u64::from(c.new)));
        }
        if c.unconfirmed > 0 {
            parts.push(if self.uk() {
                format!("{} не підтверджено", self.count(u64::from(c.unconfirmed)))
            } else {
                format!("{} unconfirmed", self.count(u64::from(c.unconfirmed)))
            });
        }
        if c.offline > 0 {
            parts.push(if self.uk() {
                format!("{} не в мережі", self.count(u64::from(c.offline)))
            } else {
                format!("{} offline", self.count(u64::from(c.offline)))
            });
        }
        parts.push(if self.uk() {
            format!("{} без відповіді", self.count(u64::from(c.no_response)))
        } else {
            format!("{} no response", self.count(u64::from(c.no_response)))
        });
        parts.join(" · ")
    }

    /// The status bar while a scan runs: "Discovering… 1.2 s", "Probing
    /// ports 412/800".
    pub fn phase_text(&self, p: Option<Progress>, elapsed_s: f64) -> String {
        let el = self.secs((elapsed_s.max(0.0) * 1000.0) as u64);
        let Some(p) = p else {
            return if self.uk() {
                format!("Підготовка… {el}")
            } else {
                format!("Preparing… {el}")
            };
        };
        let n = format!(
            "{}/{}",
            self.count(u64::from(p.done)),
            self.count(u64::from(p.total))
        );
        match (p.phase, self.uk()) {
            (Phase::Preparing, true) => format!("Підготовка… {el}"),
            (Phase::Preparing, false) => format!("Preparing… {el}"),
            (Phase::Sweep, true) => format!("Пошук пристроїв… {el}"),
            (Phase::Sweep, false) => format!("Discovering… {el}"),
            (Phase::Confirm, true) => format!("Підтвердження… {el}"),
            (Phase::Confirm, false) => format!("Confirming… {el}"),
            (Phase::Names, true) => format!("Імена {n}"),
            (Phase::Names, false) => format!("Resolving names {n}"),
            (Phase::Ports, true) => format!("Перевірка портів {n}"),
            (Phase::Ports, false) => format!("Probing ports {n}"),
            (Phase::Http, true) => format!("Заголовки сторінок {n}"),
            (Phase::Http, false) => format!("Reading page titles {n}"),
            (Phase::Finishing, true) => format!("Завершення… {el}"),
            (Phase::Finishing, false) => format!("Finishing… {el}"),
        }
    }

    pub fn done_in(&self, ms: u64) -> String {
        if self.uk() {
            format!("Готово за {}", self.secs(ms))
        } else {
            format!("Done in {}", self.secs(ms))
        }
    }

    pub fn stopped_after(&self, ms: u64) -> String {
        if self.uk() {
            format!("Зупинено через {}", self.secs(ms))
        } else {
            format!("Stopped after {}", self.secs(ms))
        }
    }

    pub fn reprobing(&self, ip: Ipv4Addr) -> String {
        if self.uk() {
            format!("Повторна перевірка {ip}…")
        } else {
            format!("Probing {ip} again…")
        }
    }

    /// The name of a device kind.
    pub fn kind_name(&self, k: DeviceKind) -> &'static str {
        let uk = self.uk();
        let (u, e) = match k {
            DeviceKind::Router => ("Роутер", "Router"),
            DeviceKind::Computer => ("Комп'ютер", "Computer"),
            DeviceKind::Phone => ("Телефон", "Phone"),
            DeviceKind::Tablet => ("Планшет", "Tablet"),
            DeviceKind::Printer => ("Принтер", "Printer"),
            DeviceKind::Tv => ("Телевізор", "TV"),
            DeviceKind::Media => ("Медіаплеєр", "Media player"),
            DeviceKind::Speaker => ("Колонка", "Speaker"),
            DeviceKind::Camera => ("Камера", "Camera"),
            DeviceKind::Nas => ("Мережеве сховище", "Network storage"),
            DeviceKind::Server => ("Сервер", "Server"),
            DeviceKind::Sbc => ("Одноплатний комп'ютер", "Single-board computer"),
            DeviceKind::Iot => ("Розумний пристрій", "Smart device"),
            DeviceKind::Console => ("Ігрова консоль", "Game console"),
            DeviceKind::Apple => ("Пристрій Apple", "Apple device"),
            DeviceKind::Unknown => ("Невідомий пристрій", "Unknown device"),
        };
        if uk { u } else { e }
    }

    /// The legend name of a kind group.
    pub fn group_name(&self, g: KindGroup) -> &'static str {
        let uk = self.uk();
        let (u, e) = match g {
            KindGroup::Router => ("Роутери", "Routers"),
            KindGroup::Computer => ("Комп'ютери", "Computers"),
            KindGroup::Phone => ("Телефони й планшети", "Phones & tablets"),
            KindGroup::Printer => ("Принтери", "Printers"),
            KindGroup::Tv => ("ТБ і медіа", "TV & media"),
            KindGroup::Speaker => ("Колонки", "Speakers"),
            KindGroup::Camera => ("Камери", "Cameras"),
            KindGroup::Nas => ("Сховища (NAS)", "Storage (NAS)"),
            KindGroup::Server => ("Сервери", "Servers & SBCs"),
            KindGroup::Iot => ("Розумні пристрої", "Smart devices"),
            KindGroup::Console => ("Ігрові консолі", "Game consoles"),
            KindGroup::Apple => ("Пристрої Apple", "Apple devices"),
        };
        if uk { u } else { e }
    }

    /// The state of a host in words.
    pub fn state_name(&self, s: HostState, new: bool) -> &'static str {
        let t = self.s;
        match s {
            HostState::Alive if new => t.state_new,
            HostState::Alive => t.state_online,
            HostState::Unconfirmed => t.state_unconfirmed,
            HostState::OfflineKnown => t.state_offline,
            HostState::NoResponse => t.no_response,
        }
    }

    /// A web port in the "Open in browser" submenu: "HTTP (port 8080)".
    pub fn web_port_label(&self, port: u16, tls: bool) -> String {
        let proto = if tls { "HTTPS" } else { "HTTP" };
        if self.uk() {
            format!("{proto} (порт {port})")
        } else {
            format!("{proto} (port {port})")
        }
    }

    fn scope_name(&self, s: Scope) -> &'static str {
        let t = self.s;
        match s {
            Scope::Private => t.scope_private,
            Scope::Cgnat => t.scope_cgnat,
            Scope::LinkLocal => t.scope_link_local,
            _ => t.scope_public,
        }
    }

    pub fn public_range_text(&self, range: &str, scope: Scope) -> String {
        let sc = self.scope_name(scope);
        if self.uk() {
            format!(
                "{range} — не приватна мережа ({sc}). Сканування чужих мереж, зокрема в інтернеті чи в мережі провайдера, можуть вважати атакою. Скануйте лише мережі, які належать вам або які вам дозволили перевіряти."
            )
        } else {
            format!(
                "{range} is not a private network ({sc}). Scanning other people's networks, on the internet or your provider's, can be taken for an attack. Only scan networks you own or are allowed to test."
            )
        }
    }

    pub fn large_range_text(&self, range: &str, addresses: u64, eta_ms: u64) -> String {
        let n = self.n_addresses(addresses);
        let eta = self.eta(eta_ms);
        if self.uk() {
            format!("У діапазоні {range} {n}. Сканування триватиме приблизно {eta}.")
        } else {
            format!("{range} has {n}. Scanning it takes about {eta}.")
        }
    }

    pub fn forget_text(&self, name: &str) -> String {
        if self.uk() {
            format!(
                "LanRing забуде «{name}»: своє ім'я, дату першої появи й позначки. Якщо пристрій з'явиться знову, він буде новим."
            )
        } else {
            format!(
                "LanRing forgets \"{name}\": its custom name, first-seen date and flags. If it comes back, it shows up as a new device."
            )
        }
    }

    pub fn known_corrupt(&self, moved_to: &str) -> String {
        if self.uk() {
            format!("Файл відомих пристроїв був пошкоджений і перейменований: {moved_to}")
        } else {
            format!("The known-devices file was damaged and moved aside: {moved_to}")
        }
    }

    /// A launcher in a demo run (`demo`) or a scripted one.
    pub fn would_run(&self, what: &str, demo: bool) -> String {
        match (self.uk(), demo) {
            (true, true) => format!("Демо: тут запустилося б {what}"),
            (true, false) => format!("Сценарій: тут запустилося б {what}"),
            (false, true) => format!("Demo: this would run {what}"),
            (false, false) => format!("Script: this would run {what}"),
        }
    }

    pub fn exported(&self, file: &str) -> String {
        if self.uk() {
            format!("Збережено: {file}")
        } else {
            format!("Saved {file}")
        }
    }

    pub fn oui_data(&self, date: &str) -> String {
        if self.uk() {
            format!("Дані про виробників MAC: IEEE, {date}")
        } else {
            format!("MAC vendor data: IEEE, {date}")
        }
    }

    /// Toast for a link the shell could not open, with the error code when
    /// there is one.
    pub fn open_link_failed(&self, code: Option<i32>) -> String {
        let s = self.s.toast_open_link_failed;
        match (code, self.lang) {
            (Some(c), Lang::Uk) => format!("{s} (код {c})"),
            (Some(c), Lang::En) => format!("{s} (code {c})"),
            (None, _) => s.to_string(),
        }
    }

    /// Why a scan could not start.
    pub fn start_error(&self, e: &StartError) -> String {
        let uk = self.uk();
        match e {
            StartError::NoAdapter if uk => "Немає мережевого адаптера з IPv4".into(),
            StartError::NoAdapter => "No network adapter with IPv4".into(),
            StartError::AdapterNotFound(_) if uk => "Вибраного адаптера більше немає".into(),
            StartError::AdapterNotFound(_) => "The chosen adapter is gone".into(),
            StartError::Refused(s) if uk => {
                format!("Такі адреси не сканують ({s}: службові, loopback або multicast)")
            }
            StartError::Refused(s) => {
                format!("These addresses are never scanned ({s}: reserved, loopback or multicast)")
            }
            StartError::NeedsConfirmation(s) if uk => format!("Не приватна мережа ({s})"),
            StartError::NeedsConfirmation(s) => format!("Not a private network ({s})"),
            StartError::TooManyHosts { addresses, .. } | StartError::TooLarge { addresses } => {
                let n = self.n_addresses(*addresses);
                if uk {
                    format!("Забагато адрес: {n} (не більше 65 536)")
                } else {
                    format!("Too many addresses: {n} (65,536 at most)")
                }
            }
            StartError::Spawn(k) if uk => format!("Не вдалося почати сканування: {k}"),
            StartError::Spawn(k) => format!("The scan could not start: {k}"),
        }
    }

    /// A scan note in words (the status bar's notes).
    pub fn note(&self, n: &Note) -> String {
        let uk = self.uk();
        match n {
            Note::PtrSkippedPublicDns if uk => "DNS-сервери адаптера поза локальною мережею, тому імена в них не запитувалися (це можна дозволити в налаштуваннях)".into(),
            Note::PtrSkippedPublicDns => "The adapter's DNS servers are outside the LAN, so names were not looked up there (the settings can allow it)".into(),
            Note::IcmpUnavailable(c) if uk => format!("Ping недоступний (помилка {c}): пристрої знайдено лише через ARP і TCP"),
            Note::IcmpUnavailable(c) => format!("Ping is unavailable (error {c}): devices were found through ARP and TCP only"),
            Note::RtoIoctlUnavailable if uk => "Швидка перевірка портів недоступна: закриті порти можуть виглядати як фільтровані".into(),
            Note::RtoIoctlUnavailable => "Fast port probing is unavailable: closed ports may look filtered".into(),
            Note::NeighborCacheFull if uk => "Таблиця сусідів Windows переповнилася: деяких пристроїв може бракувати".into(),
            Note::NeighborCacheFull => "Windows' neighbor table was full: some devices may be missing".into(),
            Note::WifiIsolationSuspected if uk => "Відповіли лише цей ПК і роутер: схоже, точка доступу Wi-Fi ізолює клієнтів".into(),
            Note::WifiIsolationSuspected => "Only this PC and the router answered: the Wi-Fi access point probably isolates its clients".into(),
            Note::RangeClamped { network, scanned } if uk => format!("Мережа {network} велика, тому проскановано лише {scanned}"),
            Note::RangeClamped { network, scanned } => format!("The network {network} is large, so only {scanned} was scanned"),
            Note::NoMulticastReplies if uk => "Жоден пристрій не відповів на пошук через multicast (брандмауер або ізоляція)".into(),
            Note::NoMulticastReplies => "No device answered multicast discovery (a firewall or isolation)".into(),
            Note::NeighborTableUnavailable if uk => "Не вдалося прочитати таблицю сусідів: пристрої знайдено лише через ping".into(),
            Note::NeighborTableUnavailable => "The neighbor table could not be read: devices were found by ping only".into(),
        }
    }
}

/// The ring's texts (center disc, block labels, tooltip).
impl Tr {
    /// "12 online" / "12 у мережі".
    pub fn online_count(&self, n: u64) -> String {
        if self.uk() {
            format!("{} у мережі", self.count(n))
        } else {
            format!("{} online", self.count(n))
        }
    }

    /// "2 offline" / "2 не в мережі".
    pub fn offline_count(&self, n: u64) -> String {
        if self.uk() {
            format!("{} не в мережі", self.count(n))
        } else {
            format!("{} offline", self.count(n))
        }
    }

    /// Where a name came from, shown next to it ("via mDNS"); `None` =
    /// the name the known store kept.
    pub fn name_source(&self, src: Option<lanring_core::host::NameSource>) -> &'static str {
        use lanring_core::host::NameSource as N;
        let (u, e) = match src {
            Some(N::Custom) => ("ваша назва", "your name"),
            Some(N::Nbns | N::NbnsGroup) => ("з NetBIOS", "via NetBIOS"),
            Some(N::Mdns) => ("з mDNS", "via mDNS"),
            Some(N::Dns) => ("з DNS", "via DNS"),
            Some(N::Ssdp) => ("з UPnP", "via UPnP"),
            None => ("запам'ятована", "remembered"),
        };
        if self.uk() { u } else { e }
    }

    /// "Latency 12 ms · TTL 64", or that only ARP answered.
    pub fn tip_latency(&self, ms: Option<f32>, ttl: Option<u8>) -> String {
        let uk = self.uk();
        let mut s = match ms.filter(|m| m.is_finite()) {
            Some(ms) if uk => format!("Затримка {}", self.latency(ms)),
            Some(ms) => format!("Latency {}", self.latency(ms)),
            None if uk => "Лише ARP, на ping не відповідає".to_string(),
            None => "ARP only, no ping reply".to_string(),
        };
        if let Some(t) = ttl {
            s.push_str(&format!(" · TTL {t}"));
        }
        s
    }

    /// "Found via ARP, ICMP, TCP" (`None` without network evidence).
    pub fn tip_found_via(&self, by: lanring_core::host::AliveBy) -> Option<String> {
        let names: Vec<String> = by
            .names()
            .into_iter()
            .filter(|n| *n != "self")
            .map(str::to_uppercase)
            .collect();
        if names.is_empty() {
            return None;
        }
        let list = names.join(", ");
        Some(if self.uk() {
            format!("Знайдено через {list}")
        } else {
            format!("Found via {list}")
        })
    }

    /// "Services: http 80 · ssh 22" (at most eight, then "+N").
    pub fn tip_services(&self, services: &[(u16, &str)]) -> String {
        let mut parts: Vec<String> = services
            .iter()
            .take(8)
            .map(|(p, n)| format!("{n} {p}"))
            .collect();
        if services.len() > 8 {
            parts.push(format!("+{}", services.len() - 8));
        }
        let list = parts.join(" · ");
        if self.uk() {
            format!("Сервіси: {list}")
        } else {
            format!("Services: {list}")
        }
    }

    /// A page title: "“Router” on port 80" / "«Router» на порту 80".
    pub fn tip_title(&self, title: &str, port: u16) -> String {
        if self.uk() {
            format!("«{title}» на порту {port}")
        } else {
            format!("\u{201C}{title}\u{201D} on port {port}")
        }
    }

    /// "First seen 2026-03-12 · last seen 3 h ago" (either part may be
    /// missing; `None` when both are).
    pub fn tip_seen(&self, first: Option<String>, last: Option<String>) -> Option<String> {
        let uk = self.uk();
        match (first, last) {
            (Some(f), Some(l)) if uk => Some(format!("Уперше {f} · востаннє {l}")),
            (Some(f), Some(l)) => Some(format!("First seen {f} · last seen {l}")),
            (Some(f), None) if uk => Some(format!("Уперше {f}")),
            (Some(f), None) => Some(format!("First seen {f}")),
            (None, Some(l)) if uk => Some(format!("Востаннє {l}")),
            (None, Some(l)) => Some(format!("Last seen {l}")),
            (None, None) => None,
        }
    }

    /// The known device behind an empty slot: "Known device “Old laptop”,
    /// last seen 3 d ago".
    pub fn known_device(&self, name: &str, ago: Option<&str>) -> String {
        match (ago, self.uk()) {
            (Some(a), true) => format!("Відомий пристрій «{name}», востаннє {a}"),
            (Some(a), false) => format!("Known device \u{201C}{name}\u{201D}, last seen {a}"),
            (None, true) => format!("Відомий пристрій «{name}»"),
            (None, false) => format!("Known device \u{201C}{name}\u{201D}"),
        }
    }
}

/// Days since 1970-01-01 → (year, month 1..=12, day 1..=31), proleptic
/// Gregorian (Howard Hinnant's `civil_from_days`).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plurals() {
        let (uk, en) = (Tr::new(Lang::Uk), Tr::new(Lang::En));
        let cases: [(u64, &str, &str); 10] = [
            (0, "пристроїв", "devices"),
            (1, "пристрій", "device"),
            (2, "пристрої", "devices"),
            (4, "пристрої", "devices"),
            (5, "пристроїв", "devices"),
            (11, "пристроїв", "devices"),
            (14, "пристроїв", "devices"),
            (21, "пристрій", "devices"),
            (22, "пристрої", "devices"),
            (111, "пристроїв", "devices"),
        ];
        for (n, u, e) in cases {
            assert_eq!(uk.n_devices(n), format!("{n} {u}"));
            assert_eq!(en.n_devices(n), format!("{n} {e}"));
        }
        assert_eq!(uk.n_new(1), "1 новий");
        assert_eq!(uk.n_new(3), "3 нові");
        assert_eq!(uk.n_new(7), "7 нових");
        assert_eq!(uk.n_addresses(4096), "4\u{A0}096 адрес");
        assert_eq!(uk.n_addresses(1022), "1\u{A0}022 адреси");
        assert_eq!(en.n_addresses(1), "1 address");
        assert_eq!(uk.n_ports(20), "20 портів");
        assert_eq!(uk.n_notes(2), "2 примітки");
        assert_eq!(en.n_entries(1), "1 entry");
    }

    #[test]
    fn status_texts() {
        let (uk, en) = (Tr::new(Lang::Uk), Tr::new(Lang::En));
        let c = Counts {
            online: 37,
            new: 3,
            unconfirmed: 0,
            offline: 2,
            no_response: 214,
        };
        assert_eq!(
            en.counts_line(c),
            "37 online · 3 new · 2 offline · 214 no response"
        );
        assert_eq!(
            uk.counts_line(c),
            "37 у мережі · 3 нові · 2 не в мережі · 214 без відповіді"
        );
        assert_eq!(en.shown_of(3, 1_250), "Showing 3 of 1,250");
        assert_eq!(uk.shown_of(3, 1_250), "Показано 3 з 1\u{a0}250");
        assert_eq!(en.done_in(6_400), "Done in 6.4 s");
        assert_eq!(uk.done_in(6_400), "Готово за 6,4 с");
        let p = Progress {
            phase: Phase::Ports,
            batch: 1,
            batches: 1,
            done: 412,
            total: 800,
            alive: 37,
            elapsed_ms: 3000,
        };
        assert_eq!(en.phase_text(Some(p), 3.0), "Probing ports 412/800");
        assert_eq!(uk.phase_text(Some(p), 3.0), "Перевірка портів 412/800");
        let p = Progress {
            phase: Phase::Sweep,
            ..p
        };
        assert_eq!(en.phase_text(Some(p), 1.23), "Discovering… 1.2 s");
        assert_eq!(uk.phase_text(Some(p), 1.23), "Пошук пристроїв… 1,2 с");
        assert_eq!(en.scanning_percent(0.62), "Scanning… 62%");
        assert_eq!(uk.scanning_percent(0.62), "Сканування… 62 %");
        assert_eq!(en.n_new(3), "3 new");
        assert_eq!(uk.offline_count(2), "2 не в мережі");
        assert_eq!(en.online_count(1234), "1,234 online");
        assert_eq!(en.eta(35_000), "35 s");
        assert_eq!(uk.eta(300_000), "5 хв");
        assert_eq!(en.web_port_label(8443, true), "HTTPS (port 8443)");
        assert_eq!(
            uk.open_link_failed(Some(2)),
            "Не вдалося відкрити посилання (код 2)"
        );
    }

    /// Every note, error, kind and group reads in Ukrainian (no English
    /// leaks through a fallback).
    #[test]
    fn everything_is_translated() {
        let (uk, en) = (Tr::new(Lang::Uk), Tr::new(Lang::En));
        let cyrillic = |s: &str| s.chars().any(|c| ('а'..='я').contains(&c) || c == 'і');
        for n in crate::panels::all_notes() {
            assert!(cyrillic(&uk.note(&n)), "{n:?}");
            assert_ne!(uk.note(&n), en.note(&n));
        }
        for e in [
            StartError::NoAdapter,
            StartError::AdapterNotFound(1),
            StartError::Refused(Scope::Loopback),
            StartError::NeedsConfirmation(Scope::Public),
            StartError::TooLarge { addresses: 1 << 20 },
            StartError::Spawn(std::io::ErrorKind::Other),
        ] {
            assert!(cyrillic(&uk.start_error(&e)), "{e:?}");
        }
        for k in DeviceKind::ALL {
            assert!(cyrillic(uk.kind_name(k)), "{k:?}");
            assert!(en.kind_name(k).is_ascii());
        }
        for g in KindGroup::ALL {
            assert!(cyrillic(uk.group_name(g)) || uk.group_name(g).contains("Apple"));
        }
        for p in crate::panels::PHASES {
            let pr = Progress {
                phase: p,
                batch: 1,
                batches: 1,
                done: 1,
                total: 2,
                alive: 1,
                elapsed_ms: 0,
            };
            assert!(cyrillic(&uk.phase_text(Some(pr), 1.0)), "{p:?}");
        }
        assert!(cyrillic(&uk.public_range_text("8.8.8.0/24", Scope::Public)));
        assert!(cyrillic(&uk.large_range_text(
            "10.0.0.0/16",
            65_534,
            600_000
        )));
        assert!(cyrillic(&uk.forget_text("NAS")));
    }

    #[test]
    fn dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        let t = Tr::new(Lang::Uk);
        assert_eq!(t.short_date(lanring_core::synth::DEMO_NOW), "28.11.2026");
        assert_eq!(
            Tr::new(Lang::En).short_date(lanring_core::synth::DEMO_NOW),
            "2026-11-28"
        );
        assert_eq!(t.short_date(0), "—");
    }
}

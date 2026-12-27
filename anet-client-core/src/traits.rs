use anet_common::protocol::AuthResponse;
use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use std::net::IpAddr;
use tokio::sync::mpsc;

/// Идентификатор конкретного жизненного цикла транспорта для dynamic bypass.
/// Ноль зарезервирован и означает отсутствие разрешения.
pub type DynamicBypassLease = u64;

/// Сохранённый физический anchor, через который должны идти bypass-маршруты.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveBypassAnchor {
    pub gateway: IpAddr,
    pub ifindex: u32,
    /// LUID интерфейса. На Windows обязателен для experimental refresh; на других
    /// платформах остаётся `None`.
    pub luid: Option<u64>,
}

/// Ошибка означает, что для активного экспериментального lease ещё не
/// зарегистрирована точная identity собственного TUN. Refresh в этом состоянии
/// не должен выбирать anchor или публиковать targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunIdentityNotReady;

impl std::fmt::Display for TunIdentityNotReady {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("own TUN identity is not registered for the active lease")
    }
}

impl std::error::Error for TunIdentityNotReady {}

/// Результат добавления динамического bypass-маршрута.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BypassRouteOutcome {
    /// Маршрут добавлен этим вызовом и будет удалён при restore_routes.
    Added,
    /// Такой маршрут уже был добавлен ANET.
    AlreadyOwned,
    /// Такой маршрут уже существовал до ANET и не должен удаляться.
    AlreadyExternal,
}

/// Результат операции ensure dynamic bypass.
///
/// `outcome` отвечает за учёт владения, а `publishable` — за пригодность
/// маршрута для публикации нового DNS target set. После успешного add эти
/// свойства проверяются независимо: подтверждённый маршрут должен быть учтён
/// для cleanup даже при ошибке последующей проверки таблицы.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BypassRouteRegistration {
    pub outcome: BypassRouteOutcome,
    pub publishable: bool,
}

/// Интерфейс для управления системной маршрутизацией.
/// На Linux/Windows это будет вызов `ip route`/`route`.
/// На Android это будет пустая заглушка (NoOp), т.к. Android делает это сам.
#[async_trait]
pub trait RouteManager: Send + Sync {
    /// Сохранить текущие маршруты (если нужно)
    async fn backup_routes(&self) -> Result<()>;

    /// Добавить маршрут, который идет МИМО туннеля (через физический шлюз).
    /// Используется для:
    /// 1. IP самого VPN сервера (чтобы не разорвать соединение).
    /// 2. Локальных сетей (192.168.x.x).
    /// 3. Ресурсов, которые нужно исключить из VPN.
    async fn add_bypass_route(&self, target: IpAddr, prefix: u8) -> Result<()>;

    /// Пакетное добавление маршрутов обхода (позволяет коалесцировать обновление TUN на Android)
    async fn add_bypass_routes(&self, routes: &[(IpAddr, u8)]) -> Result<()> {
        for &(target, prefix) in routes {
            self.add_bypass_route(target, prefix).await?;
        }
        Ok(())
    }

    /// Направить весь трафик в туннель
    async fn set_default_route(&self, gateway: &str, interface_name: &str) -> Result<()>;

    /// Добавить точечный маршрут (Split Tunneling)
    /// target: IP адрес или подсеть
    /// mask: маска (u8, например 32 для одного IP)
    async fn add_specific_route(
        &self,
        target: IpAddr,
        prefix: u8,
        gateway: &str,
        interface_name: &str,
    ) -> Result<()>;

    /// Восстановить маршрутизацию
    async fn restore_routes(&self) -> Result<()>;

    /// Открыть lease экспериментального dynamic bypass для нового жизненного цикла
    /// транспорта. Реализовано только для Windows desktop route manager.
    ///
    /// Lease не даёт права добавлять маршруты до успешной проверки anchor в
    /// `backup_routes`; открытие нового lease инвалидирует предыдущий.
    async fn open_dynamic_bypass_lease(&self) -> Result<Option<DynamicBypassLease>> {
        Ok(None)
    }

    /// Зарегистрировать точную identity TUN (IfIndex и LUID), созданного для
    /// указанного lease. Identity неизменяема в рамках lease: повторная
    /// регистрация той же identity идемпотентна, отличающаяся отклоняется.
    /// Для менеджеров без experimental refresh это no-op.
    async fn register_dynamic_bypass_tun_identity(
        &self,
        _lease: DynamicBypassLease,
        _interface_name: &str,
    ) -> Result<()> {
        Ok(())
    }

    /// Закрыть lease после остановки worker/drain. Не затрагивает более новый lease.
    async fn close_dynamic_bypass_lease(&self, _lease: DynamicBypassLease) -> Result<()> {
        Ok(())
    }

    /// Вернуть сохранённый физический anchor, если он всё ещё совпадает с текущим
    /// физическим default-маршрутом и разрешения данного lease. `Ok(None)` означает,
    /// что менеджер не поддерживает anchor или lease не активен. Если lease
    /// активен, но identity собственного TUN ещё не зарегистрирована, возвращается
    /// ошибка `TunIdentityNotReady`; live-селектор в этом состоянии не запускается.
    async fn live_bypass_anchor(
        &self,
        _lease: DynamicBypassLease,
    ) -> Result<Option<LiveBypassAnchor>> {
        Ok(None)
    }

    /// Добавить динамический /32, не удаляя существовавшие до ANET маршруты.
    /// Реализовано только для desktop-менеджера; остальные платформы не активируют refresh.
    async fn ensure_dynamic_bypass_route(
        &self,
        _lease: DynamicBypassLease,
        _target: IpAddr,
        _prefix: u8,
    ) -> Result<BypassRouteRegistration> {
        anyhow::bail!("dynamic bypass routes are not supported by this route manager")
    }
}

/// Интерфейс для создания/настройки TUN устройства.
/// На Linux/Windows это использует crate `tun`.
/// На Android это получает `fd` от Java.
#[async_trait::async_trait]
pub trait TunFactory: Send + Sync {
    /// Создает интерфейс с полученными от сервера параметрами.
    /// Возвращает каналы для чтения и записи пакетов.
    async fn create_tun(
        &self,
        auth: &AuthResponse,
    ) -> Result<(mpsc::Sender<Bytes>, mpsc::Receiver<Bytes>, String)>;
    // Возвращает: (Tx Channel, Rx Channel, Interface Name)
}

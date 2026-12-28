use crate::config::{CoreConfig, ServerConfig};
use crate::traits::{
    BypassRouteRegistration, DynamicBypassLease, LiveBypassAnchor, RouteManager,
};
#[cfg(target_os = "windows")]
use super::dns_refresh::resolve_configured_ipv4;
use anyhow::Result;
use async_trait::async_trait;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefreshTerminal {
    NetworkInvalidated,
    Shutdown,
}

#[derive(Default)]
struct RefreshGateState {
    generation: u64,
    terminal: Option<RefreshTerminal>,
}

/// Общая синхронизация refresh-сессии.
///
/// `cancel` отменяет только текущую операцию. Network invalidation и shutdown
/// терминальны: после них новые запросы и публикация target set запрещены.
pub(crate) struct RefreshGate {
    state: StdMutex<RefreshGateState>,
    wake: watch::Sender<u64>,
}

impl Default for RefreshGate {
    fn default() -> Self {
        let (wake, _) = watch::channel(0u64);
        Self {
            state: StdMutex::new(RefreshGateState::default()),
            wake,
        }
    }
}

impl RefreshGate {
    fn lock_state(&self) -> std::sync::MutexGuard<'_, RefreshGateState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Снимок generation и receiver для отмены конкретного запроса. Если
    /// сессия уже терминальна, новый запрос не принимается.
    pub(crate) fn begin_request(&self) -> Option<(u64, watch::Receiver<u64>)> {
        let state = self.lock_state();
        if state.terminal.is_some() {
            return None;
        }
        Some((state.generation, self.wake.subscribe()))
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        self.wake.subscribe()
    }

    /// Обычная отмена: завершает текущую операцию, но не сессию.
    pub(crate) fn cancel(&self) -> bool {
        let mut state = self.lock_state();
        if state.terminal.is_some() {
            return false;
        }
        state.generation = state.generation.wrapping_add(1);
        self.wake.send_replace(state.generation);
        true
    }

    /// Терминальная инвалидация текущей сетевой сессии.
    pub(crate) fn invalidate_network(&self) -> bool {
        self.terminate(RefreshTerminal::NetworkInvalidated)
    }

    /// Терминальная остановка сессии.
    pub(crate) fn shutdown(&self) -> bool {
        self.terminate(RefreshTerminal::Shutdown)
    }

    fn terminate(&self, terminal: RefreshTerminal) -> bool {
        let mut state = self.lock_state();
        if state.terminal.is_some() {
            return false;
        }
        state.terminal = Some(terminal);
        state.generation = state.generation.wrapping_add(1);
        self.wake.send_replace(state.generation);
        true
    }

    pub(crate) fn is_terminal(&self) -> bool {
        self.lock_state().terminal.is_some()
    }

    pub(crate) fn network_invalidated(&self) -> bool {
        self.lock_state().terminal == Some(RefreshTerminal::NetworkInvalidated)
    }

    /// Публикует target set только если с момента снимка не было cancel или
    /// терминального перехода. Проверка и публикация выполняются под одним
    /// mutex.
    pub(crate) fn publish_if_current<T>(
        &self,
        baseline: u64,
        publish: impl FnOnce() -> T,
    ) -> Option<T> {
        let state = self.lock_state();
        if state.terminal.is_some() || state.generation != baseline {
            return None;
        }
        Some(publish())
    }
}

/// Платформенная refresh-сессия конкретного WSS lifecycle.
#[async_trait]
pub(crate) trait DnsRefreshSession: Send + Sync {
    /// Возвращает общий gate этой сессии; он не меняется в течение lifecycle.
    fn gate(&self) -> Arc<RefreshGate>;
    /// Диагностический идентификатор платформенного lease, если он есть.
    fn lease_id(&self) -> Option<DynamicBypassLease> {
        None
    }

    /// Общая точка для будущей network invalidation. Windows не вызывает её:
    /// desktop использует полный reconnect при смене сети.
    fn invalidate_network(&self) {
        let _ = self.gate().invalidate_network();
    }

    /// Регистрация TUN identity. Операция сериализуется с `close`: после
    /// начала закрытия регистрация не активирует refresh.
    async fn register_tun(&self, interface_name: &str) -> Result<()>;
    async fn live_anchor(&self) -> Result<Option<LiveBypassAnchor>>;
    async fn resolve_ipv4(&self, ifindex: u32) -> Result<Vec<Ipv4Addr>>;
    async fn prepare_target(
        &self,
        target: IpAddr,
        prefix: u8,
    ) -> Result<BypassRouteRegistration>;
    /// Идемпотентное закрытие. Конкурентные вызовы ждут общую операцию;
    /// неуспешная попытка не считается успешным закрытием и допускает retry.
    async fn close(&self) -> Result<()>;
}

/// Выбирает платформенный backend. Сейчас активна только Windows-реализация;
/// остальные платформы возвращают отсутствие сессии и не создают refresh.
#[async_trait]
pub(crate) trait DnsRefreshPlatform: Send + Sync {
    async fn open_session(&self) -> Result<Option<Arc<dyn DnsRefreshSession>>>;
}

pub(super) async fn open_dns_refresh_session(
    config: Arc<CoreConfig>,
    server: ServerConfig,
    route_manager: Arc<dyn RouteManager>,
) -> Result<Option<Arc<dyn DnsRefreshSession>>> {
    let platform = platform_for_transport(config, server, route_manager);
    platform.open_session().await
}

#[cfg(target_os = "windows")]
fn platform_for_transport(
    config: Arc<CoreConfig>,
    server: ServerConfig,
    route_manager: Arc<dyn RouteManager>,
) -> Arc<dyn DnsRefreshPlatform> {
    Arc::new(WindowsDnsRefreshPlatform {
        config,
        server,
        route_manager,
    })
}

#[cfg(not(target_os = "windows"))]
fn platform_for_transport(
    config: Arc<CoreConfig>,
    server: ServerConfig,
    route_manager: Arc<dyn RouteManager>,
) -> Arc<dyn DnsRefreshPlatform> {
    let _ = (config, server, route_manager);
    Arc::new(UnsupportedDnsRefreshPlatform)
}

#[cfg(not(target_os = "windows"))]
struct UnsupportedDnsRefreshPlatform;

#[cfg(not(target_os = "windows"))]
#[async_trait]
impl DnsRefreshPlatform for UnsupportedDnsRefreshPlatform {
    async fn open_session(&self) -> Result<Option<Arc<dyn DnsRefreshSession>>> {
        Ok(None)
    }
}

#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionLifecycle {
    Pending,
    Active,
    Closed,
}

#[cfg(any(target_os = "windows", test))]
type CloseOutcome = Result<(), String>;

#[cfg(any(target_os = "windows", test))]
struct SessionState {
    lifecycle: SessionLifecycle,
    close_started: bool,
    close_in_progress: Option<watch::Sender<Option<CloseOutcome>>>,
}

#[cfg(any(target_os = "windows", test))]
impl SessionState {
    fn new() -> Self {
        Self {
            lifecycle: SessionLifecycle::Pending,
            close_started: false,
            close_in_progress: None,
        }
    }
}

#[cfg(any(target_os = "windows", test))]
struct WindowsDnsRefreshPlatform {
    config: Arc<CoreConfig>,
    server: ServerConfig,
    route_manager: Arc<dyn RouteManager>,
}

#[cfg(any(target_os = "windows", test))]
impl WindowsDnsRefreshPlatform {
    async fn open_concrete(&self) -> Result<Option<Arc<WindowsDnsRefreshSession>>> {
        let Some(lease) = self.route_manager.open_dynamic_bypass_lease().await? else {
            return Ok(None);
        };
        Ok(Some(Arc::new(WindowsDnsRefreshSession::new(
            self.config.clone(),
            self.server.clone(),
            self.route_manager.clone(),
            lease,
        ))))
    }
}

#[cfg(any(target_os = "windows", test))]
#[async_trait]
impl DnsRefreshPlatform for WindowsDnsRefreshPlatform {
    async fn open_session(&self) -> Result<Option<Arc<dyn DnsRefreshSession>>> {
        Ok(self
            .open_concrete()
            .await?
            .map(|session| session as Arc<dyn DnsRefreshSession>))
    }
}

#[cfg(any(target_os = "windows", test))]
struct WindowsDnsRefreshSession {
    config: Arc<CoreConfig>,
    server: ServerConfig,
    route_manager: Arc<dyn RouteManager>,
    lease: DynamicBypassLease,
    gate: Arc<RefreshGate>,
    state: Arc<StdMutex<SessionState>>,
    operations: Arc<tokio::sync::Mutex<()>>,
}

#[cfg(any(target_os = "windows", test))]
impl WindowsDnsRefreshSession {
    fn new(
        config: Arc<CoreConfig>,
        server: ServerConfig,
        route_manager: Arc<dyn RouteManager>,
        lease: DynamicBypassLease,
    ) -> Self {
        Self {
            config,
            server,
            route_manager,
            lease,
            gate: Arc::new(RefreshGate::default()),
            state: Arc::new(StdMutex::new(SessionState::new())),
            operations: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    #[cfg(test)]
    fn lifecycle(&self) -> SessionLifecycle {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .lifecycle
    }
}

#[cfg(any(target_os = "windows", test))]
#[async_trait]
impl DnsRefreshSession for WindowsDnsRefreshSession {
    fn gate(&self) -> Arc<RefreshGate> {
        self.gate.clone()
    }

    fn lease_id(&self) -> Option<DynamicBypassLease> {
        Some(self.lease)
    }

    fn invalidate_network(&self) {
        if self.gate.invalidate_network() {
            log::info!(
                "[WS-DNS] refresh session invalidated (lease {})",
                self.lease
            );
        }
    }

    async fn register_tun(&self, interface_name: &str) -> Result<()> {
        let _operation = self.operations.lock().await;
        {
            let state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.lifecycle == SessionLifecycle::Closed || state.close_started {
                anyhow::bail!("refresh session is closed or closing");
            }
        }

        self.route_manager
            .register_dynamic_bypass_tun_identity(self.lease, interface_name)
            .await?;

        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.lifecycle == SessionLifecycle::Closed || state.close_started {
                anyhow::bail!("refresh session was closed while registering own TUN identity");
            }
            state.lifecycle = SessionLifecycle::Active;
        }
        Ok(())
    }

    async fn live_anchor(&self) -> Result<Option<LiveBypassAnchor>> {
        self.route_manager.live_bypass_anchor(self.lease).await
    }

    async fn resolve_ipv4(&self, ifindex: u32) -> Result<Vec<Ipv4Addr>> {
        #[cfg(target_os = "windows")]
        {
            resolve_configured_ipv4(&self.config, &self.server, ifindex).await
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (ifindex, &self.config, &self.server);
            anyhow::bail!("WSS DNS refresh is supported only on Windows")
        }
    }

    async fn prepare_target(
        &self,
        target: IpAddr,
        prefix: u8,
    ) -> Result<BypassRouteRegistration> {
        self.route_manager
            .ensure_dynamic_bypass_route(self.lease, target, prefix)
            .await
    }

    async fn close(&self) -> Result<()> {
        self.gate.shutdown();
        let (receiver, sender) = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.lifecycle == SessionLifecycle::Closed {
                return Ok(());
            }
            if let Some(sender) = state.close_in_progress.clone() {
                (sender.subscribe(), None)
            } else {
                state.close_started = true;
                let (sender, receiver): (
                    watch::Sender<Option<CloseOutcome>>,
                    watch::Receiver<Option<CloseOutcome>>,
                ) = watch::channel(None);
                state.close_in_progress = Some(sender.clone());
                (receiver, Some(sender))
            }
        };

        if let Some(sender) = sender {
            let state = self.state.clone();
            let operations = self.operations.clone();
            let route_manager = self.route_manager.clone();
            let lease = self.lease;
            tokio::spawn(async move {
                let result = async {
                    let _operation = operations.lock().await;
                    log::info!("[WS-DNS] closing dynamic bypass lease {}", lease);
                    route_manager.close_dynamic_bypass_lease(lease).await
                }
                .await;
                let outcome = result.map_err(|error| format!("{error:#}"));
                {
                    let mut state = state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    state.close_in_progress = None;
                    if outcome.is_ok() {
                        state.lifecycle = SessionLifecycle::Closed;
                    }
                }
                match &outcome {
                    Ok(()) => {
                        log::info!("[WS-DNS] dynamic bypass lease {} closed", lease);
                    }
                    Err(error) => {
                        log::warn!(
                            "[WS-DNS] failed to close dynamic bypass lease {}: {}",
                            lease,
                            error
                        );
                    }
                }
                let _ = sender.send(Some(outcome));
            });
        }

        wait_for_close(receiver).await
    }
}

#[cfg(any(target_os = "windows", test))]
async fn wait_for_close(
    mut receiver: watch::Receiver<Option<CloseOutcome>>,
) -> Result<()> {
    loop {
        let outcome = (*receiver.borrow()).clone();
        if let Some(outcome) = outcome {
            return outcome.map_err(|message| anyhow::anyhow!(message));
        }
        if receiver.changed().await.is_err() {
            return Err(anyhow::anyhow!(
                "refresh close operation ended without a result"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::BypassRouteOutcome;
    use futures::task::noop_waker_ref;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::sync::Semaphore;
    use tokio::time::timeout;

    struct TestGate {
        started: Semaphore,
        release: Semaphore,
    }

    impl TestGate {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                started: Semaphore::new(0),
                release: Semaphore::new(0),
            })
        }

        async fn wait_started(&self) {
            let permit = self.started.acquire().await.expect("started signal");
            permit.forget();
        }

        fn release(&self) {
            self.release.add_permits(1);
        }
    }

    fn assert_pending<F: Future>(future: Pin<&mut F>) {
        let waker = noop_waker_ref();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(future.poll(&mut cx), Poll::Pending));
    }

    #[test]
    fn gate_cancel_blocks_current_publish_but_allows_next_request() {
        let gate = RefreshGate::default();
        let (baseline, mut cancel_rx) = gate.begin_request().expect("active gate");
        assert!(!cancel_rx.has_changed().unwrap());

        assert!(gate.cancel());
        assert!(cancel_rx.has_changed().unwrap());
        assert!(gate
            .publish_if_current(baseline, || 7usize)
            .is_none());
        assert!(!gate.is_terminal());

        let (next_baseline, _) = gate.begin_request().expect("cancel is not terminal");
        assert_ne!(next_baseline, baseline);
        assert_eq!(
            gate.publish_if_current(next_baseline, || 8usize),
            Some(8usize)
        );
    }

    #[test]
    fn gate_network_invalidation_is_terminal() {
        let gate = RefreshGate::default();
        let (baseline, _) = gate.begin_request().expect("active gate");

        assert!(gate.invalidate_network());
        assert!(gate.is_terminal());
        assert!(gate.network_invalidated());
        assert!(gate.begin_request().is_none());
        assert!(gate.publish_if_current(baseline, || 7usize).is_none());
        assert!(!gate.invalidate_network());
        assert!(!gate.shutdown());
        assert!(!gate.cancel());
        assert!(gate.network_invalidated());
    }

    #[test]
    fn gate_shutdown_is_terminal_and_idempotent() {
        let gate = RefreshGate::default();
        let (baseline, _) = gate.begin_request().expect("active gate");

        assert!(gate.shutdown());
        assert!(gate.is_terminal());
        assert!(!gate.network_invalidated());
        assert!(gate.begin_request().is_none());
        assert!(gate.publish_if_current(baseline, || 7usize).is_none());
        assert!(!gate.shutdown());
        assert!(!gate.invalidate_network());
        assert!(!gate.cancel());
        assert!(!gate.network_invalidated());
    }

    #[derive(Default)]
    struct FakeState {
        calls: Mutex<Vec<String>>,
        open_lease: Mutex<Option<DynamicBypassLease>>,
        anchor: Mutex<Option<LiveBypassAnchor>>,
        registration: Mutex<Option<BypassRouteRegistration>>,
        fail_register: AtomicBool,
        register_gate: Mutex<Option<Arc<TestGate>>>,
        close_gate: Mutex<Option<Arc<TestGate>>>,
        register_active: AtomicBool,
        close_while_register_active: AtomicBool,
        close_failures: AtomicUsize,
    }

    struct RecordingRouteManager {
        state: Arc<FakeState>,
    }

    impl RecordingRouteManager {
        fn record(&self, call: impl Into<String>) {
            self.state.calls.lock().unwrap().push(call.into());
        }
    }

    #[async_trait::async_trait]
    impl RouteManager for RecordingRouteManager {
        async fn backup_routes(&self) -> Result<()> {
            Ok(())
        }

        async fn add_bypass_route(&self, _target: IpAddr, _prefix: u8) -> Result<()> {
            Ok(())
        }

        async fn set_default_route(&self, _gateway: &str, _interface_name: &str) -> Result<()> {
            Ok(())
        }

        async fn add_specific_route(
            &self,
            _target: IpAddr,
            _prefix: u8,
            _gateway: &str,
            _interface_name: &str,
        ) -> Result<()> {
            Ok(())
        }

        async fn restore_routes(&self) -> Result<()> {
            Ok(())
        }

        async fn open_dynamic_bypass_lease(
            &self,
        ) -> Result<Option<DynamicBypassLease>> {
            self.record("open");
            Ok(*self.state.open_lease.lock().unwrap())
        }

        async fn register_dynamic_bypass_tun_identity(
            &self,
            lease: DynamicBypassLease,
            interface_name: &str,
        ) -> Result<()> {
            self.record(format!("register:{lease}:{interface_name}"));
            self.state.register_active.store(true, Ordering::SeqCst);
            let gate = self.state.register_gate.lock().unwrap().clone();
            if let Some(gate) = gate {
                gate.started.add_permits(1);
                let _permit = gate.release.acquire().await.expect("register release");
            }
            self.state.register_active.store(false, Ordering::SeqCst);
            if self.state.fail_register.load(Ordering::SeqCst) {
                anyhow::bail!("injected registration failure");
            }
            Ok(())
        }

        async fn close_dynamic_bypass_lease(
            &self,
            lease: DynamicBypassLease,
        ) -> Result<()> {
            self.record(format!("close:{lease}"));
            if self.state.register_active.load(Ordering::SeqCst) {
                self.state
                    .close_while_register_active
                    .store(true, Ordering::SeqCst);
            }
            let gate = self.state.close_gate.lock().unwrap().clone();
            if let Some(gate) = gate {
                gate.started.add_permits(1);
                let _permit = gate.release.acquire().await.expect("close release");
            }
            if self.state.close_failures.load(Ordering::SeqCst) > 0 {
                self.state.close_failures.fetch_sub(1, Ordering::SeqCst);
                anyhow::bail!("injected close failure");
            }
            Ok(())
        }

        async fn live_bypass_anchor(
            &self,
            lease: DynamicBypassLease,
        ) -> Result<Option<LiveBypassAnchor>> {
            self.record(format!("anchor:{lease}"));
            Ok(*self.state.anchor.lock().unwrap())
        }

        async fn ensure_dynamic_bypass_route(
            &self,
            lease: DynamicBypassLease,
            target: IpAddr,
            prefix: u8,
        ) -> Result<BypassRouteRegistration> {
            self.record(format!("ensure:{lease}:{target}/{prefix}"));
            Ok(self.state.registration.lock().unwrap().unwrap_or(
                BypassRouteRegistration {
                    outcome: BypassRouteOutcome::Added,
                    publishable: true,
                },
            ))
        }
    }

    fn fake_route_manager(state: &Arc<FakeState>) -> Arc<RecordingRouteManager> {
        Arc::new(RecordingRouteManager {
            state: state.clone(),
        })
    }

    fn anchor() -> LiveBypassAnchor {
        LiveBypassAnchor {
            gateway: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            ifindex: 7,
            luid: Some(7),
        }
    }

    fn session(
        state: &Arc<FakeState>,
        lease: DynamicBypassLease,
    ) -> WindowsDnsRefreshSession {
        WindowsDnsRefreshSession::new(
            Arc::new(CoreConfig::default()),
            ServerConfig::default(),
            fake_route_manager(state),
            lease,
        )
    }

    #[test]
    fn session_lifecycle_starts_pending() {
        let state = Arc::new(FakeState::default());
        let session = session(&state, 11);
        assert_eq!(session.lifecycle(), SessionLifecycle::Pending);
        assert_eq!(session.lease_id(), Some(11));
    }

    #[tokio::test]
    async fn windows_platform_opens_lease_into_pending_session() {
        let state = Arc::new(FakeState::default());
        *state.open_lease.lock().unwrap() = Some(11);
        let platform = WindowsDnsRefreshPlatform {
            config: Arc::new(CoreConfig::default()),
            server: ServerConfig::default(),
            route_manager: fake_route_manager(&state),
        };

        let session = platform
            .open_concrete()
            .await
            .expect("open result")
            .expect("session");
        assert_eq!(session.lifecycle(), SessionLifecycle::Pending);
        assert_eq!(
            state.calls.lock().unwrap().as_slice(),
            ["open".to_string()].as_slice()
        );
    }

    #[tokio::test]
    async fn windows_platform_reports_missing_lease() {
        let state = Arc::new(FakeState::default());
        let platform = WindowsDnsRefreshPlatform {
            config: Arc::new(CoreConfig::default()),
            server: ServerConfig::default(),
            route_manager: fake_route_manager(&state),
        };

        assert!(platform
            .open_concrete()
            .await
            .expect("open result")
            .is_none());
        assert_eq!(
            state.calls.lock().unwrap().as_slice(),
            ["open".to_string()].as_slice()
        );
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn windows_factory_opens_session_through_platform() {
        let state = Arc::new(FakeState::default());
        *state.open_lease.lock().unwrap() = Some(11);

        let session = open_dns_refresh_session(
            Arc::new(CoreConfig::default()),
            ServerConfig::default(),
            fake_route_manager(&state),
        )
        .await
        .expect("platform call");

        assert!(session.is_some());
        assert_eq!(
            state.calls.lock().unwrap().as_slice(),
            ["open".to_string()].as_slice()
        );
    }

    #[tokio::test]
    async fn windows_session_delegates_registration_and_anchor() {
        let state = Arc::new(FakeState::default());
        *state.anchor.lock().unwrap() = Some(anchor());
        let session = session(&state, 11);

        session.register_tun("anet0").await.expect("register");
        assert_eq!(session.lifecycle(), SessionLifecycle::Active);
        assert_eq!(session.live_anchor().await.expect("anchor"), Some(anchor()));
        assert_eq!(
            state.calls.lock().unwrap().as_slice(),
            ["register:11:anet0".to_string(), "anchor:11".to_string()].as_slice()
        );
    }

    #[tokio::test]
    async fn registration_failure_keeps_session_pending() {
        let state = Arc::new(FakeState::default());
        state.fail_register.store(true, Ordering::SeqCst);
        let session = session(&state, 11);

        assert!(session.register_tun("anet0").await.is_err());
        assert_eq!(session.lifecycle(), SessionLifecycle::Pending);
    }

    #[tokio::test]
    async fn windows_session_delegates_target_preparation() {
        let state = Arc::new(FakeState::default());
        let expected = BypassRouteRegistration {
            outcome: BypassRouteOutcome::AlreadyOwned,
            publishable: false,
        };
        *state.registration.lock().unwrap() = Some(expected);
        let session = session(&state, 11);

        let result = session
            .prepare_target(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 32)
            .await
            .expect("prepare");
        assert_eq!(result, expected);
        assert_eq!(
            state.calls.lock().unwrap().as_slice(),
            ["ensure:11:192.0.2.10/32".to_string()].as_slice()
        );
    }

    #[tokio::test]
    async fn windows_session_closes_once_and_marks_gate_terminal() {
        let state = Arc::new(FakeState::default());
        let session = session(&state, 11);

        session.close().await.expect("close");
        assert!(session.gate().is_terminal());
        session.close().await.expect("repeated close");
        assert_eq!(session.lifecycle(), SessionLifecycle::Closed);
        assert_eq!(
            state.calls.lock().unwrap().as_slice(),
            ["close:11".to_string()].as_slice()
        );

        assert!(session.register_tun("anet0").await.is_err());
    }

    #[tokio::test]
    async fn concurrent_close_calls_wait_for_single_lease_close() {
        let state = Arc::new(FakeState::default());
        let gate = TestGate::new();
        *state.close_gate.lock().unwrap() = Some(gate.clone());
        let session = Arc::new(session(&state, 11));

        let first_session = session.clone();
        let first = tokio::spawn(async move { first_session.close().await });
        timeout(Duration::from_secs(4), gate.wait_started())
            .await
            .expect("close did not start");

        let mut second = Box::pin(session.close());
        assert_pending(second.as_mut());
        gate.release();

        let first = timeout(Duration::from_secs(4), first)
            .await
            .expect("first close timed out")
            .expect("first close task")
            .expect("first close");
        timeout(Duration::from_secs(4), second)
            .await
            .expect("second close timed out")
            .expect("second close");

        assert_eq!(session.lifecycle(), SessionLifecycle::Closed);
        assert_eq!(
            state.calls.lock().unwrap().as_slice(),
            ["close:11".to_string()].as_slice()
        );
    }

    #[tokio::test]
    async fn close_failure_allows_retry_and_does_not_false_succeed() {
        let state = Arc::new(FakeState::default());
        state.close_failures.store(1, Ordering::SeqCst);
        let session = session(&state, 11);

        let first = session.close().await;
        assert!(first.is_err());
        assert_eq!(session.lifecycle(), SessionLifecycle::Pending);
        assert!(session.gate().is_terminal());

        session.close().await.expect("retry close");
        assert_eq!(session.lifecycle(), SessionLifecycle::Closed);
        assert_eq!(
            state.calls.lock().unwrap().as_slice(),
            ["close:11".to_string(), "close:11".to_string()].as_slice()
        );
        assert!(session.register_tun("anet0").await.is_err());
    }

    #[tokio::test]
    async fn cancelled_close_caller_does_not_cancel_lease_cleanup() {
        let state = Arc::new(FakeState::default());
        let gate = TestGate::new();
        *state.close_gate.lock().unwrap() = Some(gate.clone());
        let session = Arc::new(session(&state, 11));

        let first_session = session.clone();
        let first = tokio::spawn(async move { first_session.close().await });
        timeout(Duration::from_secs(4), gate.wait_started())
            .await
            .expect("close did not start");
        first.abort();
        assert!(first.await.is_err());

        let mut second = Box::pin(session.close());
        assert_pending(second.as_mut());
        gate.release();
        timeout(Duration::from_secs(4), second)
            .await
            .expect("second close timed out")
            .expect("second close");

        assert_eq!(session.lifecycle(), SessionLifecycle::Closed);
        assert_eq!(
            state.calls.lock().unwrap().as_slice(),
            ["close:11".to_string()].as_slice()
        );
    }

    #[tokio::test]
    async fn close_during_registration_waits_and_blocks_activation() {
        let state = Arc::new(FakeState::default());
        let register_gate = TestGate::new();
        *state.register_gate.lock().unwrap() = Some(register_gate.clone());
        let session = Arc::new(session(&state, 11));

        let register_session = session.clone();
        let register = tokio::spawn(async move { register_session.register_tun("anet0").await });
        timeout(Duration::from_secs(4), register_gate.wait_started())
            .await
            .expect("registration did not start");

        let mut close = Box::pin(session.close());
        assert_pending(close.as_mut());
        assert!(session
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .close_started);

        register_gate.release();
        let register = timeout(Duration::from_secs(4), register)
            .await
            .expect("registration timed out")
            .expect("registration task");
        assert!(register.is_err());
        timeout(Duration::from_secs(4), close)
            .await
            .expect("close timed out")
            .expect("close");

        assert!(!state
            .close_while_register_active
            .load(Ordering::SeqCst));
        assert_eq!(session.lifecycle(), SessionLifecycle::Closed);
        assert_eq!(
            state.calls.lock().unwrap().as_slice(),
            [
                "register:11:anet0".to_string(),
                "close:11".to_string()
            ]
            .as_slice()
        );
    }

    #[tokio::test]
    async fn closing_old_session_does_not_affect_new_session() {
        let state = Arc::new(FakeState::default());
        let gate = TestGate::new();
        *state.close_gate.lock().unwrap() = Some(gate.clone());
        let old = Arc::new(session(&state, 11));
        let new = session(&state, 12);

        let old_close_session = old.clone();
        let old_close = tokio::spawn(async move { old_close_session.close().await });
        timeout(Duration::from_secs(4), gate.wait_started())
            .await
            .expect("old close did not start");

        new.register_tun("anet1").await.expect("new registration");
        gate.release();
        timeout(Duration::from_secs(4), old_close)
            .await
            .expect("old close timed out")
            .expect("old close task")
            .expect("old close");

        assert_eq!(old.lifecycle(), SessionLifecycle::Closed);
        assert_eq!(new.lifecycle(), SessionLifecycle::Active);
        assert!(!new.gate().is_terminal());
        assert_eq!(
            state.calls.lock().unwrap().as_slice(),
            [
                "close:11".to_string(),
                "register:12:anet1".to_string()
            ]
            .as_slice()
        );

        *state.close_gate.lock().unwrap() = None;
        new.close().await.expect("new close");
        assert_eq!(
            state.calls.lock().unwrap().as_slice(),
            [
                "close:11".to_string(),
                "register:12:anet1".to_string(),
                "close:12".to_string()
            ]
            .as_slice()
        );
    }

    #[tokio::test]
    async fn session_network_invalidation_is_terminal() {
        let state = Arc::new(FakeState::default());
        let session = session(&state, 11);

        session.invalidate_network();
        assert!(session.gate().is_terminal());
        assert!(session.gate().network_invalidated());
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn non_windows_platform_does_not_open_session() {
        let state = Arc::new(FakeState::default());
        *state.open_lease.lock().unwrap() = Some(11);

        let session = open_dns_refresh_session(
            Arc::new(CoreConfig::default()),
            ServerConfig::default(),
            fake_route_manager(&state),
        )
        .await
        .expect("platform call");

        assert!(session.is_none());
        assert!(state.calls.lock().unwrap().is_empty());
    }
}

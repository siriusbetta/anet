use super::dns_refresh_platform::{DnsRefreshSession, RefreshGate};
use super::websocket::PinnedTargets;
#[cfg(target_os = "windows")]
use crate::config::{CoreConfig, ServerConfig};
use crate::traits::{BypassRouteOutcome, LiveBypassAnchor, TunIdentityNotReady};
use anyhow::{bail, Result};
#[cfg(target_os = "windows")]
use anyhow::Context;
use hickory_resolver::config::{
    LookupIpStrategy, NameServerConfigGroup, ResolveHosts, ResolverConfig, ResolverOpts,
};
use log::{debug, info, warn};
use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const INITIAL_DELAY: Duration = Duration::from_secs(1);
const MIN_INTERVAL: Duration = Duration::from_secs(5);
const QUERY_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_DYNAMIC_ROUTES: usize = 16;

/// Состояние single-flight и обязательного полного переподключения.
#[derive(Default)]
struct RefreshState {
    in_flight: AtomicBool,
    fallback_required: AtomicBool,
    anchor_invalid: AtomicBool,
    last_attempt: StdMutex<Option<Instant>>,
}

impl RefreshState {
    fn try_begin(&self) -> Option<RefreshInFlightGuard<'_>> {
        if self
            .in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Some(RefreshInFlightGuard { state: self })
        } else {
            None
        }
    }

    fn rate_limit_allows(&self) -> bool {
        let now = Instant::now();
        let mut last = self
            .last_attempt
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match *last {
            Some(previous) if now.duration_since(previous) < MIN_INTERVAL => false,
            _ => {
                *last = Some(now);
                true
            }
        }
    }

    fn mark_fallback_required(&self, reason: &str) {
        if !self.fallback_required.swap(true, Ordering::AcqRel) {
            warn!("[WS-DNS] full reconnect required: {}", reason);
        }
    }

    fn mark_anchor_invalid(&self, reason: &str) {
        self.anchor_invalid.store(true, Ordering::Release);
        self.mark_fallback_required(reason);
    }

    fn fallback_required(&self) -> bool {
        self.fallback_required.load(Ordering::Acquire)
    }

    fn anchor_invalid(&self) -> bool {
        self.anchor_invalid.load(Ordering::Acquire)
    }
}

struct RefreshInFlightGuard<'a> {
    state: &'a RefreshState,
}

impl Drop for RefreshInFlightGuard<'_> {
    fn drop(&mut self) {
        self.state.in_flight.store(false, Ordering::Release);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RefreshApplyOutcome {
    Published(u64),
    Unchanged,
    LimitReached { current: usize, candidates: usize },
    AnchorChanged,
    Cancelled,
}

struct RefreshRequest {
    done: oneshot::Sender<()>,
    cancel_rx: watch::Receiver<u64>,
    cancel_baseline: u64,
}

struct RefreshControl {
    closed: bool,
    worker: Option<JoinHandle<()>>,
    request_rx: Option<mpsc::UnboundedReceiver<RefreshRequest>>,
}

enum ShutdownStatus {
    Idle,
    Running(watch::Sender<bool>),
    Done,
}

struct ShutdownState {
    status: StdMutex<ShutdownStatus>,
}

impl Default for ShutdownState {
    fn default() -> Self {
        Self {
            status: StdMutex::new(ShutdownStatus::Idle),
        }
    }
}

struct WorkerInputs {
    targets: Arc<PinnedTargets>,
    port: u16,
    session: Arc<dyn DnsRefreshSession>,
    initial_ips: HashSet<Ipv4Addr>,
}

/// Владелец единственного refresh-worker транспорта и его drain.
pub(super) struct RefreshController {
    state: Arc<RefreshState>,
    shutdown_tx: watch::Sender<bool>,
    request_tx: mpsc::UnboundedSender<RefreshRequest>,
    control: StdMutex<RefreshControl>,
    inputs: Arc<WorkerInputs>,
    gate: Arc<RefreshGate>,
    shutdown: Arc<ShutdownState>,
}

impl RefreshController {
    pub(super) fn new(
        port: u16,
        targets: Arc<PinnedTargets>,
        session: Arc<dyn DnsRefreshSession>,
    ) -> Arc<Self> {
        let initial_ips: HashSet<Ipv4Addr> = targets
            .current_addrs()
            .iter()
            .filter_map(|addr| match addr.ip() {
                IpAddr::V4(ip) => Some(ip),
                IpAddr::V6(_) => None,
            })
            .collect();
        let gate = session.gate();
        let inputs = Arc::new(WorkerInputs {
            targets,
            port,
            session,
            initial_ips,
        });
        let (request_tx, request_rx) = mpsc::unbounded_channel();
        let (shutdown_tx, _) = watch::channel(false);

        Arc::new(Self {
            state: Arc::new(RefreshState::default()),
            shutdown_tx,
            request_tx,
            control: StdMutex::new(RefreshControl {
                closed: false,
                worker: None,
                request_rx: Some(request_rx),
            }),
            inputs,
            gate,
            shutdown: Arc::new(ShutdownState::default()),
        })
    }

    /// Запросить refresh. Возвращённый oneshot завершится, когда запрос покрыт/отменён.
    pub(super) fn request(&self) -> Option<oneshot::Receiver<()>> {
        let mut control = self
            .control
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if control.closed {
            debug!("[WS-DNS] refresh request ignored: transport is shutting down");
            return None;
        }
        let Some((cancel_baseline, cancel_rx)) = self.gate.begin_request() else {
            debug!("[WS-DNS] refresh request ignored: refresh session is terminal");
            return None;
        };

        if control.worker.is_none() {
            let Some(request_rx) = control.request_rx.take() else {
                return None;
            };
            let state = self.state.clone();
            let inputs = self.inputs.clone();
            let shutdown_rx = self.shutdown_tx.subscribe();
            let gate = self.gate.clone();
            control.worker = Some(tokio::spawn(run_refresh_worker(
                request_rx,
                state,
                shutdown_rx,
                inputs,
                gate,
            )));
            info!("[WS-DNS] refresh worker started");
        }

        let (done_tx, done_rx) = oneshot::channel();
        let request = RefreshRequest {
            done: done_tx,
            cancel_rx,
            cancel_baseline,
        };
        if self.request_tx.send(request).is_err() {
            return None;
        }
        Some(done_rx)
    }

    /// Отменить текущий запрос. Сам worker остаётся жив для следующих reconnect.
    pub(super) fn cancel(&self) {
        self.gate.cancel();
    }

    /// Закрыть приём новых запросов и разбудить worker. Не блокирует.
    pub(super) fn signal_shutdown(&self) {
        let mut control = self
            .control
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        control.closed = true;
        control.request_rx.take();
        self.gate.shutdown();
        drop(control);
        let _ = self.shutdown_tx.send(true);
    }

    /// Остановить worker и дождаться его завершения. Используется drain перед restore_routes.
    pub(super) async fn shutdown_and_wait(&self) {
        self.signal_shutdown();
        let (receiver, sender) = {
            let mut state = self
                .shutdown
                .status
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let existing = match &*state {
                ShutdownStatus::Done => return,
                ShutdownStatus::Running(sender) => Some(sender.clone()),
                ShutdownStatus::Idle => None,
            };
            if let Some(sender) = existing {
                (sender.subscribe(), None)
            } else {
                let (sender, receiver) = watch::channel(false);
                *state = ShutdownStatus::Running(sender.clone());
                (receiver, Some(sender))
            }
        };

        if let Some(sender) = sender {
            let worker = {
                let mut control = self
                    .control
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                control.worker.take()
            };
            let state = self.shutdown.clone();
            let session = self.inputs.session.clone();
            let lease_suffix = session
                .lease_id()
                .map(|lease| format!(" (lease {lease})"))
                .unwrap_or_default();

            tokio::spawn(async move {
                info!("[WS-DNS] drain started{}", lease_suffix);
                if let Some(worker) = worker {
                    if let Err(error) = worker.await {
                        warn!(
                            "[WS-DNS] refresh worker join failed{}: {}",
                            lease_suffix, error
                        );
                    }
                }
                let close_result = session.close().await;
                let cleanup_ok = close_result.is_ok();
                match close_result {
                    Ok(()) => info!("[WS-DNS] drain complete{}", lease_suffix),
                    Err(error) => warn!(
                        "[WS-DNS] drain finished with cleanup error{}: {:#}",
                        lease_suffix, error
                    ),
                }
                {
                    let mut state = state
                        .status
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    *state = if cleanup_ok {
                        ShutdownStatus::Done
                    } else {
                        ShutdownStatus::Idle
                    };
                }
                let _ = sender.send(true);
            });
        }

        wait_for_shutdown(receiver).await;
    }

    pub(super) fn fallback_required(&self) -> bool {
        self.state.fallback_required() || self.gate.network_invalidated()
    }

    pub(super) fn network_invalidated(&self) -> bool {
        self.gate.network_invalidated()
    }

    pub(super) fn anchor_invalid(&self) -> bool {
        self.state.anchor_invalid()
    }
}

async fn wait_for_shutdown(mut receiver: watch::Receiver<bool>) {
    loop {
        if *receiver.borrow() {
            return;
        }
        if receiver.changed().await.is_err() {
            return;
        }
    }
}

async fn run_refresh_worker(
    mut request_rx: mpsc::UnboundedReceiver<RefreshRequest>,
    state: Arc<RefreshState>,
    mut shutdown_rx: watch::Receiver<bool>,
    inputs: Arc<WorkerInputs>,
    gate: Arc<RefreshGate>,
) {
    let mut dynamic_ips = HashSet::new();
    let mut gate_rx = gate.subscribe();
    info!("[WS-DNS] refresh worker ready");

    loop {
        if *shutdown_rx.borrow() || gate.is_terminal() {
            break;
        }
        let request = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            changed = gate_rx.changed() => {
                if changed.is_err() || gate.is_terminal() {
                    break;
                }
                continue
            }
            request = request_rx.recv() => match request {
                Some(request) => request,
                None => break,
            },
        };
        let pending_requests = request_rx.len();
        if pending_requests > 0 {
            info!(
                "[WS-DNS] refresh requests pending={}; queue is unbounded",
                pending_requests
            );
        }

        let RefreshRequest {
            done,
            mut cancel_rx,
            cancel_baseline,
        } = request;
        if gate.is_terminal() {
            let _ = done.send(());
            break;
        }
        {
            match state.try_begin() {
                Some(_guard) => {
                    let mut request_shutdown = shutdown_rx.clone();
                    execute_refresh(
                        &mut cancel_rx,
                        &mut request_shutdown,
                        &state,
                        &inputs,
                        &mut dynamic_ips,
                        cancel_baseline,
                    )
                    .await;
                }
                None => {
                    warn!("[WS-DNS] refresh request ignored: previous refresh still in flight");
                }
            }
        }
        let _ = done.send(());
    }
    info!("[WS-DNS] refresh worker stopped");
}

async fn execute_refresh(
    cancel_rx: &mut watch::Receiver<u64>,
    shutdown_rx: &mut watch::Receiver<bool>,
    state: &RefreshState,
    inputs: &WorkerInputs,
    dynamic_ips: &mut HashSet<Ipv4Addr>,
    cancel_baseline: u64,
) {
    info!("[WS-DNS] refresh triggered by reconnect attempt");
    let lease_suffix = inputs
        .session
        .lease_id()
        .map(|lease| format!(" (lease {lease})"))
        .unwrap_or_default();

    if state.fallback_required() {
        info!("[WS-DNS] refresh skipped: full reconnect already required");
        return;
    }

    if !delay_or_cancel(INITIAL_DELAY, cancel_rx, shutdown_rx).await {
        info!("[WS-DNS] refresh cancelled during initial delay");
        return;
    }

    if !state.rate_limit_allows() {
        info!(
            "[WS-DNS] refresh skipped: minimum interval {}s not elapsed",
            MIN_INTERVAL.as_secs()
        );
        return;
    }

    if is_cancelled(cancel_rx, shutdown_rx) {
        info!("[WS-DNS] refresh cancelled before checking physical anchor");
        return;
    }

    let anchor = match inputs.session.live_anchor().await {
        Ok(Some(anchor)) => anchor,
        Ok(None) => {
            state.mark_anchor_invalid("physical bypass anchor is unavailable");
            return;
        }
        Err(error) if error.downcast_ref::<TunIdentityNotReady>().is_some() => {
            info!(
                "[WS-DNS] refresh deferred: own TUN identity is not registered{}",
                lease_suffix
            );
            return;
        }
        Err(error) => {
            state.mark_anchor_invalid(&format!("physical bypass anchor is invalid: {error:#}"));
            return;
        }
    };
    if is_cancelled(cancel_rx, shutdown_rx) {
        info!("[WS-DNS] refresh cancelled after physical anchor check");
        return;
    }
    if !anchor.gateway.is_ipv4() {
        state.mark_anchor_invalid("physical bypass anchor is not IPv4");
        return;
    }
    info!(
        "[WS-DNS] physical anchor ifindex={} gateway={}",
        anchor.ifindex, anchor.gateway
    );

    if is_cancelled(cancel_rx, shutdown_rx) {
        info!("[WS-DNS] refresh cancelled before DNS lookup");
        return;
    }

    let resolved = match await_with_timeout(
        QUERY_TIMEOUT,
        inputs.session.resolve_ipv4(anchor.ifindex),
        cancel_rx,
        shutdown_rx,
    )
    .await
    {
        AwaitOutcome::Completed(Ok(ips)) if !ips.is_empty() => ips,
        AwaitOutcome::Completed(Ok(_)) => {
            warn!("[WS-DNS] DNS returned no A records; keeping old target set");
            return;
        }
        AwaitOutcome::Completed(Err(error)) => {
            warn!(
                "[WS-DNS] DNS refresh failed; keeping old target set: {error:#}"
            );
            return;
        }
        AwaitOutcome::TimedOut => {
            warn!("[WS-DNS] DNS refresh timed out; keeping old target set");
            return;
        }
        AwaitOutcome::Aborted => {
            info!("[WS-DNS] refresh cancelled during DNS lookup");
            return;
        }
    };
    info!("[WS-DNS] DNS result A={:?}", resolved);

    if is_cancelled(cancel_rx, shutdown_rx) {
        info!("[WS-DNS] refresh cancelled after DNS lookup");
        return;
    }

    let anchor_after_dns = match inputs.session.live_anchor().await {
        Ok(Some(current_anchor)) if current_anchor == anchor => current_anchor,
        Ok(Some(_)) => {
            state.mark_anchor_invalid("physical bypass anchor changed during DNS lookup");
            return;
        }
        Ok(None) => {
            state.mark_anchor_invalid("physical bypass anchor disappeared during DNS lookup");
            return;
        }
        Err(error) if error.downcast_ref::<TunIdentityNotReady>().is_some() => {
            info!(
                "[WS-DNS] refresh stopped after DNS: own TUN identity is not registered{}",
                lease_suffix
            );
            return;
        }
        Err(error) => {
            state.mark_anchor_invalid(&format!(
                "physical bypass anchor became invalid during DNS lookup: {error:#}"
            ));
            return;
        }
    };
    info!(
        "[WS-DNS] physical anchor still valid after DNS: ifindex={} gateway={}",
        anchor_after_dns.ifindex, anchor_after_dns.gateway
    );

    let outcome = apply_refreshed_targets(
        &inputs.targets,
        inputs.session.as_ref(),
        anchor,
        &inputs.initial_ips,
        dynamic_ips,
        inputs.port,
        resolved,
        || is_cancelled(cancel_rx, shutdown_rx),
        cancel_baseline,
    )
    .await;

    match outcome {
        Ok(RefreshApplyOutcome::Published(epoch)) => {
            info!("[WS-DNS] target set published; target_epoch={}", epoch);
        }
        Ok(RefreshApplyOutcome::Unchanged) => {
            info!("[WS-DNS] target set unchanged");
        }
        Ok(RefreshApplyOutcome::LimitReached {
            current,
            candidates,
        }) => {
            state.mark_fallback_required(&format!(
                "dynamic bypass route limit reached: current={}, candidates={}, limit={}",
                current, candidates, MAX_DYNAMIC_ROUTES
            ));
        }
        Ok(RefreshApplyOutcome::AnchorChanged) => {
            state.mark_anchor_invalid("physical bypass anchor changed during route update");
        }
        Ok(RefreshApplyOutcome::Cancelled) => {
            info!("[WS-DNS] refresh cancelled before publishing target set");
        }
        Err(error) => {
            warn!(
                "[WS-DNS] route update failed; keeping old target set: {error:#}"
            );
        }
    }
}

async fn delay_or_cancel(
    duration: Duration,
    cancel_rx: &mut watch::Receiver<u64>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    if *shutdown_rx.borrow() {
        return false;
    }
    tokio::select! {
        biased;
        _ = cancel_rx.changed() => false,
        _ = shutdown_rx.changed() => false,
        _ = tokio::time::sleep(duration) => true,
    }
}

enum AwaitOutcome<T> {
    Completed(T),
    TimedOut,
    Aborted,
}

async fn await_with_timeout<F, T>(
    duration: Duration,
    future: F,
    cancel_rx: &mut watch::Receiver<u64>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> AwaitOutcome<T>
where
    F: Future<Output = T>,
{
    if *shutdown_rx.borrow() {
        return AwaitOutcome::Aborted;
    }
    let future = future;
    tokio::pin!(future);
    tokio::select! {
        biased;
        _ = cancel_rx.changed() => AwaitOutcome::Aborted,
        _ = shutdown_rx.changed() => AwaitOutcome::Aborted,
        result = timeout(duration, &mut future) => match result {
            Ok(value) => AwaitOutcome::Completed(value),
            Err(_) => AwaitOutcome::TimedOut,
        },
    }
}

fn is_cancelled(
    cancel_rx: &watch::Receiver<u64>,
    shutdown_rx: &watch::Receiver<bool>,
) -> bool {
    *shutdown_rx.borrow() || cancel_rx.has_changed().unwrap_or(true)
}

async fn apply_refreshed_targets<F>(
    targets: &PinnedTargets,
    session: &dyn DnsRefreshSession,
    anchor: LiveBypassAnchor,
    initial_ips: &HashSet<Ipv4Addr>,
    dynamic_ips: &mut HashSet<Ipv4Addr>,
    port: u16,
    mut resolved: Vec<Ipv4Addr>,
    mut is_cancelled: F,
    cancel_baseline: u64,
) -> Result<RefreshApplyOutcome>
where
    F: FnMut() -> bool + Send,
{
    if is_cancelled() {
        return Ok(RefreshApplyOutcome::Cancelled);
    }
    // Не добавляем bypass к local/special-адресам, даже если их вернул upstream DNS.
    resolved.retain(|ip| {
        !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
    });
    if resolved.is_empty() {
        bail!("no IPv4 addresses to publish");
    }
    resolved.sort_unstable();
    resolved.dedup();

    let candidates: Vec<Ipv4Addr> = resolved
        .iter()
        .copied()
        .filter(|ip| !initial_ips.contains(ip) && !dynamic_ips.contains(ip))
        .collect();

    // Проверка лимита выполняется ДО первого добавления: частичное добавление
    // при достижении лимита недопустимо.
    if dynamic_ips.len() + candidates.len() > MAX_DYNAMIC_ROUTES {
        info!(
            "[WS-DNS] dynamic bypass limit reached: current={}, candidates={}, limit={}",
            dynamic_ips.len(),
            candidates.len(),
            MAX_DYNAMIC_ROUTES
        );
        return Ok(RefreshApplyOutcome::LimitReached {
            current: dynamic_ips.len(),
            candidates: candidates.len(),
        });
    }

    // Проверяем фактическое наличие всех динамических bypass-маршрутов,
    // включая уже учтённые в dynamic_ips: маршрут мог исчезнуть из таблицы.
    let non_initial: Vec<Ipv4Addr> = resolved
        .iter()
        .copied()
        .filter(|ip| !initial_ips.contains(ip))
        .collect();

    for ip in non_initial {
        if is_cancelled() {
            return Ok(RefreshApplyOutcome::Cancelled);
        }
        let target = IpAddr::V4(ip);
        match session.prepare_target(target, 32).await {
            Ok(registration) => {
                match registration.outcome {
                    BypassRouteOutcome::Added => {
                        dynamic_ips.insert(ip);
                        info!(
                            "[WS-DNS] bypass route added: {}/32 (dynamic={}/{})",
                            target,
                            dynamic_ips.len(),
                            MAX_DYNAMIC_ROUTES
                        );
                    }
                    BypassRouteOutcome::AlreadyOwned => {
                        dynamic_ips.insert(ip);
                        info!(
                            "[WS-DNS] bypass route already owned by ANET: {}/32 (dynamic={}/{})",
                            target,
                            dynamic_ips.len(),
                            MAX_DYNAMIC_ROUTES
                        );
                    }
                    BypassRouteOutcome::AlreadyExternal => {
                        dynamic_ips.remove(&ip);
                        info!(
                            "[WS-DNS] bypass route already exists externally: {}/32 (dynamic={}/{})",
                            target,
                            dynamic_ips.len(),
                            MAX_DYNAMIC_ROUTES
                        );
                    }
                }
                if !registration.publishable {
                    return Err(anyhow::anyhow!(
                        "dynamic bypass route {target}/32 failed post-check and is not publishable; new target set is not published"
                    ));
                }
            }
            Err(error) => {
                return Err(error.context(format!(
                    "failed to add dynamic bypass route {target}/32"
                )));
            }
        }
    }

    if is_cancelled() {
        return Ok(RefreshApplyOutcome::Cancelled);
    }

    match session.live_anchor().await {
        Ok(Some(current)) if current == anchor => {}
        Err(error) if error.downcast_ref::<TunIdentityNotReady>().is_some() => {
            let lease_suffix = session
                .lease_id()
                .map(|lease| format!(" (lease {lease})"))
                .unwrap_or_default();
            info!(
                "[WS-DNS] refresh stopped before publication: own TUN identity is not registered{}",
                lease_suffix
            );
            return Ok(RefreshApplyOutcome::Cancelled);
        }
        Ok(_) | Err(_) => {
            info!("[WS-DNS] physical anchor changed or became invalid during route update");
            return Ok(RefreshApplyOutcome::AnchorChanged);
        }
    }

    if is_cancelled() {
        return Ok(RefreshApplyOutcome::Cancelled);
    }

    let new_addrs: Vec<SocketAddr> = resolved
        .into_iter()
        .map(|ip| SocketAddr::new(IpAddr::V4(ip), port))
        .collect();
    let old_addrs = targets.current_addrs();
    info!(
        "[WS-DNS] target update old={:?} new={:?}",
        old_addrs.as_ref(),
        new_addrs
    );
    let published =
        session
            .gate()
            .publish_if_current(cancel_baseline, || targets.publish_addrs(new_addrs));
    match published {
        Some(Some(epoch)) => Ok(RefreshApplyOutcome::Published(epoch)),
        Some(None) => Ok(RefreshApplyOutcome::Unchanged),
        None => Ok(RefreshApplyOutcome::Cancelled),
    }
}

pub(super) fn has_configured_ipv4_dns(dns_servers: &[String]) -> bool {
    dns_servers
        .iter()
        .any(|value| matches!(value.trim().parse::<IpAddr>(), Ok(IpAddr::V4(_))))
}

fn build_resolver_config(dns_servers: &[String]) -> Result<ResolverConfig> {
    let mut ipv4_servers = Vec::new();
    for value in dns_servers {
        if let Ok(IpAddr::V4(ip)) = value.trim().parse::<IpAddr>() {
            if !ipv4_servers.contains(&ip) {
                ipv4_servers.push(ip);
            }
        }
    }
    if ipv4_servers.is_empty() {
        bail!("no configured IPv4 DNS servers; refresh will not use the system resolver");
    }

    let ips: Vec<IpAddr> = ipv4_servers.into_iter().map(IpAddr::V4).collect();
    let group = NameServerConfigGroup::from_ips_clear(&ips, 53, true);
    Ok(ResolverConfig::from_parts(None, Vec::new(), group))
}

fn resolver_opts() -> ResolverOpts {
    let mut options = ResolverOpts::default();
    options.timeout = Duration::from_millis(1000);
    options.attempts = 1;
    options.cache_size = 0;
    options.use_hosts_file = ResolveHosts::Never;
    options.ip_strategy = LookupIpStrategy::Ipv4Only;
    options.try_tcp_on_error = true;
    options.case_randomization = true;
    options.num_concurrent_reqs = 1;
    options
}

#[cfg(target_os = "windows")]
mod windows_dns {
    use super::*;
    use hickory_resolver::name_server::GenericConnector;
    use hickory_resolver::proto::runtime::iocompat::AsyncIoTokioAsStd;
    use hickory_resolver::proto::runtime::{
        RuntimeProvider, TokioHandle, TokioRuntimeProvider, TokioTime,
    };
    use hickory_resolver::Resolver;
    use std::future::Future;
    use std::io;
    use std::os::windows::io::{AsRawSocket, RawSocket};
    use std::pin::Pin;
    use tokio::net::{TcpSocket, UdpSocket};
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IP_UNICAST_IF,
    };

    #[derive(Clone)]
    struct InterfaceRuntimeProvider {
        inner: TokioRuntimeProvider,
        ifindex: u32,
    }

    impl InterfaceRuntimeProvider {
        fn new(ifindex: u32) -> Self {
            Self {
                inner: TokioRuntimeProvider::default(),
                ifindex,
            }
        }
    }

    impl RuntimeProvider for InterfaceRuntimeProvider {
        type Handle = TokioHandle;
        type Timer = TokioTime;
        type Udp = UdpSocket;
        type Tcp = AsyncIoTokioAsStd<tokio::net::TcpStream>;

        fn create_handle(&self) -> Self::Handle {
            self.inner.create_handle()
        }

        fn connect_tcp(
            &self,
            server_addr: SocketAddr,
            bind_addr: Option<SocketAddr>,
            timeout: Option<Duration>,
        ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Tcp>>>> {
            let ifindex = self.ifindex;
            Box::pin(async move {
                if !server_addr.is_ipv4() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "interface-bound DNS refresh supports IPv4 only",
                    ));
                }

                let tcp = TcpSocket::new_v4()?;
                apply_unicast_if(tcp.as_raw_socket(), ifindex)?;
                tcp.set_nodelay(true)?;
                if let Some(bind_addr) = bind_addr {
                    if !bind_addr.is_ipv4() {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "interface-bound DNS refresh supports IPv4 only",
                        ));
                    }
                    tcp.bind(bind_addr)?;
                }

                let connect = tcp.connect(server_addr);
                let stream = match timeout {
                    Some(duration) => tokio::time::timeout(duration, connect)
                        .await
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::TimedOut,
                                "interface-bound DNS TCP connect timed out",
                            )
                        })??,
                    None => connect.await?,
                };
                Ok(AsyncIoTokioAsStd(stream))
            })
        }

        fn bind_udp(
            &self,
            local_addr: SocketAddr,
            server_addr: SocketAddr,
        ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Udp>>>> {
            let ifindex = self.ifindex;
            Box::pin(async move {
                if !local_addr.is_ipv4() || !server_addr.is_ipv4() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "interface-bound DNS refresh supports IPv4 only",
                    ));
                }

                let socket = UdpSocket::bind(local_addr).await?;
                apply_unicast_if(socket.as_raw_socket(), ifindex)?;
                Ok(socket)
            })
        }
    }

    /// Windows: IP_UNICAST_IF задаёт исходящий IPv4-интерфейс для сокета.
    /// Значение ifindex передаётся в сетевом порядке байт согласно Winsock.
    fn apply_unicast_if(socket: RawSocket, ifindex: u32) -> io::Result<()> {
        let optval = ifindex.to_be();
        let rc = unsafe {
            setsockopt(
                socket as usize,
                IPPROTO_IP,
                IP_UNICAST_IF,
                std::ptr::from_ref(&optval).cast(),
                std::mem::size_of::<u32>() as i32,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(super) async fn resolve_ipv4(
        config: &CoreConfig,
        server: &ServerConfig,
        ifindex: u32,
    ) -> Result<Vec<Ipv4Addr>> {
        let (host, _) = server.host_port()?;
        let query_name = if host.ends_with('.') {
            host
        } else {
            format!("{host}.")
        };
        let resolver_config = build_resolver_config(&config.main.dns_server_list)?;
        let provider = InterfaceRuntimeProvider::new(ifindex);
        let resolver: Resolver<GenericConnector<InterfaceRuntimeProvider>> =
            Resolver::builder_with_config(resolver_config, GenericConnector::new(provider))
                .with_options(resolver_opts())
                .build();

        let lookup = resolver
            .ipv4_lookup(query_name.as_str())
            .await
            .with_context(|| format!("hickory A lookup failed for {query_name}"))?;
        let mut ips: Vec<Ipv4Addr> = lookup.iter().map(|record| record.0).collect();
        ips.sort_unstable();
        ips.dedup();
        Ok(ips)
    }
}

#[cfg(target_os = "windows")]
pub(super) async fn resolve_configured_ipv4(
    config: &CoreConfig,
    server: &ServerConfig,
    ifindex: u32,
) -> Result<Vec<Ipv4Addr>> {
    windows_dns::resolve_ipv4(config, server, ifindex).await
}

pub(super) use has_configured_ipv4_dns as supports_configured_dns;

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;
    use crate::traits::{
        BypassRouteRegistration, DynamicBypassLease, RouteManager,
    };
    use futures::task::noop_waker_ref;
    use std::future::Future;
    use std::net::{IpAddr, Ipv4Addr};
    use std::pin::Pin;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;
    use std::task::{Context, Poll};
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

    #[derive(Default)]
    struct FakeSessionExtras {
        close_gate: Option<Arc<TestGate>>,
        resolved: Option<Vec<Ipv4Addr>>,
        resolve_gate: Option<Arc<TestGate>>,
        prepare_gate: Option<Arc<TestGate>>,
    }

    #[derive(Default)]
    struct FakeRouteState {
        calls: Mutex<Vec<IpAddr>>,
        identity_not_ready: AtomicBool,
        live_calls: AtomicUsize,
        identity_not_ready_returns: AtomicUsize,
        fail_on: Mutex<HashSet<IpAddr>>,
        external: Mutex<HashSet<IpAddr>>,
        owned: Mutex<HashSet<IpAddr>>,
        unverified: Mutex<HashSet<IpAddr>>,
        closed_leases: Mutex<Vec<DynamicBypassLease>>,
    }

    struct FakeRouteManager {
        anchor: LiveBypassAnchor,
        state: Arc<FakeRouteState>,
    }

    #[async_trait::async_trait]
    impl RouteManager for FakeRouteManager {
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

        async fn close_dynamic_bypass_lease(
            &self,
            lease: DynamicBypassLease,
        ) -> Result<()> {
            self.state
                .closed_leases
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(lease);
            Ok(())
        }

        async fn live_bypass_anchor(
            &self,
            _lease: DynamicBypassLease,
        ) -> Result<Option<LiveBypassAnchor>> {
            self.state.live_calls.fetch_add(1, Ordering::SeqCst);
            if self.state.identity_not_ready.load(Ordering::SeqCst) {
                self.state
                    .identity_not_ready_returns
                    .fetch_add(1, Ordering::SeqCst);
                return Err(TunIdentityNotReady.into());
            }
            Ok(Some(self.anchor))
        }

        async fn ensure_dynamic_bypass_route(
            &self,
            _lease: DynamicBypassLease,
            target: IpAddr,
            _prefix: u8,
        ) -> Result<BypassRouteRegistration> {
            self.state
                .calls
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(target);
            if self
                .state
                .fail_on
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains(&target)
            {
                bail!("injected route failure for {target}");
            }
            if self
                .state
                .external
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains(&target)
            {
                return Ok(BypassRouteRegistration {
                    outcome: BypassRouteOutcome::AlreadyExternal,
                    publishable: true,
                });
            }
            let mut owned = self
                .state
                .owned
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let outcome = if owned.insert(target) {
                BypassRouteOutcome::Added
            } else {
                BypassRouteOutcome::AlreadyOwned
            };
            let publishable = !self
                .state
                .unverified
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains(&target);
            Ok(BypassRouteRegistration {
                outcome,
                publishable,
            })
        }
    }

    struct BlockingRouteManager {
        anchor: LiveBypassAnchor,
        started: Arc<Semaphore>,
        release: Arc<Semaphore>,
    }

    #[async_trait::async_trait]
    impl RouteManager for BlockingRouteManager {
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
        async fn live_bypass_anchor(
            &self,
            _lease: DynamicBypassLease,
        ) -> Result<Option<LiveBypassAnchor>> {
            Ok(Some(self.anchor))
        }
        async fn ensure_dynamic_bypass_route(
            &self,
            _lease: DynamicBypassLease,
            _target: IpAddr,
            _prefix: u8,
        ) -> Result<BypassRouteRegistration> {
            self.started.add_permits(1);
            let _permit = self
                .release
                .acquire()
                .await
                .map_err(|_| anyhow::anyhow!("blocking route release semaphore closed"))?;
            Ok(BypassRouteRegistration {
                outcome: BypassRouteOutcome::Added,
                publishable: true,
            })
        }
    }

    fn ipv4(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    fn addr(ip: Ipv4Addr) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(ip), 443)
    }

    fn targets(ips: &[Ipv4Addr]) -> Arc<PinnedTargets> {
        Arc::new(PinnedTargets::new_for_test(
            "vpn.example.com:443",
            ips.iter().copied().map(addr).collect(),
        ))
    }

    fn anchor() -> LiveBypassAnchor {
        LiveBypassAnchor {
            gateway: IpAddr::V4(ipv4(192, 0, 2, 1)),
            ifindex: 7,
            luid: Some(7),
        }
    }

    fn fake_route_manager() -> (Arc<FakeRouteManager>, Arc<FakeRouteState>) {
        let state = Arc::new(FakeRouteState::default());
        (
            Arc::new(FakeRouteManager {
                anchor: anchor(),
                state: state.clone(),
            }),
            state,
        )
    }

    struct FakeRefreshSession {
        route_manager: Arc<dyn RouteManager>,
        lease: DynamicBypassLease,
        gate: Arc<RefreshGate>,
        closed: AtomicBool,
        close_gate: Option<Arc<TestGate>>,
        resolved: Option<Vec<Ipv4Addr>>,
        resolve_gate: Option<Arc<TestGate>>,
        prepare_gate: Option<Arc<TestGate>>,
    }

    #[async_trait::async_trait]
    impl DnsRefreshSession for FakeRefreshSession {
        fn gate(&self) -> Arc<RefreshGate> {
            self.gate.clone()
        }

        async fn register_tun(&self, _interface_name: &str) -> Result<()> {
            Ok(())
        }

        async fn live_anchor(&self) -> Result<Option<LiveBypassAnchor>> {
            self.route_manager.live_bypass_anchor(self.lease).await
        }

        async fn resolve_ipv4(&self, _ifindex: u32) -> Result<Vec<Ipv4Addr>> {
            if let Some(gate) = &self.resolve_gate {
                gate.started.add_permits(1);
                let _permit = gate
                    .release
                    .acquire()
                    .await
                    .expect("resolve gate release");
            }
            match &self.resolved {
                Some(ips) => Ok(ips.clone()),
                None => bail!("FakeRefreshSession does not resolve DNS"),
            }
        }

        async fn prepare_target(
            &self,
            target: IpAddr,
            prefix: u8,
        ) -> Result<BypassRouteRegistration> {
            if let Some(gate) = &self.prepare_gate {
                gate.started.add_permits(1);
                let _permit = gate
                    .release
                    .acquire()
                    .await
                    .expect("prepare gate release");
            }
            self.route_manager
                .ensure_dynamic_bypass_route(self.lease, target, prefix)
                .await
        }

        async fn close(&self) -> Result<()> {
            if let Some(gate) = &self.close_gate {
                gate.started.add_permits(1);
                let _permit = gate
                    .release
                    .acquire()
                    .await
                    .expect("close gate release");
            }
            if self.closed.swap(true, Ordering::AcqRel) {
                return Ok(());
            }
            self.route_manager
                .close_dynamic_bypass_lease(self.lease)
                .await
        }
    }

    fn fake_session(
        route_manager: Arc<dyn RouteManager>,
        lease: DynamicBypassLease,
    ) -> Arc<FakeRefreshSession> {
        fake_session_with(route_manager, lease, FakeSessionExtras::default())
    }

    fn fake_session_with(
        route_manager: Arc<dyn RouteManager>,
        lease: DynamicBypassLease,
        extras: FakeSessionExtras,
    ) -> Arc<FakeRefreshSession> {
        Arc::new(FakeRefreshSession {
            route_manager,
            lease,
            gate: Arc::new(RefreshGate::default()),
            closed: AtomicBool::new(false),
            close_gate: extras.close_gate,
            resolved: extras.resolved,
            resolve_gate: extras.resolve_gate,
            prepare_gate: extras.prepare_gate,
        })
    }

    fn baseline(session: &FakeRefreshSession) -> u64 {
        session
            .gate()
            .begin_request()
            .expect("refresh gate is active")
            .0
    }

    fn fake_controller(
        route_manager: Arc<dyn RouteManager>,
        lease: DynamicBypassLease,
        targets: Arc<PinnedTargets>,
    ) -> (Arc<RefreshController>, Arc<FakeRefreshSession>) {
        let session = fake_session(route_manager, lease);
        let controller = RefreshController::new(443, targets, session.clone());
        (controller, session)
    }

    struct StressRefreshSession {
        gate: Arc<RefreshGate>,
        resolved: Vec<Ipv4Addr>,
        resolve_calls: AtomicUsize,
        prepare_calls: AtomicUsize,
        active_resolves: AtomicUsize,
        max_active_resolves: AtomicUsize,
        resolve_times: Mutex<Vec<Instant>>,
        first_resolve_gate: Option<Arc<TestGate>>,
        closed: AtomicBool,
    }

    impl StressRefreshSession {
        fn new(
            resolved: Vec<Ipv4Addr>,
            first_resolve_gate: Option<Arc<TestGate>>,
        ) -> Arc<Self> {
            Arc::new(Self {
                gate: Arc::new(RefreshGate::default()),
                resolved,
                resolve_calls: AtomicUsize::new(0),
                prepare_calls: AtomicUsize::new(0),
                active_resolves: AtomicUsize::new(0),
                max_active_resolves: AtomicUsize::new(0),
                resolve_times: Mutex::new(Vec::new()),
                first_resolve_gate,
                closed: AtomicBool::new(false),
            })
        }
    }

    #[async_trait::async_trait]
    impl DnsRefreshSession for StressRefreshSession {
        fn gate(&self) -> Arc<RefreshGate> {
            self.gate.clone()
        }

        async fn register_tun(&self, _interface_name: &str) -> Result<()> {
            Ok(())
        }

        async fn live_anchor(&self) -> Result<Option<LiveBypassAnchor>> {
            Ok(Some(anchor()))
        }

        async fn resolve_ipv4(&self, _ifindex: u32) -> Result<Vec<Ipv4Addr>> {
            let call = self.resolve_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let active = self.active_resolves.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active_resolves
                .fetch_max(active, Ordering::SeqCst);
            self.resolve_times
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(Instant::now());
            if call == 1 {
                if let Some(gate) = &self.first_resolve_gate {
                    gate.started.add_permits(1);
                    let _permit = gate
                        .release
                        .acquire()
                        .await
                        .expect("stress resolve gate release");
                }
            }
            self.active_resolves.fetch_sub(1, Ordering::SeqCst);
            Ok(self.resolved.clone())
        }

        async fn prepare_target(
            &self,
            _target: IpAddr,
            _prefix: u8,
        ) -> Result<BypassRouteRegistration> {
            self.prepare_calls.fetch_add(1, Ordering::SeqCst);
            Ok(BypassRouteRegistration {
                outcome: BypassRouteOutcome::Added,
                publishable: true,
            })
        }

        async fn close(&self) -> Result<()> {
            self.closed.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn configured_dns_uses_only_ipv4_servers() {
        let config = build_resolver_config(&[
            "1.1.1.1".to_string(),
            "1.1.1.1".to_string(),
            "2001:4860:4860::8888".to_string(),
            "bad".to_string(),
        ])
        .unwrap();
        assert_eq!(config.name_servers().len(), 2);
        assert!(config
            .name_servers()
            .iter()
            .all(|server| server.socket_addr.is_ipv4()));
        assert!(build_resolver_config(&[]).is_err());
    }

    #[test]
    fn target_publish_is_atomic_and_bumps_epoch() {
        let old = ipv4(192, 0, 2, 10);
        let new = ipv4(203, 0, 113, 1);
        let targets = targets(&[old]);
        let epoch_rx = targets.subscribe_target_epoch();

        let epoch = targets.publish_addrs(vec![addr(new), addr(old)]).unwrap();
        assert_eq!(targets.current_target_epoch(), epoch);
        assert!(epoch_rx.has_changed().unwrap());
        assert_eq!(
            targets.current_addrs().as_slice(),
            &[addr(old), addr(new)][..]
        );
        assert_eq!(targets.publish_addrs(vec![addr(new), addr(old)]), None);
    }

    #[test]
    fn gate_blocks_publication_after_cancel_acceptance() {
        let gate = RefreshGate::default();
        let (baseline, _) = gate.begin_request().expect("active gate");
        assert_eq!(
            gate.publish_if_current(baseline, || 7usize),
            Some(7usize)
        );
        gate.cancel();
        assert_eq!(gate.publish_if_current(baseline, || 7usize), None);
    }

    #[test]
    fn refresh_in_flight_guard_resets_on_drop() {
        let state = RefreshState::default();
        let guard = state.try_begin().expect("first begin");
        assert!(state.in_flight.load(Ordering::Acquire));
        assert!(state.try_begin().is_none());
        drop(guard);
        assert!(!state.in_flight.load(Ordering::Acquire));
        assert!(state.try_begin().is_some());
    }

    #[tokio::test]
    async fn apply_publishes_after_adding_routes() {
        let old = ipv4(192, 0, 2, 10);
        let new = ipv4(203, 0, 113, 1);
        let targets = targets(&[old]);
        let initial = HashSet::from([old]);
        let mut dynamic = HashSet::new();
        let (route_manager, route_state) = fake_route_manager();
        let session = fake_session(route_manager, 1);

        let outcome = apply_refreshed_targets(
            &targets,
            session.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, new],
            || false,
            baseline(&session),
        )
        .await
        .unwrap();

        assert!(matches!(outcome, RefreshApplyOutcome::Published(_)));
        assert!(dynamic.contains(&new));
        assert_eq!(
            targets.current_addrs().as_slice(),
            &[addr(old), addr(new)][..]
        );
        let calls = {
            let guard = route_state
                .calls
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.as_slice().to_vec()
        };
        assert_eq!(calls, vec![IpAddr::V4(new)]);
    }

    #[tokio::test]
    async fn apply_keeps_old_targets_on_partial_route_failure() {
        let old = ipv4(192, 0, 2, 10);
        let first_new = ipv4(203, 0, 113, 1);
        let second_new = ipv4(203, 0, 113, 2);
        let targets = targets(&[old]);
        let initial = HashSet::from([old]);
        let mut dynamic = HashSet::new();
        let (route_manager, route_state) = fake_route_manager();
        route_state
            .fail_on
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(IpAddr::V4(second_new));
        let session = fake_session(route_manager, 1);

        let result = apply_refreshed_targets(
            &targets,
            session.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, first_new, second_new],
            || false,
            baseline(&session),
        )
        .await;

        assert!(result.is_err());
        assert!(dynamic.contains(&first_new));
        assert!(!dynamic.contains(&second_new));
        assert_eq!(targets.current_addrs().as_slice(), &[addr(old)][..]);
    }

    #[tokio::test]
    async fn apply_rejects_cap_before_adding_any_route() {
        let old = ipv4(192, 0, 2, 10);
        let new = ipv4(203, 0, 113, 1);
        let targets = targets(&[old]);
        let initial = HashSet::from([old]);
        let mut dynamic: HashSet<Ipv4Addr> =
            (0..MAX_DYNAMIC_ROUTES as u8).map(|i| ipv4(10, 0, 0, i + 1)).collect();
        let (route_manager, route_state) = fake_route_manager();
        let session = fake_session(route_manager, 1);

        let outcome = apply_refreshed_targets(
            &targets,
            session.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, new],
            || false,
            baseline(&session),
        )
        .await
        .unwrap();

        assert_eq!(
            outcome,
            RefreshApplyOutcome::LimitReached {
                current: MAX_DYNAMIC_ROUTES,
                candidates: 1,
            }
        );
        assert!(route_state
            .calls
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty());
        assert_eq!(targets.current_addrs().as_slice(), &[addr(old)][..]);
    }

    #[tokio::test]
    async fn apply_cancellation_does_not_add_or_publish() {
        let old = ipv4(192, 0, 2, 10);
        let new = ipv4(203, 0, 113, 1);
        let targets = targets(&[old]);
        let initial = HashSet::from([old]);
        let mut dynamic = HashSet::new();
        let (route_manager, route_state) = fake_route_manager();
        let session = fake_session(route_manager, 1);

        let outcome = apply_refreshed_targets(
            &targets,
            session.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, new],
            || true,
            baseline(&session),
        )
        .await
        .unwrap();

        assert_eq!(outcome, RefreshApplyOutcome::Cancelled);
        assert!(dynamic.is_empty());
        assert!(route_state
            .calls
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty());
        assert_eq!(targets.current_addrs().as_slice(), &[addr(old)][..]);
    }

    #[tokio::test]
    async fn apply_verifies_previously_tracked_dynamic_route() {
        let old = ipv4(192, 0, 2, 10);
        let new = ipv4(203, 0, 113, 1);
        let targets = targets(&[old]);
        let initial = HashSet::from([old]);
        let mut dynamic = HashSet::from([new]);
        let (route_manager, route_state) = fake_route_manager();
        route_state
            .owned
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(IpAddr::V4(new));
        let session = fake_session(route_manager, 1);

        let outcome = apply_refreshed_targets(
            &targets,
            session.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, new],
            || false,
            baseline(&session),
        )
        .await
        .unwrap();

        assert!(matches!(outcome, RefreshApplyOutcome::Published(_)));
        assert!(dynamic.contains(&new));
        assert_eq!(
            route_state
                .calls
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_slice(),
            [IpAddr::V4(new)].as_slice()
        );
    }

    #[tokio::test]
    async fn apply_does_not_publish_if_tracked_dynamic_route_is_missing() {
        let old = ipv4(192, 0, 2, 10);
        let new = ipv4(203, 0, 113, 1);
        let targets = targets(&[old]);
        let initial = HashSet::from([old]);
        let mut dynamic = HashSet::from([new]);
        let (route_manager, route_state) = fake_route_manager();
        route_state
            .fail_on
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(IpAddr::V4(new));
        let session = fake_session(route_manager, 1);

        let outcome = apply_refreshed_targets(
            &targets,
            session.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, new],
            || false,
            baseline(&session),
        )
        .await;

        assert!(outcome.is_err());
        assert_eq!(targets.current_addrs().as_slice(), &[addr(old)][..]);
        assert_eq!(
            route_state
                .calls
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_slice(),
            [IpAddr::V4(new)].as_slice()
        );
    }

    #[tokio::test]
    async fn apply_counts_partial_added_route_in_limit() {
        let old = ipv4(192, 0, 2, 10);
        let new = ipv4(203, 0, 113, 1);
        let targets = targets(&[old]);
        let initial = HashSet::from([old]);
        let mut dynamic = HashSet::new();
        let (route_manager, route_state) = fake_route_manager();
        route_state
            .unverified
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(IpAddr::V4(new));
        let session = fake_session(route_manager, 1);

        let outcome = apply_refreshed_targets(
            &targets,
            session.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, new],
            || false,
            baseline(&session),
        )
        .await;

        assert!(outcome.is_err());
        assert!(dynamic.contains(&new));
        assert_eq!(targets.current_addrs().as_slice(), &[addr(old)][..]);

        let mut resolved = vec![old, new];
        for last in 2..=17 {
            resolved.push(ipv4(203, 0, 113, last));
        }
        let outcome = apply_refreshed_targets(
            &targets,
            session.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            resolved,
            || false,
            baseline(&session),
        )
        .await
        .unwrap();

        assert_eq!(
            outcome,
            RefreshApplyOutcome::LimitReached {
                current: 1,
                candidates: 16,
            }
        );
        assert_eq!(
            route_state
                .calls
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn apply_external_route_is_not_counted_as_owned() {
        let old = ipv4(192, 0, 2, 10);
        let new = ipv4(203, 0, 113, 1);
        let targets = targets(&[old]);
        let initial = HashSet::from([old]);
        let mut dynamic = HashSet::new();
        let (route_manager, route_state) = fake_route_manager();
        route_state
            .external
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(IpAddr::V4(new));
        let session = fake_session(route_manager, 1);

        let outcome = apply_refreshed_targets(
            &targets,
            session.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, new],
            || false,
            baseline(&session),
        )
        .await
        .unwrap();

        assert!(matches!(outcome, RefreshApplyOutcome::Published(_)));
        assert!(!dynamic.contains(&new));
        assert!(!route_state
            .owned
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(&IpAddr::V4(new)));
    }

    #[tokio::test]
    async fn apply_accumulates_unique_dynamic_targets_and_rechecks_known_ips() {
        let old = ipv4(192, 0, 2, 10);
        let first = ipv4(203, 0, 113, 1);
        let second = ipv4(203, 0, 113, 2);
        let targets = targets(&[old]);
        let initial = HashSet::from([old]);
        let mut dynamic = HashSet::new();
        let (route_manager, route_state) = fake_route_manager();
        let session = fake_session(route_manager, 1);

        let outcome = apply_refreshed_targets(
            &targets,
            session.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, first],
            || false,
            baseline(&session),
        )
        .await
        .unwrap();
        assert!(matches!(outcome, RefreshApplyOutcome::Published(_)));
        assert_eq!(dynamic, HashSet::from([first]));
        assert_eq!(targets.current_target_epoch(), 1);

        let outcome = apply_refreshed_targets(
            &targets,
            session.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, first, second],
            || false,
            baseline(&session),
        )
        .await
        .unwrap();
        assert!(matches!(outcome, RefreshApplyOutcome::Published(_)));
        assert_eq!(dynamic, HashSet::from([first, second]));
        assert_eq!(targets.current_target_epoch(), 2);

        let outcome = apply_refreshed_targets(
            &targets,
            session.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, first, second],
            || false,
            baseline(&session),
        )
        .await
        .unwrap();
        assert_eq!(outcome, RefreshApplyOutcome::Unchanged);
        assert_eq!(targets.current_target_epoch(), 2);
        assert_eq!(dynamic, HashSet::from([first, second]));

        let calls = route_state
            .calls
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        assert_eq!(
            calls,
            vec![
                IpAddr::V4(first),
                IpAddr::V4(first),
                IpAddr::V4(second),
                IpAddr::V4(first),
                IpAddr::V4(second),
            ]
        );
    }

    #[tokio::test]
    async fn apply_cancel_during_route_wait_does_not_publish() {
        let old = ipv4(192, 0, 2, 10);
        let new = ipv4(203, 0, 113, 1);
        let targets = targets(&[old]);
        let initial = HashSet::from([old]);
        let mut dynamic = HashSet::new();
        let started = Arc::new(Semaphore::new(0));
        let release = Arc::new(Semaphore::new(0));
        let route_manager = Arc::new(BlockingRouteManager {
            anchor: anchor(),
            started: started.clone(),
            release: release.clone(),
        });
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_control = cancel.clone();
        let session = fake_session(route_manager, 1);

        let apply = apply_refreshed_targets(
            &targets,
            session.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, new],
            || cancel.load(Ordering::Acquire),
            baseline(&session),
        );
        let control = async move {
            let permit = started.acquire().await.expect("route wait never started");
            permit.forget();
            cancel_control.store(true, Ordering::Release);
            release.add_permits(1);
        };

        let (outcome, ()) = tokio::join!(apply, control);
        assert_eq!(outcome.unwrap(), RefreshApplyOutcome::Cancelled);
        assert_eq!(targets.current_addrs().as_slice(), &[addr(old)][..]);
    }

    #[tokio::test]
    async fn refresh_defers_until_own_tun_identity_is_registered() {
        let (route_manager, route_state) = fake_route_manager();
        route_state
            .identity_not_ready
            .store(true, Ordering::SeqCst);
        let initial_ip = ipv4(192, 0, 2, 10);
        let targets = targets(&[initial_ip]);
        let (controller, _session) = fake_controller(route_manager, 1, targets.clone());

        let request = controller.request().expect("refresh request");
        assert!(timeout(Duration::from_secs(4), request)
            .await
            .expect("refresh request timed out")
            .is_ok());

        assert!(!controller.anchor_invalid());
        assert!(!controller.fallback_required());
        assert_eq!(route_state.live_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            route_state
                .identity_not_ready_returns
                .load(Ordering::SeqCst),
            1
        );
        assert!(route_state
            .calls
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty());
        assert_eq!(targets.current_target_epoch(), 0);
        assert_eq!(targets.current_addrs().as_slice(), &[addr(initial_ip)][..]);

        controller.shutdown_and_wait().await;
    }

    #[tokio::test]
    async fn refresh_controller_cancels_and_drains_worker() {
        let (route_manager, route_state) = fake_route_manager();
        let (controller, _session) = fake_controller(
            route_manager,
            1,
            targets(&[ipv4(192, 0, 2, 10)]),
        );

        let request = controller.request();
        assert!(request.is_some());
        timeout(
            Duration::from_secs(4),
            controller.shutdown_and_wait(),
        )
        .await
        .expect("refresh drain timed out");
        assert!(controller.request().is_none());
        assert!(route_state
            .closed_leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(&1));
    }

    #[tokio::test]
    async fn refresh_controller_rejects_requests_after_network_invalidation() {
        let (route_manager, route_state) = fake_route_manager();
        let (controller, session) = fake_controller(
            route_manager,
            1,
            targets(&[ipv4(192, 0, 2, 10)]),
        );

        session.invalidate_network();
        assert!(controller.network_invalidated());
        assert!(controller.fallback_required());
        assert!(controller.request().is_none());

        timeout(
            Duration::from_secs(4),
            controller.shutdown_and_wait(),
        )
        .await
        .expect("refresh drain timed out");
        assert!(route_state
            .closed_leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(&1));
    }

    #[tokio::test]
    async fn repeated_shutdown_stays_terminal_and_closes_session_once() {
        let (route_manager, route_state) = fake_route_manager();
        let (controller, _session) = fake_controller(
            route_manager,
            1,
            targets(&[ipv4(192, 0, 2, 10)]),
        );

        let request = controller.request();
        assert!(request.is_some());
        controller.signal_shutdown();
        controller.signal_shutdown();
        timeout(
            Duration::from_secs(4),
            controller.shutdown_and_wait(),
        )
        .await
        .expect("first refresh drain timed out");
        timeout(
            Duration::from_secs(4),
            controller.shutdown_and_wait(),
        )
        .await
        .expect("second refresh drain timed out");
        assert!(controller.request().is_none());

        let closed = route_state
            .closed_leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(closed.as_slice(), &[1]);
    }

    #[tokio::test]
    async fn concurrent_shutdown_callers_wait_for_cleanup() {
        let (route_manager, route_state) = fake_route_manager();
        let close_gate = TestGate::new();
        let session = fake_session_with(
            route_manager,
            1,
            FakeSessionExtras {
                close_gate: Some(close_gate.clone()),
                ..Default::default()
            },
        );
        let controller = RefreshController::new(
            443,
            targets(&[ipv4(192, 0, 2, 10)]),
            session,
        );
        let request = controller.request();
        assert!(request.is_some());

        let first_controller = controller.clone();
        let first = tokio::spawn(async move {
            first_controller.shutdown_and_wait().await;
        });
        timeout(Duration::from_secs(4), close_gate.wait_started())
            .await
            .expect("session close did not start");

        let mut second = Box::pin(controller.shutdown_and_wait());
        assert_pending(second.as_mut());
        close_gate.release();

        timeout(Duration::from_secs(4), first)
            .await
            .expect("first shutdown timed out")
            .expect("first shutdown task");
        timeout(Duration::from_secs(4), second)
            .await
            .expect("second shutdown timed out");

        assert!(controller.request().is_none());
        let closed = route_state
            .closed_leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(closed.as_slice(), &[1]);
    }

    #[tokio::test]
    async fn network_invalidation_during_dns_keeps_old_targets() {
        let old = ipv4(192, 0, 2, 10);
        let new = ipv4(203, 0, 113, 1);
        let (route_manager, route_state) = fake_route_manager();
        let resolve_gate = TestGate::new();
        let session = fake_session_with(
            route_manager,
            1,
            FakeSessionExtras {
                resolved: Some(vec![new]),
                resolve_gate: Some(resolve_gate.clone()),
                ..Default::default()
            },
        );
        let targets = targets(&[old]);
        let controller = RefreshController::new(443, targets.clone(), session.clone());
        let request = controller.request().expect("refresh request");

        timeout(Duration::from_secs(4), resolve_gate.wait_started())
            .await
            .expect("DNS did not start");
        session.invalidate_network();
        resolve_gate.release();

        timeout(Duration::from_secs(4), request)
            .await
            .expect("refresh request timed out")
            .expect("refresh request done");
        assert!(controller.fallback_required());
        assert_eq!(route_state.live_calls.load(Ordering::SeqCst), 1);
        assert!(route_state
            .calls
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty());
        assert_eq!(targets.current_target_epoch(), 0);
        assert_eq!(targets.current_addrs().as_slice(), &[addr(old)][..]);

        timeout(
            Duration::from_secs(4),
            controller.shutdown_and_wait(),
        )
        .await
        .expect("refresh drain timed out");
    }

    #[tokio::test]
    async fn network_invalidation_during_target_preparation_does_not_publish() {
        let old = ipv4(192, 0, 2, 10);
        let new = ipv4(203, 0, 113, 1);
        let (route_manager, route_state) = fake_route_manager();
        let prepare_gate = TestGate::new();
        let session = fake_session_with(
            route_manager,
            1,
            FakeSessionExtras {
                resolved: Some(vec![old, new]),
                prepare_gate: Some(prepare_gate.clone()),
                ..Default::default()
            },
        );
        let targets = targets(&[old]);
        let controller = RefreshController::new(443, targets.clone(), session.clone());
        let request = controller.request().expect("refresh request");

        timeout(Duration::from_secs(4), prepare_gate.wait_started())
            .await
            .expect("target preparation did not start");
        session.invalidate_network();
        prepare_gate.release();

        timeout(Duration::from_secs(4), request)
            .await
            .expect("refresh request timed out")
            .expect("refresh request done");
        assert!(controller.fallback_required());
        assert_eq!(
            route_state
                .calls
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_slice(),
            [IpAddr::V4(new)].as_slice()
        );
        assert_eq!(targets.current_target_epoch(), 0);
        assert_eq!(targets.current_addrs().as_slice(), &[addr(old)][..]);

        timeout(
            Duration::from_secs(4),
            controller.shutdown_and_wait(),
        )
        .await
        .expect("refresh drain timed out");
    }

    #[tokio::test]
    async fn shutdown_during_target_preparation_does_not_publish() {
        let old = ipv4(192, 0, 2, 10);
        let new = ipv4(203, 0, 113, 1);
        let (route_manager, _route_state) = fake_route_manager();
        let prepare_gate = TestGate::new();
        let session = fake_session_with(
            route_manager,
            1,
            FakeSessionExtras {
                resolved: Some(vec![old, new]),
                prepare_gate: Some(prepare_gate.clone()),
                ..Default::default()
            },
        );
        let targets = targets(&[old]);
        let controller = RefreshController::new(443, targets.clone(), session);
        let request = controller.request().expect("refresh request");

        timeout(Duration::from_secs(4), prepare_gate.wait_started())
            .await
            .expect("target preparation did not start");
        controller.signal_shutdown();
        prepare_gate.release();

        timeout(Duration::from_secs(4), request)
            .await
            .expect("refresh request timed out")
            .expect("refresh request done");
        assert!(controller.request().is_none());
        assert_eq!(targets.current_target_epoch(), 0);
        assert_eq!(targets.current_addrs().as_slice(), &[addr(old)][..]);

        timeout(
            Duration::from_secs(4),
            controller.shutdown_and_wait(),
        )
        .await
        .expect("refresh drain timed out");
    }

    #[tokio::test]
    async fn shutdown_during_initial_delay_stops_before_dns() {
        let old = ipv4(192, 0, 2, 10);
        let new = ipv4(203, 0, 113, 1);
        let session = StressRefreshSession::new(vec![old, new], None);
        let targets = targets(&[old]);
        let controller = RefreshController::new(443, targets.clone(), session.clone());
        let _request = controller.request().expect("refresh request");

        tokio::time::sleep(Duration::from_millis(100)).await;
        controller.signal_shutdown();
        timeout(
            Duration::from_secs(4),
            controller.shutdown_and_wait(),
        )
        .await
        .expect("refresh drain timed out");

        assert_eq!(session.resolve_calls.load(Ordering::SeqCst), 0);
        assert_eq!(session.prepare_calls.load(Ordering::SeqCst), 0);
        assert_eq!(targets.current_target_epoch(), 0);
        assert_eq!(targets.current_addrs().as_slice(), &[addr(old)][..]);
        assert!(session.closed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn shutdown_during_dns_stops_without_publication() {
        let old = ipv4(192, 0, 2, 10);
        let new = ipv4(203, 0, 113, 1);
        let resolve_gate = TestGate::new();
        let session = StressRefreshSession::new(
            vec![old, new],
            Some(resolve_gate.clone()),
        );
        let targets = targets(&[old]);
        let controller = RefreshController::new(443, targets.clone(), session.clone());
        let request = controller.request().expect("refresh request");

        timeout(Duration::from_secs(4), resolve_gate.wait_started())
            .await
            .expect("DNS did not start");
        controller.signal_shutdown();
        resolve_gate.release();
        timeout(
            Duration::from_secs(4),
            controller.shutdown_and_wait(),
        )
        .await
        .expect("refresh drain timed out");
        timeout(Duration::from_secs(4), request)
            .await
            .expect("request did not finish after shutdown")
            .expect("request completion signal dropped");

        assert_eq!(session.resolve_calls.load(Ordering::SeqCst), 1);
        assert_eq!(session.prepare_calls.load(Ordering::SeqCst), 0);
        assert_eq!(targets.current_target_epoch(), 0);
        assert_eq!(targets.current_addrs().as_slice(), &[addr(old)][..]);
        assert!(session.closed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn queue_stress_serializes_dns_and_respects_min_interval() {
        const REQUESTS: usize = 8;
        let old = ipv4(192, 0, 2, 10);
        let new = ipv4(203, 0, 113, 1);
        let resolve_gate = TestGate::new();
        let session = StressRefreshSession::new(
            vec![old, new],
            Some(resolve_gate.clone()),
        );
        let targets = targets(&[old]);
        let controller = RefreshController::new(443, targets.clone(), session.clone());
        let requests: Vec<_> = (0..REQUESTS)
            .map(|_| controller.request().expect("refresh request accepted"))
            .collect();

        timeout(Duration::from_secs(4), resolve_gate.wait_started())
            .await
            .expect("first DNS did not start");
        assert_eq!(session.resolve_calls.load(Ordering::SeqCst), 1);
        resolve_gate.release();

        timeout(Duration::from_secs(30), async {
            for request in requests {
                request.await.expect("request completion signal");
            }
        })
        .await
        .expect("queued refresh requests did not drain");

        let lookups = session.resolve_calls.load(Ordering::SeqCst);
        assert!(
            lookups >= 2,
            "a later queued request should pass MIN_INTERVAL"
        );
        assert_eq!(session.prepare_calls.load(Ordering::SeqCst), lookups);
        assert_eq!(
            session.max_active_resolves.load(Ordering::SeqCst),
            1,
            "DNS lookups must not run in parallel"
        );
        let resolve_times = session
            .resolve_times
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        assert_eq!(resolve_times.len(), lookups);
        for pair in resolve_times.windows(2) {
            assert!(
                pair[1].duration_since(pair[0]) >= MIN_INTERVAL,
                "DNS lookups violated MIN_INTERVAL"
            );
        }
        assert_eq!(targets.current_target_epoch(), 1);
        assert_eq!(targets.current_addrs().as_slice(), &[addr(old), addr(new)][..]);

        timeout(
            Duration::from_secs(4),
            controller.shutdown_and_wait(),
        )
        .await
        .expect("refresh drain timed out");
        assert!(session.closed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn queued_requests_are_accepted_and_shutdown_drains() {
        const REQUESTS: usize = 64;
        let old = ipv4(192, 0, 2, 10);
        let new = ipv4(203, 0, 113, 1);
        let resolve_gate = TestGate::new();
        let session = StressRefreshSession::new(
            vec![old, new],
            Some(resolve_gate.clone()),
        );
        let targets = targets(&[old]);
        let controller = RefreshController::new(443, targets.clone(), session.clone());
        let first = controller.request().expect("first refresh request");
        timeout(Duration::from_secs(4), resolve_gate.wait_started())
            .await
            .expect("first DNS did not start");

        let mut requests = vec![first];
        for _ in 1..REQUESTS {
            requests.push(
                controller
                    .request()
                    .expect("unbounded refresh queue accepted request"),
            );
        }

        // Shutdown drops requests still queued in the worker's mpsc receiver;
        // their per-request completion senders are dropped as well.
        controller.signal_shutdown();
        resolve_gate.release();
        timeout(
            Duration::from_secs(4),
            controller.shutdown_and_wait(),
        )
        .await
        .expect("refresh drain timed out");

        let mut completed = 0usize;
        let mut dropped = 0usize;
        for request in requests {
            match request.await {
                Ok(()) => completed += 1,
                Err(_) => dropped += 1,
            }
        }
        assert_eq!(completed, 1);
        assert_eq!(dropped, REQUESTS - 1);
        assert_eq!(session.resolve_calls.load(Ordering::SeqCst), 1);
        assert_eq!(session.prepare_calls.load(Ordering::SeqCst), 0);
        assert_eq!(targets.current_target_epoch(), 0);
        assert_eq!(targets.current_addrs().as_slice(), &[addr(old)][..]);
        assert!(session.closed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn refresh_route_limit_marks_fallback_without_publication() {
        let old = ipv4(192, 0, 2, 10);
        let mut resolved = vec![old];
        for last in 1..=17 {
            resolved.push(ipv4(203, 0, 113, last));
        }
        let (route_manager, route_state) = fake_route_manager();
        let session = fake_session_with(
            route_manager,
            1,
            FakeSessionExtras {
                resolved: Some(resolved),
                ..Default::default()
            },
        );
        let targets = targets(&[old]);
        let controller = RefreshController::new(443, targets.clone(), session);
        let request = controller.request().expect("refresh request");

        timeout(Duration::from_secs(4), request)
            .await
            .expect("refresh request timed out")
            .expect("refresh request done");

        assert!(controller.fallback_required());
        assert!(route_state
            .calls
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty());
        assert_eq!(targets.current_target_epoch(), 0);
        assert_eq!(targets.current_addrs().as_slice(), &[addr(old)][..]);

        timeout(
            Duration::from_secs(4),
            controller.shutdown_and_wait(),
        )
        .await
        .expect("refresh drain timed out");
    }
}

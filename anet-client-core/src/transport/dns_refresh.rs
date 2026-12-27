use super::websocket::PinnedTargets;
use crate::config::{CoreConfig, ServerConfig};
use crate::traits::{
    BypassRouteOutcome, DynamicBypassLease, LiveBypassAnchor, RouteManager,
    TunIdentityNotReady,
};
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

/// Синхронизирует принятую отмену/остановку с публикацией нового target set.
/// Cancel и publish используют одну критическую секцию: после принятой отмены
/// публикация невозможна.
#[derive(Default)]
struct RefreshCancelGate {
    generation: StdMutex<u64>,
}

impl RefreshCancelGate {
    fn current(&self) -> u64 {
        *self
            .generation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn cancel(&self) -> u64 {
        let mut generation = self
            .generation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *generation = generation.wrapping_add(1);
        *generation
    }

    fn publish_if_not_cancelled<T>(
        &self,
        baseline: u64,
        publish: impl FnOnce() -> T,
    ) -> Option<T> {
        let generation = self
            .generation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *generation != baseline {
            return None;
        }
        Some(publish())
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

struct WorkerInputs {
    targets: Arc<PinnedTargets>,
    config: Arc<CoreConfig>,
    server: ServerConfig,
    port: u16,
    route_manager: Arc<dyn RouteManager>,
    initial_ips: HashSet<Ipv4Addr>,
    lease: DynamicBypassLease,
}

/// Владелец единственного refresh-worker транспорта и его drain.
pub(super) struct RefreshController {
    state: Arc<RefreshState>,
    cancel_tx: watch::Sender<u64>,
    shutdown_tx: watch::Sender<bool>,
    request_tx: mpsc::UnboundedSender<RefreshRequest>,
    control: StdMutex<RefreshControl>,
    inputs: Arc<WorkerInputs>,
    cancel_gate: Arc<RefreshCancelGate>,
}

impl RefreshController {
    pub(super) fn new(
        config: Arc<CoreConfig>,
        server: ServerConfig,
        port: u16,
        targets: Arc<PinnedTargets>,
        route_manager: Arc<dyn RouteManager>,
        lease: DynamicBypassLease,
    ) -> Arc<Self> {
        let initial_ips: HashSet<Ipv4Addr> = targets
            .current_addrs()
            .iter()
            .filter_map(|addr| match addr.ip() {
                IpAddr::V4(ip) => Some(ip),
                IpAddr::V6(_) => None,
            })
            .collect();
        let inputs = Arc::new(WorkerInputs {
            targets,
            config,
            server,
            port,
            route_manager,
            initial_ips,
            lease,
        });
        let cancel_gate = Arc::new(RefreshCancelGate::default());
        let (request_tx, request_rx) = mpsc::unbounded_channel();
        let (cancel_tx, _) = watch::channel(0u64);
        let (shutdown_tx, _) = watch::channel(false);

        Arc::new(Self {
            state: Arc::new(RefreshState::default()),
            cancel_tx,
            shutdown_tx,
            request_tx,
            control: StdMutex::new(RefreshControl {
                closed: false,
                worker: None,
                request_rx: Some(request_rx),
            }),
            inputs,
            cancel_gate,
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

        if control.worker.is_none() {
            let Some(request_rx) = control.request_rx.take() else {
                return None;
            };
            let state = self.state.clone();
            let inputs = self.inputs.clone();
            let shutdown_rx = self.shutdown_tx.subscribe();
            let cancel_gate = self.cancel_gate.clone();
            control.worker = Some(tokio::spawn(run_refresh_worker(
                request_rx,
                state,
                shutdown_rx,
                inputs,
                cancel_gate,
            )));
            info!("[WS-DNS] refresh worker started");
        }

        let (done_tx, done_rx) = oneshot::channel();
        let request = RefreshRequest {
            done: done_tx,
            cancel_rx: self.cancel_tx.subscribe(),
            cancel_baseline: self.cancel_gate.current(),
        };
        if self.request_tx.send(request).is_err() {
            return None;
        }
        Some(done_rx)
    }

    /// Отменить текущий запрос. Сам worker остаётся жив для следующих reconnect.
    pub(super) fn cancel(&self) {
        self.cancel_gate.cancel();
        let next = self.cancel_tx.borrow().wrapping_add(1);
        self.cancel_tx.send_replace(next);
    }

    /// Закрыть приём новых запросов и разбудить worker. Не блокирует.
    pub(super) fn signal_shutdown(&self) {
        {
            let mut control = self
                .control
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            control.closed = true;
            control.request_rx.take();
        }
        self.cancel_gate.cancel();
        let _ = self.shutdown_tx.send(true);
    }

    /// Остановить worker и дождаться его завершения. Используется drain перед restore_routes.
    pub(super) async fn shutdown_and_wait(&self) {
        self.signal_shutdown();
        let worker = {
            let mut control = self
                .control
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            control.worker.take()
        };
        if let Some(worker) = worker {
            info!("[WS-DNS] drain waiting for refresh worker");
            if let Err(error) = worker.await {
                warn!("[WS-DNS] refresh worker join failed: {}", error);
            }
            info!("[WS-DNS] drain complete");
        }
        let lease = self.inputs.lease;
        if lease != 0 {
            if let Err(error) = self
                .inputs
                .route_manager
                .close_dynamic_bypass_lease(lease)
                .await
            {
                warn!(
                    "[WS-DNS] failed to close dynamic bypass lease {}: {:#}",
                    lease, error
                );
            }
        }
    }

    pub(super) fn fallback_required(&self) -> bool {
        self.state.fallback_required()
    }

    pub(super) fn anchor_invalid(&self) -> bool {
        self.state.anchor_invalid()
    }
}

async fn run_refresh_worker(
    mut request_rx: mpsc::UnboundedReceiver<RefreshRequest>,
    state: Arc<RefreshState>,
    mut shutdown_rx: watch::Receiver<bool>,
    inputs: Arc<WorkerInputs>,
    cancel_gate: Arc<RefreshCancelGate>,
) {
    let mut dynamic_ips = HashSet::new();
    info!("[WS-DNS] refresh worker ready");

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let request = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            request = request_rx.recv() => match request {
                Some(request) => request,
                None => break,
            },
        };

        let RefreshRequest {
            done,
            mut cancel_rx,
            cancel_baseline,
        } = request;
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
                        &cancel_gate,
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
    cancel_gate: &RefreshCancelGate,
) {
    info!("[WS-DNS] refresh triggered by reconnect attempt");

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

    let anchor = match inputs
        .route_manager
        .live_bypass_anchor(inputs.lease)
        .await
    {
        Ok(Some(anchor)) => anchor,
        Ok(None) => {
            state.mark_anchor_invalid("physical bypass anchor is unavailable");
            return;
        }
        Err(error) if error.downcast_ref::<TunIdentityNotReady>().is_some() => {
            info!(
                "[WS-DNS] refresh deferred: own TUN identity is not registered for lease {}",
                inputs.lease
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
        resolve_configured_ipv4(&inputs.config, &inputs.server, anchor.ifindex),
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

    let anchor_after_dns = match inputs
        .route_manager
        .live_bypass_anchor(inputs.lease)
        .await
    {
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
                "[WS-DNS] refresh stopped after DNS: own TUN identity is not registered"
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
        inputs.route_manager.as_ref(),
        anchor,
        &inputs.initial_ips,
        dynamic_ips,
        inputs.port,
        resolved,
        || is_cancelled(cancel_rx, shutdown_rx),
        inputs.lease,
        cancel_baseline,
        cancel_gate,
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
    route_manager: &dyn RouteManager,
    anchor: LiveBypassAnchor,
    initial_ips: &HashSet<Ipv4Addr>,
    dynamic_ips: &mut HashSet<Ipv4Addr>,
    port: u16,
    mut resolved: Vec<Ipv4Addr>,
    mut is_cancelled: F,
    lease: DynamicBypassLease,
    cancel_baseline: u64,
    cancel_gate: &RefreshCancelGate,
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
        match route_manager
            .ensure_dynamic_bypass_route(lease, target, 32)
            .await
        {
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
                        info!("[WS-DNS] bypass route already owned by ANET: {}/32", target);
                    }
                    BypassRouteOutcome::AlreadyExternal => {
                        dynamic_ips.remove(&ip);
                        info!(
                            "[WS-DNS] bypass route already exists externally: {}/32",
                            target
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

    match route_manager.live_bypass_anchor(lease).await {
        Ok(Some(current)) if current == anchor => {}
        Err(error) if error.downcast_ref::<TunIdentityNotReady>().is_some() => {
            info!(
                "[WS-DNS] refresh stopped before publication: own TUN identity is not registered"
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
        cancel_gate.publish_if_not_cancelled(cancel_baseline, || targets.publish_addrs(new_addrs));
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
async fn resolve_configured_ipv4(
    config: &CoreConfig,
    server: &ServerConfig,
    ifindex: u32,
) -> Result<Vec<Ipv4Addr>> {
    windows_dns::resolve_ipv4(config, server, ifindex).await
}

#[cfg(not(target_os = "windows"))]
async fn resolve_configured_ipv4(
    _config: &CoreConfig,
    _server: &ServerConfig,
    _ifindex: u32,
) -> Result<Vec<Ipv4Addr>> {
    bail!("WSS DNS refresh is supported only on Windows")
}

pub(super) use has_configured_ipv4_dns as supports_configured_dns;

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;
    use crate::config::CoreConfig;
    use crate::traits::BypassRouteRegistration;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;
    use tokio::sync::Semaphore;
    use tokio::time::timeout;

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
    fn cancel_gate_blocks_publication_after_cancel_acceptance() {
        let gate = RefreshCancelGate::default();
        let baseline = gate.current();
        assert_eq!(
            gate.publish_if_not_cancelled(baseline, || 7usize),
            Some(7usize)
        );
        gate.cancel();
        assert_eq!(
            gate.publish_if_not_cancelled(baseline, || 7usize),
            None
        );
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
        let cancel_gate = RefreshCancelGate::default();

        let outcome = apply_refreshed_targets(
            &targets,
            route_manager.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, new],
            || false,
            1,
            cancel_gate.current(),
            &cancel_gate,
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
        let cancel_gate = RefreshCancelGate::default();
        route_state
            .fail_on
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(IpAddr::V4(second_new));

        let result = apply_refreshed_targets(
            &targets,
            route_manager.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, first_new, second_new],
            || false,
            1,
            cancel_gate.current(),
            &cancel_gate,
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
        let cancel_gate = RefreshCancelGate::default();

        let outcome = apply_refreshed_targets(
            &targets,
            route_manager.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, new],
            || false,
            1,
            cancel_gate.current(),
            &cancel_gate,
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
        let cancel_gate = RefreshCancelGate::default();

        let outcome = apply_refreshed_targets(
            &targets,
            route_manager.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, new],
            || true,
            1,
            cancel_gate.current(),
            &cancel_gate,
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
        let cancel_gate = RefreshCancelGate::default();

        let outcome = apply_refreshed_targets(
            &targets,
            route_manager.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, new],
            || false,
            1,
            cancel_gate.current(),
            &cancel_gate,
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
        let cancel_gate = RefreshCancelGate::default();

        let outcome = apply_refreshed_targets(
            &targets,
            route_manager.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, new],
            || false,
            1,
            cancel_gate.current(),
            &cancel_gate,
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
        let cancel_gate = RefreshCancelGate::default();

        let outcome = apply_refreshed_targets(
            &targets,
            route_manager.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, new],
            || false,
            1,
            cancel_gate.current(),
            &cancel_gate,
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
            route_manager.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            resolved,
            || false,
            1,
            cancel_gate.current(),
            &cancel_gate,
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
        let cancel_gate = RefreshCancelGate::default();

        let outcome = apply_refreshed_targets(
            &targets,
            route_manager.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, new],
            || false,
            1,
            cancel_gate.current(),
            &cancel_gate,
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
        let cancel_gate = RefreshCancelGate::default();

        let apply = apply_refreshed_targets(
            &targets,
            route_manager.as_ref(),
            anchor(),
            &initial,
            &mut dynamic,
            443,
            vec![old, new],
            || cancel.load(Ordering::Acquire),
            1,
            cancel_gate.current(),
            &cancel_gate,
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
        let mut config = CoreConfig::default();
        config.main.dns_server_list.clear();
        let mut server = ServerConfig::default();
        server.dsn = "wss://vpn.example.com:443".to_string();
        let (route_manager, route_state) = fake_route_manager();
        route_state
            .identity_not_ready
            .store(true, Ordering::SeqCst);
        let initial_ip = ipv4(192, 0, 2, 10);
        let targets = targets(&[initial_ip]);
        let controller = RefreshController::new(
            Arc::new(config),
            server,
            443,
            targets.clone(),
            route_manager,
            1,
        );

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
        let mut config = CoreConfig::default();
        config.main.dns_server_list.clear();
        let mut server = ServerConfig::default();
        server.dsn = "wss://vpn.example.com:443".to_string();
        let (route_manager, route_state) = fake_route_manager();
        let controller = RefreshController::new(
            Arc::new(config),
            server,
            443,
            targets(&[ipv4(192, 0, 2, 10)]),
            route_manager,
            1,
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
}

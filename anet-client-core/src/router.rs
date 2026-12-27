#[cfg(target_os = "macos")]
pub mod macos {
    pub use crate::router_macos::MacOSRouteManager;
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
pub mod desktop {
    use crate::traits::{
        BypassRouteRegistration, DynamicBypassLease, LiveBypassAnchor, RouteManager,
    };
    #[cfg(any(target_os = "windows", test))]
    use crate::traits::TunIdentityNotReady;
    #[cfg(target_os = "windows")]
    use crate::traits::BypassRouteOutcome;
    use crate::events::{status, warn, err};
    use anyhow::Context;
    use anyhow::Result;
    use async_trait::async_trait;
    use log::{debug, error, info, warn};
    use net_route::{Handle, Route};
    #[cfg(target_os = "windows")]
    use std::io::ErrorKind;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::{Duration, Instant};
    use tokio::sync::{Mutex, watch};

    #[derive(Default)]
    struct RouteState {
        original_gateway: Option<IpAddr>,
        original_ifindex: Option<u32>,
        original_luid: Option<u64>,
        added_routes: Vec<Route>, // Список всех добавленных маршрутов для очистки
    }

    /// Минимальная граница для blocking-операций dynamic bypass.
    /// Позволяет проверить учёт владения после успешного add без реальной
    /// Windows-таблицы маршрутов.
    #[cfg(target_os = "windows")]
    trait BypassRouteBackend {
        fn list(&self) -> std::io::Result<Vec<Route>>;
        fn add(&self, route: &Route) -> std::io::Result<()>;
    }

    #[cfg(target_os = "windows")]
    impl BypassRouteBackend for Handle {
        fn list(&self) -> std::io::Result<Vec<Route>> {
            futures::executor::block_on(Handle::list(self))
        }

        fn add(&self, route: &Route) -> std::io::Result<()> {
            futures::executor::block_on(Handle::add(self, route))
        }
    }

    const SLOW_ROUTE_OPERATION: Duration = Duration::from_millis(500);

    struct BlockingBarrier {
        in_flight: AtomicUsize,
        changes: watch::Sender<u64>,
    }

    impl Default for BlockingBarrier {
        fn default() -> Self {
            Self {
                in_flight: AtomicUsize::new(0),
                changes: watch::channel(0u64).0,
            }
        }
    }

    struct BlockingGuard {
        barrier: Arc<BlockingBarrier>,
    }

    impl BlockingBarrier {
        fn enter(self: &Arc<Self>) -> BlockingGuard {
            self.in_flight.fetch_add(1, Ordering::AcqRel);
            BlockingGuard {
                barrier: self.clone(),
            }
        }

        async fn wait_idle(&self) {
            let mut changes = self.changes.subscribe();
            loop {
                if self.in_flight.load(Ordering::Acquire) == 0 {
                    return;
                }
                if changes.changed().await.is_err() {
                    return;
                }
            }
        }
    }

    impl Drop for BlockingGuard {
        fn drop(&mut self) {
            if self.barrier.in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
                self.barrier
                    .changes
                    .send_modify(|generation| *generation = generation.wrapping_add(1));
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct TunIdentity {
        ifindex: u32,
        luid: u64,
    }

    #[derive(Debug, Clone, Copy)]
    struct LeaseTunIdentity {
        lease: DynamicBypassLease,
        identity: TunIdentity,
    }

    #[derive(Default)]
    struct DynamicBypassGate {
        active: AtomicU64,
        pending: AtomicU64,
        next: AtomicU64,
        owned_tun: StdMutex<Option<LeaseTunIdentity>>,
    }

    impl DynamicBypassGate {
        fn invalidate(&self) {
            let mut owned_tun = self
                .owned_tun
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.active.store(0, Ordering::SeqCst);
            self.pending.store(0, Ordering::SeqCst);
            *owned_tun = None;
        }

        fn allocate_pending(&self) -> DynamicBypassLease {
            loop {
                let lease = self
                    .next
                    .fetch_add(1, Ordering::SeqCst)
                    .wrapping_add(1);
                if lease != 0 {
                    self.pending.store(lease, Ordering::SeqCst);
                    return lease;
                }
            }
        }

        fn pending(&self) -> DynamicBypassLease {
            self.pending.load(Ordering::SeqCst)
        }

        fn activate_pending(&self, lease: DynamicBypassLease) -> bool {
            if self
                .pending
                .compare_exchange(lease, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return false;
            }
            self.active.store(lease, Ordering::SeqCst);
            true
        }

        fn clear_pending(&self, lease: DynamicBypassLease) {
            let _ = self
                .pending
                .compare_exchange(lease, 0, Ordering::SeqCst, Ordering::SeqCst);
        }

        fn is_active(&self, lease: DynamicBypassLease) -> bool {
            lease != 0 && self.active.load(Ordering::SeqCst) == lease
        }

        /// Сохранить identity только для активного lease. Identity неизменяема
        /// в рамках одного lease: повторная регистрация той же identity
        /// идемпотентна, отличающаяся identity отклоняется. Устаревший handle
        /// старого lease не может изменить identity нового lease.
        #[cfg(any(target_os = "windows", test))]
        fn register_tun_identity(
            &self,
            lease: DynamicBypassLease,
            identity: TunIdentity,
        ) -> std::result::Result<bool, &'static str> {
            if lease == 0 || identity.ifindex == 0 || identity.luid == 0 {
                return Err("invalid TUN identity or lease");
            }
            let mut owned_tun = self
                .owned_tun
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !self.is_active(lease) {
                return Err("lease is not active");
            }
            match *owned_tun {
                Some(binding) if binding.lease == lease && binding.identity == identity => {
                    return Ok(false);
                }
                Some(binding) if binding.lease == lease => {
                    return Err("a different TUN identity is already registered for this lease");
                }
                Some(_) => {
                    return Err("TUN identity is already bound to another lease");
                }
                None => {}
            }
            *owned_tun = Some(LeaseTunIdentity { lease, identity });
            Ok(true)
        }

        #[cfg(any(target_os = "windows", test))]
        fn tun_identity(&self, lease: DynamicBypassLease) -> Option<TunIdentity> {
            let owned_tun = self
                .owned_tun
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !self.is_active(lease) {
                return None;
            }
            match *owned_tun {
                Some(binding) if binding.lease == lease => Some(binding.identity),
                _ => None,
            }
        }

        /// Закрыть только указанный lease. Более новый lease не затрагивается.
        fn close(&self, lease: DynamicBypassLease) -> bool {
            if lease == 0 {
                return false;
            }
            let mut owned_tun = self
                .owned_tun
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let active = self
                .active
                .compare_exchange(lease, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok();
            let pending = self
                .pending
                .compare_exchange(lease, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok();
            if (active || pending)
                && matches!(*owned_tun, Some(binding) if binding.lease == lease)
            {
                *owned_tun = None;
            }
            active || pending
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct SystemRouteIdentity {
        destination: IpAddr,
        prefix: u8,
        gateway: Option<IpAddr>,
        ifindex: Option<u32>,
        luid: Option<u64>,
    }

    impl SystemRouteIdentity {
        fn same_interface(&self, other: &Self) -> bool {
            match (self.luid, other.luid) {
                (Some(left), Some(right)) => left == right,
                _ => self.ifindex.is_some() && self.ifindex == other.ifindex,
            }
        }

        fn equivalent(&self, other: &Self) -> bool {
            self.destination == other.destination
                && self.prefix == other.prefix
                && self.gateway == other.gateway
                && self.same_interface(other)
        }
    }

    fn route_identity(route: &Route) -> SystemRouteIdentity {
        SystemRouteIdentity {
            destination: route.destination,
            prefix: route.prefix,
            gateway: route.gateway,
            ifindex: route.ifindex,
            luid: route_luid(route),
        }
    }

    fn same_route_identity(left: &Route, right: &Route) -> bool {
        route_identity(left).equivalent(&route_identity(right))
    }

    fn route_has_identity_and_metric(
        left: &Route,
        right: &Route,
    ) -> bool {
        same_route_identity(left, right) && left.metric == right.metric
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    struct RouteTableMatch {
        exact: bool,
        conflict: bool,
    }

    fn match_route_table(desired: &Route, table: &[Route]) -> RouteTableMatch {
        let mut result = RouteTableMatch::default();
        for item in table {
            if item.destination != desired.destination || item.prefix != desired.prefix {
                continue;
            }
            if route_has_identity_and_metric(item, desired) {
                result.exact = true;
            } else {
                result.conflict = true;
            }
        }
        result
    }

    #[cfg(target_os = "windows")]
    fn route_luid(route: &Route) -> Option<u64> {
        route.luid
    }

    #[cfg(not(target_os = "windows"))]
    fn route_luid(_route: &Route) -> Option<u64> {
        None
    }

    fn is_owned_tun(
        ifindex: Option<u32>,
        luid: Option<u64>,
        owned_tun: TunIdentity,
    ) -> bool {
        ifindex == Some(owned_tun.ifindex) && luid == Some(owned_tun.luid)
    }

    #[cfg(any(target_os = "windows", test))]
    fn unique_interface_index_by_name<'a, I>(
        name: &str,
        interfaces: I,
    ) -> Result<u32>
    where
        I: IntoIterator<Item = (u32, &'a str, Option<&'a str>)>,
    {
        let matches = interfaces
            .into_iter()
            .filter_map(|(index, if_name, friendly)| {
                (if_name == name || friendly == Some(name)).then_some(index)
            })
            .collect::<Vec<_>>();
        match matches.as_slice() {
            [index] => Ok(*index),
            [] => anyhow::bail!("Interface '{}' not found", name),
            _ => anyhow::bail!("Interface name '{}' is ambiguous", name),
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct AnchorCandidate {
        destination: IpAddr,
        prefix: u8,
        gateway: Option<IpAddr>,
        ifindex: Option<u32>,
        luid: Option<u64>,
        route_metric: Option<u32>,
        interface_metric: u32,
        interface_connected: bool,
        default_routes_disabled: bool,
    }

    impl AnchorCandidate {
        fn effective_metric(&self) -> Option<u64> {
            Some(self.route_metric? as u64 + self.interface_metric as u64)
        }

        fn is_eligible_ipv4_default(&self) -> bool {
            self.destination == IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                && self.prefix == 0
                && self.interface_connected
                && !self.default_routes_disabled
                && matches!(self.gateway, Some(IpAddr::V4(gateway)) if !gateway.is_unspecified())
                && self.ifindex.is_some()
                && self.luid.is_some()
                && self.route_metric.is_some()
        }

        fn to_anchor(&self) -> Option<LiveBypassAnchor> {
            Some(LiveBypassAnchor {
                gateway: self.gateway?,
                ifindex: self.ifindex?,
                luid: self.luid,
            })
        }
    }

    fn select_unique_ipv4_default(
        candidates: &[AnchorCandidate],
        owned_tun: Option<TunIdentity>,
    ) -> Result<LiveBypassAnchor> {
        let mut best: Option<(u64, LiveBypassAnchor)> = None;
        let mut best_count = 0usize;
        for candidate in candidates {
            if let Some(owned_tun) = owned_tun {
                if is_owned_tun(candidate.ifindex, candidate.luid, owned_tun) {
                    continue;
                }
            }
            if !candidate.is_eligible_ipv4_default() {
                continue;
            }
            let Some(metric) = candidate.effective_metric() else {
                continue;
            };
            let Some(anchor) = candidate.to_anchor() else {
                continue;
            };
            match best {
                None => {
                    best = Some((metric, anchor));
                    best_count = 1;
                }
                Some((best_metric, _)) if metric < best_metric => {
                    best = Some((metric, anchor));
                    best_count = 1;
                }
                Some((best_metric, _)) if metric == best_metric => {
                    best_count += 1;
                }
                _ => {}
            }
        }

        match (best, best_count) {
            (Some((_, anchor)), 1) => Ok(anchor),
            (Some(_), count) => anyhow::bail!(
                "ambiguous IPv4 physical anchor: {count} default routes share the best metric"
            ),
            (None, _) => anyhow::bail!("no unique IPv4 default route for physical anchor"),
        }
    }

    #[cfg(any(target_os = "windows", test))]
    fn ensure_live_anchor_matches(
        expected: LiveBypassAnchor,
        current: LiveBypassAnchor,
    ) -> Result<()> {
        if current != expected {
            anyhow::bail!(
                "physical route anchor changed: expected gateway {} / ifindex {} / luid {:?}, current gateway {} / ifindex {} / luid {:?}",
                expected.gateway,
                expected.ifindex,
                expected.luid,
                current.gateway,
                current.ifindex,
                current.luid
            );
        }
        Ok(())
    }

    pub struct DesktopRouteManager {
        handle: Arc<Handle>,
        state: Arc<Mutex<RouteState>>,
        blocking: Arc<BlockingBarrier>,
        leases: Arc<DynamicBypassGate>,
    }

    impl DesktopRouteManager {
        pub fn new() -> Result<Self> {
            Ok(Self {
                handle: Arc::new(Handle::new()?),
                state: Arc::new(Mutex::new(RouteState::default())),
                blocking: Arc::new(BlockingBarrier::default()),
                leases: Arc::new(DynamicBypassGate::default()),
            })
        }

        // Хелпер для получения индекса интерфейса
        fn get_iface_index(name: &str) -> Result<u32> {
            let interfaces = netdev::get_interfaces();
            let iface = interfaces
                .iter()
                .find(|i| i.name == name || i.friendly_name.as_deref() == Some(name))
                .context(format!("Interface '{}' not found", name))?;
            Ok(iface.index)
        }

        #[cfg(target_os = "windows")]
        fn get_unique_iface_index(name: &str) -> Result<u32> {
            let interfaces = netdev::get_interfaces();
            unique_interface_index_by_name(
                name,
                interfaces.iter().map(|i| {
                    (i.index, i.name.as_str(), i.friendly_name.as_deref())
                }),
            )
        }

        /// Fallback: parse /proc/net/route to get default gateway
        /// Used when net_route crate returns None for gateway (OpenWRT compatibility)
        #[cfg(target_os = "linux")]
        fn parse_proc_route_gateway() -> Option<(IpAddr, u32)> {
            use std::fs::File;
            use std::io::{BufRead, BufReader};

            let file = File::open("/proc/net/route").ok()?;
            let reader = BufReader::new(file);

            for line in reader.lines().skip(1) {
                let line = line.ok()?;
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() < 8 {
                    continue;
                }

                let dest = fields[1];
                let gateway_hex = fields[2];
                let iface_name = fields[0];

                // Match default route (dest=00000000) with non-zero gateway
                if dest == "00000000" && gateway_hex != "00000000" {
                    if let Ok(gw_u32) = u32::from_str_radix(gateway_hex, 16) {
                        // Convert from little-endian hex to IP address
                        let gw_bytes = gw_u32.to_le_bytes();
                        let gateway = IpAddr::V4(Ipv4Addr::new(
                            gw_bytes[0],
                            gw_bytes[1],
                            gw_bytes[2],
                            gw_bytes[3],
                        ));

                        // Try to get interface index
                        let ifindex = Self::get_iface_index(iface_name).ok();

                        info!(
                            "Fallback: parsed gateway {} from /proc/net/route (iface: {})",
                            gateway, iface_name
                        );
                        return Some((gateway, ifindex.unwrap_or(0)));
                    }
                }
            }
            None
        }

        #[cfg(not(target_os = "linux"))]
        fn parse_proc_route_gateway() -> Option<(IpAddr, u32)> {
            None
        }

        fn expected_anchor(state: &RouteState) -> Option<LiveBypassAnchor> {
            Some(LiveBypassAnchor {
                gateway: state.original_gateway?,
                ifindex: state.original_ifindex?,
                luid: state.original_luid,
            })
        }

        #[cfg(target_os = "windows")]
        fn interface_data(luid: u64, ifindex: u32) -> Result<(u32, bool, bool)> {
            use windows_sys::Win32::NetworkManagement::IpHelper::{
                GetIpInterfaceEntry, InitializeIpInterfaceEntry, MIB_IPINTERFACE_ROW,
            };
            use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
            use windows_sys::Win32::Networking::WinSock::AF_INET;

            let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
            unsafe { InitializeIpInterfaceEntry(&mut row) };
            row.Family = AF_INET;
            row.InterfaceLuid = unsafe { std::mem::transmute::<u64, NET_LUID_LH>(luid) };
            row.InterfaceIndex = ifindex;

            let ret = unsafe { GetIpInterfaceEntry(&mut row) };
            if ret != 0 {
                anyhow::bail!(
                    "GetIpInterfaceEntry failed for ifindex {} (luid {}): error {}",
                    ifindex,
                    luid,
                    ret
                );
            }
            Ok((
                row.Metric,
                row.Connected,
                !row.DisableDefaultRoutes,
            ))
        }

        #[cfg(target_os = "windows")]
        fn interface_luid_by_index(ifindex: u32) -> Result<u64> {
            use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceIndexToLuid;
            use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

            let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
            let ret = unsafe { ConvertInterfaceIndexToLuid(ifindex, &mut luid) };
            if ret != 0 {
                anyhow::bail!(
                    "ConvertInterfaceIndexToLuid failed for ifindex {}: error {}",
                    ifindex,
                    ret
                );
            }
            let luid = unsafe { std::mem::transmute::<NET_LUID_LH, u64>(luid) };
            if luid == 0 {
                anyhow::bail!(
                    "ConvertInterfaceIndexToLuid returned zero LUID for ifindex {}",
                    ifindex
                );
            }
            Ok(luid)
        }

        #[cfg(any(target_os = "windows", test))]
        fn require_live_tun_identity(
            leases: &DynamicBypassGate,
            lease: DynamicBypassLease,
        ) -> Result<TunIdentity> {
            leases
                .tun_identity(lease)
                .ok_or_else(|| anyhow::Error::new(TunIdentityNotReady))
        }

        /// Read-only experimental anchor: only IPv4 default routes with a real gateway,
        /// connected interface, no disabled default routing, unique best effective metric.
        #[cfg(target_os = "windows")]
        fn collect_experimental_anchor(
            handle: &Handle,
            owned_tun: Option<TunIdentity>,
        ) -> Result<LiveBypassAnchor> {
            let routes = futures::executor::block_on(handle.list())
                .context("failed to enumerate routes for physical anchor")?;
            let mut candidates = Vec::new();
            for route in routes {
                if route.destination != IpAddr::V4(Ipv4Addr::UNSPECIFIED) || route.prefix != 0 {
                    continue;
                }
                let Some(gateway) = route.gateway else {
                    continue;
                };
                if !matches!(gateway, IpAddr::V4(addr) if !addr.is_unspecified()) {
                    continue;
                }
                let Some(ifindex) = route.ifindex else {
                    continue;
                };
                let Some(luid) = route_luid(&route) else {
                    continue;
                };
                if let Some(owned_tun) = owned_tun {
                    if is_owned_tun(Some(ifindex), Some(luid), owned_tun) {
                        continue;
                    }
                }
                let Some(route_metric) = route.metric else {
                    continue;
                };
                let (interface_metric, connected, default_enabled) =
                    Self::interface_data(luid, ifindex).with_context(|| {
                        format!(
                            "failed to read interface metric for ifindex {} (luid {})",
                            ifindex, luid
                        )
                    })?;
                candidates.push(AnchorCandidate {
                    destination: route.destination,
                    prefix: route.prefix,
                    gateway: Some(gateway),
                    ifindex: Some(ifindex),
                    luid: Some(luid),
                    route_metric: Some(route_metric),
                    interface_metric,
                    interface_connected: connected,
                    default_routes_disabled: !default_enabled,
                });
            }
            select_unique_ipv4_default(&candidates, owned_tun)
        }

        #[cfg(target_os = "windows")]
        async fn validate_and_activate_pending_lease(&self, expected: LiveBypassAnchor) {
            let pending = self.leases.pending();
            if pending == 0 {
                return;
            }
            let handle = self.handle.clone();
            let blocking = self.blocking.clone();
            let started = Instant::now();
            debug!("[WS-DNS] blocking anchor validation started");
            let result = tokio::task::spawn_blocking(move || {
                let _guard = blocking.enter();
                Self::collect_experimental_anchor(&handle, None)
            })
            .await;
            Self::log_slow_blocking("anchor validation", started);

            match result {
                Ok(Ok(current)) if current == expected => {
                    if self.leases.activate_pending(pending) {
                        info!(
                            "[WS-DNS] experimental anchor activated for lease {}: ifindex={} luid={:?} gateway={}",
                            pending, current.ifindex, current.luid, current.gateway
                        );
                    }
                }
                Ok(Ok(current)) => {
                    self.leases.clear_pending(pending);
                    warn!(
                        "[WS-DNS] experimental anchor does not match initial physical route; refresh not activated: expected={:?}, selected={:?}",
                        expected, current
                    );
                }
                Ok(Err(error)) => {
                    self.leases.clear_pending(pending);
                    warn!(
                        "[WS-DNS] experimental anchor unavailable; refresh not activated: {error:#}"
                    );
                }
                Err(error) => {
                    self.leases.clear_pending(pending);
                    warn!(
                        "[WS-DNS] experimental anchor validation task failed; refresh not activated: {error}"
                    );
                }
            }
        }

        fn log_slow_blocking(operation: &str, started: Instant) {
            let elapsed = started.elapsed();
            if elapsed >= SLOW_ROUTE_OPERATION {
                warn!(
                    "[WS-DNS] blocking route operation '{}' took {} ms",
                    operation,
                    elapsed.as_millis()
                );
            }
        }

        async fn wait_for_blocking_idle(&self, operation: &str) {
            let started = Instant::now();
            debug!("[WS-DNS] waiting for blocking route work: {}", operation);
            self.blocking.wait_idle().await;
            Self::log_slow_blocking(operation, started);
        }

        /// Windows не хранит owner-tag маршрута. Если наш подтверждённый маршрут
        /// удалён, а внешний процесс создал точно такую же запись, удалить её
        /// «как чужую» невозможно: `DeleteIpForwardEntry2` различает только
        /// destination/prefix, next hop и интерфейс. Это осознанная граница
        /// гарантии ownership для experimental path.
        #[cfg(target_os = "windows")]
        fn ensure_dynamic_bypass_route_blocking(
            backend: &dyn BypassRouteBackend,
            state: &Mutex<RouteState>,
            leases: &DynamicBypassGate,
            lease: DynamicBypassLease,
            target: IpAddr,
            prefix: u8,
        ) -> Result<BypassRouteRegistration> {
            if !leases.is_active(lease) {
                anyhow::bail!("dynamic bypass lease {lease} is not active");
            }
            let mut state = state.blocking_lock();
            if !leases.is_active(lease) {
                anyhow::bail!("dynamic bypass lease {lease} was closed before the operation");
            }

            let gateway = state.original_gateway.context("Gateway not backed up")?;
            let ifindex = state
                .original_ifindex
                .context("Interface index not backed up")?;
            let luid = state
                .original_luid
                .context("Interface LUID not backed up for experimental bypass")?;

            if target.is_ipv4() != gateway.is_ipv4() {
                anyhow::bail!(
                    "dynamic bypass route family mismatch: target {}/{}, gateway {}",
                    target,
                    prefix,
                    gateway
                );
            }

            let route = Route::new(target, prefix)
                .with_gateway(gateway)
                .with_ifindex(ifindex)
                .with_luid(luid)
                .with_metric(1);

            let existing = backend
                .list()
                .context("failed to enumerate routes before dynamic bypass add")?;
            let owned_exact = state
                .added_routes
                .iter()
                .any(|owned| route_has_identity_and_metric(owned, &route));
            let existing_match = match_route_table(&route, &existing);
            if existing_match.conflict {
                anyhow::bail!(
                    "a different route already exists for {target}/{prefix}; refusing to replace it"
                );
            }
            if existing_match.exact {
                let outcome = if owned_exact {
                    BypassRouteOutcome::AlreadyOwned
                } else {
                    BypassRouteOutcome::AlreadyExternal
                };
                return Ok(BypassRouteRegistration {
                    outcome,
                    publishable: true,
                });
            }

            // Запись об исчезнувшем собственном маршруте снимается только после
            // подтверждения по таблице; сама регистрация владения выполняется
            // сразу после успешного add, независимо от последующей проверки.
            state
                .added_routes
                .retain(|owned| !route_has_identity_and_metric(owned, &route));

            match backend.add(&route) {
                Ok(()) => {
                    // add успешен: с этого момента маршрут подтверждён как наш
                    // и должен участвовать в cleanup даже при ошибке post-check.
                    state
                        .added_routes
                        .retain(|owned| !route_has_identity_and_metric(owned, &route));
                    state.added_routes.push(route.clone());

                    // Проверка пригодности для публикации отделена от учёта
                    // владения. Ошибка здесь запрещает новый target set, но не
                    // отменяет уже подтверждённую запись для cleanup.
                    let after = match backend.list() {
                        Ok(after) => after,
                        Err(error) => {
                            warn!(
                                "[WS-DNS] dynamic bypass route {target}/{} added and registered, but post-add route check failed: {error:#}; new target set will not be published",
                                prefix
                            );
                            return Ok(BypassRouteRegistration {
                                outcome: BypassRouteOutcome::Added,
                                publishable: false,
                            });
                        }
                    };
                    let after_match = match_route_table(&route, &after);
                    if !after_match.exact {
                        warn!(
                            "[WS-DNS] dynamic bypass route {target}/{} added and registered, but was not visible after add; new target set will not be published",
                            prefix
                        );
                        return Ok(BypassRouteRegistration {
                            outcome: BypassRouteOutcome::Added,
                            publishable: false,
                        });
                    }
                    if after_match.conflict {
                        warn!(
                            "[WS-DNS] dynamic bypass route {target}/{} added and registered, but a conflicting route appeared; new target set will not be published",
                            prefix
                        );
                        return Ok(BypassRouteRegistration {
                            outcome: BypassRouteOutcome::Added,
                            publishable: false,
                        });
                    }
                    Ok(BypassRouteRegistration {
                        outcome: BypassRouteOutcome::Added,
                        publishable: true,
                    })
                }
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    let after = backend
                        .list()
                        .context("failed to re-check routes after AlreadyExists")?;
                    let after_match = match_route_table(&route, &after);
                    if after_match.conflict {
                        anyhow::bail!(
                            "a conflicting route for {target}/{} appeared while handling AlreadyExists",
                            prefix
                        );
                    }
                    if after_match.exact {
                        Ok(BypassRouteRegistration {
                            outcome: BypassRouteOutcome::AlreadyExternal,
                            publishable: true,
                        })
                    } else {
                        Err(anyhow::anyhow!(error).context(
                            "CreateIpForwardEntry2 reported AlreadyExists but the route was not found",
                        ))
                    }
                }
                Err(error) => {
                    Err(anyhow::anyhow!(error).context("failed to add dynamic bypass route"))
                }
            }
        }
    }

    #[async_trait]
    impl RouteManager for DesktopRouteManager {
        async fn backup_routes(&self) -> Result<()> {
            let default_route = self
                .handle
                .default_route()
                .await?
                .context("No default route found in system table")?;

            // Try to get gateway from net_route crate first
            // If it returns None (OpenWRT issue), fall back to /proc/net/route parsing
            let (gateway, ifindex) = if let Some(gw) = default_route.gateway {
                (gw, default_route.ifindex)
            } else {
                warn!("net_route returned None for gateway, trying /proc/net/route fallback...");
                if let Some((gw, idx)) = Self::parse_proc_route_gateway() {
                    (gw, Some(idx))
                } else {
                    return Err(anyhow::anyhow!(
                        "Default route has no gateway (net_route and /proc/net/route both failed)"
                    ));
                }
            };

            info!("Backup: Gateway {} on iface {:?}", gateway, ifindex);
            status(format!("Gateway: {}", gateway));

            let luid = route_luid(&default_route);
            let expected = {
                let mut state = self.state.lock().await;
                state.original_gateway = Some(gateway);
                state.original_ifindex = ifindex;
                state.original_luid = luid;
                Self::expected_anchor(&state)
            };

            #[cfg(target_os = "windows")]
            {
                let pending = self.leases.pending();
                if pending != 0 {
                    if let Some(expected) = expected {
                        self.validate_and_activate_pending_lease(expected).await;
                    } else {
                        self.leases.clear_pending(pending);
                        warn!(
                            "[WS-DNS] initial physical route has no complete anchor (gateway/ifindex/LUID); refresh not activated"
                        );
                    }
                }
            }
            #[cfg(not(target_os = "windows"))]
            let _ = expected;

            Ok(())
        }

        async fn add_bypass_route(&self, target: IpAddr, prefix: u8) -> Result<()> {
            let mut state = self.state.lock().await;

            let gateway = state.original_gateway.context("Gateway not backed up")?;
            let ifindex = state
                .original_ifindex
                .context("Interface index not backed up")?;

            if target.is_ipv4() != gateway.is_ipv4() {
                debug!(
                    "Skipping BYPASS route for {}/{} (address family mismatch with physical gateway {})",
                    target, prefix, gateway
                );
                return Ok(());
            }

            if state
                .added_routes
                .iter()
                .any(|r| r.destination == target && r.prefix == prefix)
            {
                return Ok(());
            }

            info!(
                "Adding BYPASS route for {}/{} via physical gateway {}",
                target, prefix, gateway
            );

            status(format!("Adding BYPASS route for {}/{} via physical gateway {}",
                           target, prefix, gateway));

            let route = Route::new(target, prefix)
                .with_gateway(gateway)
                .with_ifindex(ifindex)
                .with_metric(1); // Низкая метрика (высокий приоритет)

            // Удаляем старый если был
            let _ = self.handle.delete(&route).await;

            debug!("Debug route params - target: {}, prefix: {}, gw: {}, ifindex: {}", target, prefix, gateway, ifindex);

            // Добавляем
            match self.handle.add(&route).await {
                Ok(_) => {},
                Err(e) => {
                    error!("Failed to add bypass route: {:?}", e);
                    err(format!("Failed to add bypass route: {:?}", e));
                    return Err(anyhow::anyhow!(e).context("Failed to add bypass route"));
                }
            }

            // Сохраняем в список, чтобы потом удалить при выключении VPN
            // (хотя для server_ip мы раньше использовали отдельное поле,
            // теперь можно всё хранить в added_routes, если мы корректно чистим LIFO)
            state.added_routes.push(route);

            Ok(())
        }

        async fn open_dynamic_bypass_lease(
            &self,
        ) -> Result<Option<DynamicBypassLease>> {
            #[cfg(not(target_os = "windows"))]
            {
                Ok(None)
            }
            #[cfg(target_os = "windows")]
            {
                // Инвалидация старого lifecycle до барьера: старый worker больше не
                // получит разрешение даже для уже поставленных в очередь операций.
                self.leases.invalidate();
                self.wait_for_blocking_idle("lease open barrier").await;
                let _state = self.state.lock().await;
                let lease = self.leases.allocate_pending();
                info!(
                    "[WS-DNS] experimental bypass lease {} opened; waiting for anchor validation",
                    lease
                );
                Ok(Some(lease))
            }
        }

        async fn register_dynamic_bypass_tun_identity(
            &self,
            lease: DynamicBypassLease,
            interface_name: &str,
        ) -> Result<()> {
            #[cfg(not(target_os = "windows"))]
            {
                let _ = (lease, interface_name);
                Ok(())
            }
            #[cfg(target_os = "windows")]
            {
                let ifindex = Self::get_unique_iface_index(interface_name)?;
                let luid = Self::interface_luid_by_index(ifindex)?;
                let identity = TunIdentity { ifindex, luid };
                match self.leases.register_tun_identity(lease, identity) {
                    Ok(registered) => {
                        if registered {
                            info!(
                                "[WS-DNS] own TUN identity registered for lease {}: ifindex={} luid={}",
                                lease, ifindex, luid
                            );
                        } else {
                            debug!(
                                "[WS-DNS] own TUN identity already registered for lease {}: ifindex={} luid={}",
                                lease, ifindex, luid
                            );
                        }
                        Ok(())
                    }
                    Err(reason) => {
                        anyhow::bail!("experimental bypass lease {lease}: {reason}");
                    }
                }
            }
        }

        async fn close_dynamic_bypass_lease(
            &self,
            lease: DynamicBypassLease,
        ) -> Result<()> {
            #[cfg(not(target_os = "windows"))]
            {
                let _ = lease;
                Ok(())
            }
            #[cfg(target_os = "windows")]
            {
                if lease != 0 && self.leases.close(lease) {
                    self.wait_for_blocking_idle("lease close barrier").await;
                    let _state = self.state.lock().await;
                    info!("[WS-DNS] experimental bypass lease {} closed", lease);
                }
                Ok(())
            }
        }

        async fn live_bypass_anchor(
            &self,
            lease: DynamicBypassLease,
        ) -> Result<Option<LiveBypassAnchor>> {
            #[cfg(not(target_os = "windows"))]
            {
                let _ = lease;
                Ok(None)
            }
            #[cfg(target_os = "windows")]
            {
                if !self.leases.is_active(lease) {
                    return Ok(None);
                }
                let expected = {
                    let state = self.state.lock().await;
                    let Some(anchor) = Self::expected_anchor(&state) else {
                        return Ok(None);
                    };
                    anchor
                };
                let owned_tun = Self::require_live_tun_identity(&self.leases, lease)?;

                let handle = self.handle.clone();
                let blocking = self.blocking.clone();
                let started = Instant::now();
                debug!("[WS-DNS] blocking live anchor check started");
                let result = tokio::task::spawn_blocking(move || {
                    let _guard = blocking.enter();
                    Self::collect_experimental_anchor(&handle, Some(owned_tun))
                })
                .await;
                Self::log_slow_blocking("live anchor check", started);

                let current = match result {
                    Ok(result) => result?,
                    Err(error) => {
                        anyhow::bail!("live anchor blocking task failed: {error}");
                    }
                };
                if !self.leases.is_active(lease) {
                    anyhow::bail!("dynamic bypass lease {lease} closed during anchor check");
                }
                ensure_live_anchor_matches(expected, current)?;
                Ok(Some(current))
            }
        }

        async fn ensure_dynamic_bypass_route(
            &self,
            lease: DynamicBypassLease,
            target: IpAddr,
            prefix: u8,
        ) -> Result<BypassRouteRegistration> {
            #[cfg(not(target_os = "windows"))]
            {
                let _ = (lease, target, prefix);
                anyhow::bail!(
                    "dynamic bypass routes are supported only by the experimental Windows manager"
                )
            }
            #[cfg(target_os = "windows")]
            {
                if !self.leases.is_active(lease) {
                    anyhow::bail!("dynamic bypass lease {lease} is not active");
                }
                let handle = self.handle.clone();
                let state = self.state.clone();
                let leases = self.leases.clone();
                let blocking = self.blocking.clone();
                let started = Instant::now();
                debug!(
                    "[WS-DNS] blocking dynamic bypass add started: {}/{} lease={}",
                    target, prefix, lease
                );
                let result = tokio::task::spawn_blocking(move || {
                    let _guard = blocking.enter();
                    Self::ensure_dynamic_bypass_route_blocking(
                        handle.as_ref(), &state, &leases, lease, target, prefix,
                    )
                })
                .await;
                Self::log_slow_blocking("dynamic bypass add", started);
                match result {
                    Ok(result) => result,
                    Err(error) => Err(anyhow::anyhow!(
                        "dynamic bypass blocking task failed: {error}"
                    )),
                }
            }
        }

        async fn set_default_route(&self, _gateway: &str, interface_name: &str) -> Result<()> {
            let tun_index = Self::get_iface_index(interface_name)?;
            info!("Redirecting ALL traffic to TUN (index: {})", tun_index);
            status(format!("Redirecting ALL traffic to TUN (index: {})", tun_index));

            let routes_to_add = vec![
                Route::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 1)
                    .with_ifindex(tun_index)
                    .with_metric(1),
                Route::new(IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1)
                    .with_ifindex(tun_index)
                    .with_metric(1),
            ];

            let mut state = self.state.lock().await;
            for route in routes_to_add {
                let _ = self.handle.delete(&route).await;
                if let Err(e) = self.handle.add(&route).await {
                    warn!("Failed to add redirect route {:?}: {:?}", route, e);
                    warn(format!("Failed to add redirect route {:?}: {:?}", route, e));
                } else {
                    state.added_routes.push(route);
                }
            }
            Ok(())
        }

        async fn add_specific_route(
            &self,
            target: IpAddr,
            prefix: u8,
            _gateway: &str,
            interface_name: &str,
        ) -> Result<()> {
            let tun_index = Self::get_iface_index(interface_name)?;

            let route = Route::new(target, prefix)
                .with_ifindex(tun_index)
                .with_metric(1);

            let mut state = self.state.lock().await;

            // Пытаемся удалить старый маршрут, если он есть (игнорируем ошибку)
            let _ = self.handle.delete(&route).await;

            match self.handle.add(&route).await {
                Ok(_) => {
                    info!("Added split-tunnel route: {}/{} via TUN", target, prefix);
                    status(format!("Added split-tunnel route: {}/{} via TUN", target, prefix));
                    state.added_routes.push(route);
                    Ok(())
                }
                Err(e) => {
                    error!("Failed to add route {}/{}: {:?}", target, prefix, e);
                    err(format!("Failed to add route {}/{}: {:?}", target, prefix, e));
                    Err(anyhow::anyhow!(e).context(format!("Failed to add route {}/{}", target, prefix)))
                }
            }
        }

        async fn restore_routes(&self) -> Result<()> {
            info!("Restoring original routing...");
            status("Restoring original routing...");
            // Барьер: после инвалидации lease новые blocking-операции не начинают
            // syscall, но уже начатые должны завершиться до удаления маршрутов.
            self.leases.invalidate();
            self.wait_for_blocking_idle("restore barrier").await;
            let mut state = self.state.lock().await;

            // Удаляем все маршруты (Global, Specific, Bypass) в обратном порядке
            while let Some(route) = state.added_routes.pop() {
                debug!("Removing route to {}/{}", route.destination, route.prefix);
                let _ = self.handle.delete(&route).await;
            }

            info!("Routing restored.");
            status("Routing restored.");
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::Arc;
        #[cfg(target_os = "windows")]
        use std::sync::Mutex as StdMutex;
        use tokio::sync::oneshot;
        use tokio::time::timeout;

        fn candidate(
            gateway: IpAddr,
            ifindex: u32,
            luid: Option<u64>,
            route_metric: u32,
            interface_metric: u32,
        ) -> AnchorCandidate {
            AnchorCandidate {
                destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix: 0,
                gateway: Some(gateway),
                ifindex: Some(ifindex),
                luid,
                route_metric: Some(route_metric),
                interface_metric,
                interface_connected: true,
                default_routes_disabled: false,
            }
        }

        fn v4_anchor(luid: Option<u64>, ifindex: u32) -> SystemRouteIdentity {
            SystemRouteIdentity {
                destination: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
                prefix: 32,
                gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                ifindex: Some(ifindex),
                luid,
            }
        }

        const PHYSICAL_LUID: u64 = 19_985_273_102_270_464;
        const WINTUN_LUID: u64 = 14_918_723_538_255_872;

        fn v4_gateway(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
            IpAddr::V4(Ipv4Addr::new(a, b, c, d))
        }

        fn physical_candidate() -> AnchorCandidate {
            candidate(v4_gateway(192, 168, 0, 1), 23, Some(PHYSICAL_LUID), 0, 55)
        }

        fn wintun_candidate() -> AnchorCandidate {
            candidate(v4_gateway(10, 0, 0, 1), 65, Some(WINTUN_LUID), 1, 5)
        }

        fn wintun_identity() -> TunIdentity {
            TunIdentity {
                ifindex: 65,
                luid: WINTUN_LUID,
            }
        }

        fn physical_anchor() -> LiveBypassAnchor {
            LiveBypassAnchor {
                gateway: v4_gateway(192, 168, 0, 1),
                ifindex: 23,
                luid: Some(PHYSICAL_LUID),
            }
        }

        #[test]
        fn route_identity_prefers_luid_and_checks_metric_separately() {
            assert!(v4_anchor(Some(11), 1).equivalent(&v4_anchor(Some(11), 2)));
            assert!(!v4_anchor(Some(11), 1).equivalent(&v4_anchor(Some(12), 1)));
            assert!(v4_anchor(None, 7).equivalent(&v4_anchor(None, 7)));

            let left = Route::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 32)
                .with_gateway(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
                .with_ifindex(7)
                .with_metric(1);
            let mut right = left.clone();
            right.metric = Some(2);
            assert!(same_route_identity(&left, &right));
            assert!(!route_has_identity_and_metric(&left, &right));
        }

        #[cfg(target_os = "windows")]
        #[test]
        fn route_identity_reads_windows_luid() {
            let route = Route::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 32)
                .with_ifindex(7)
                .with_luid(0x1122_3344_5566_7788);
            assert_eq!(
                route_identity(&route).luid,
                Some(0x1122_3344_5566_7788)
            );
        }

        #[test]
        fn route_table_match_distinguishes_exact_and_conflicting_routes() {
            let desired = Route::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 32)
                .with_gateway(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
                .with_ifindex(7)
                .with_metric(1);
            let mut different_metric = desired.clone();
            different_metric.metric = Some(2);
            let mut different_gateway = desired.clone();
            different_gateway.gateway = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));

            let exact = match_route_table(&desired, &[desired.clone()]);
            assert!(exact.exact);
            assert!(!exact.conflict);

            let conflict = match_route_table(&desired, &[different_metric]);
            assert!(!conflict.exact);
            assert!(conflict.conflict);

            let both = match_route_table(&desired, &[desired.clone(), different_gateway]);
            assert!(both.exact);
            assert!(both.conflict);
        }

        #[test]
        fn anchor_selection_requires_unique_best_ipv4_default() {
            let first = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
            let second = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
            let third = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));

            let best = select_unique_ipv4_default(
                &[
                    candidate(second, 2, Some(2), 100, 100),
                    candidate(first, 1, Some(1), 10, 100),
                    candidate(third, 3, Some(3), 200, 1),
                ],
                None,
            )
            .unwrap();
            assert_eq!(best.gateway, first);
            assert_eq!(best.ifindex, 1);
            assert_eq!(best.luid, Some(1));

            // Эффективные метрики: first = 10 + 250 = 260,
            // third = 200 + 1 = 201; меньшая effective metric выбирает third.
            let best = select_unique_ipv4_default(
                &[
                    candidate(first, 1, Some(1), 10, 250),
                    candidate(third, 3, Some(3), 200, 1),
                ],
                None,
            )
            .unwrap();
            assert_eq!(best.gateway, third);

            assert!(select_unique_ipv4_default(
                &[
                    candidate(first, 1, Some(1), 10, 10),
                    candidate(second, 2, Some(2), 10, 10),
                ],
                None,
            )
            .is_err());
        }

        #[test]
        fn anchor_selection_ignores_ipv6_on_link_and_disabled_candidates() {
            let first = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
            let valid = candidate(first, 1, Some(1), 100, 100);

            let ipv6 = AnchorCandidate {
                destination: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                gateway: Some(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
                luid: Some(2),
                ifindex: Some(2),
                route_metric: Some(1),
                interface_metric: 1,
                ..valid
            };
            let on_link = AnchorCandidate {
                gateway: None,
                luid: Some(3),
                ifindex: Some(3),
                route_metric: Some(1),
                interface_metric: 1,
                ..valid
            };
            let disabled = AnchorCandidate {
                default_routes_disabled: true,
                route_metric: Some(1),
                interface_metric: 1,
                luid: Some(4),
                ifindex: Some(4),
                ..valid
            };
            let unspecified_gateway = AnchorCandidate {
                gateway: Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                route_metric: Some(1),
                interface_metric: 1,
                luid: Some(5),
                ifindex: Some(5),
                ..valid
            };
            let wintun_slash_one = AnchorCandidate {
                prefix: 1,
                route_metric: Some(1),
                interface_metric: 1,
                luid: Some(6),
                ifindex: Some(6),
                ..valid
            };

            let best = select_unique_ipv4_default(
                &[
                    valid,
                    ipv6,
                    on_link,
                    disabled,
                    unspecified_gateway,
                    wintun_slash_one,
                ],
                None,
            )
            .unwrap();
            assert_eq!(best.gateway, first);
            assert_eq!(best.ifindex, 1);
        }

        #[test]
        fn live_selector_excludes_own_tun_default() {
            let selected = select_unique_ipv4_default(
                &[physical_candidate(), wintun_candidate()],
                Some(wintun_identity()),
            )
            .unwrap();
            assert_eq!(selected, physical_anchor());
            ensure_live_anchor_matches(physical_anchor(), selected).unwrap();
        }

        #[test]
        fn changed_physical_gateway_invalidates_saved_anchor() {
            let mut changed = physical_candidate();
            changed.gateway = Some(v4_gateway(192, 168, 0, 254));

            let selected = select_unique_ipv4_default(
                &[changed, wintun_candidate()],
                Some(wintun_identity()),
            )
            .unwrap();

            assert_eq!(selected.gateway, v4_gateway(192, 168, 0, 254));
            assert!(ensure_live_anchor_matches(physical_anchor(), selected).is_err());
        }

        #[test]
        fn preferred_physical_interface_change_invalidates_saved_anchor() {
            let ethernet = candidate(
                v4_gateway(192, 168, 1, 1),
                24,
                Some(29_985_273_102_270_464),
                0,
                10,
            );

            let selected = select_unique_ipv4_default(
                &[physical_candidate(), ethernet, wintun_candidate()],
                Some(wintun_identity()),
            )
            .unwrap();

            assert_eq!(selected.ifindex, 24);
            assert_eq!(selected.gateway, v4_gateway(192, 168, 1, 1));
            assert!(ensure_live_anchor_matches(physical_anchor(), selected).is_err());
        }

        #[test]
        fn own_tun_only_has_no_physical_anchor() {
            let error = select_unique_ipv4_default(
                &[wintun_candidate()],
                Some(wintun_identity()),
            )
            .unwrap_err();
            assert!(error
                .to_string()
                .contains("no unique IPv4 default route for physical anchor"));
        }

        #[test]
        fn ambiguous_physical_defaults_are_rejected() {
            let second_physical = candidate(
                v4_gateway(192, 168, 1, 1),
                24,
                Some(29_985_273_102_270_465),
                10,
                45,
            );

            let error = select_unique_ipv4_default(
                &[physical_candidate(), second_physical, wintun_candidate()],
                Some(wintun_identity()),
            )
            .unwrap_err();
            assert!(error
                .to_string()
                .contains("ambiguous IPv4 physical anchor"));
        }

        #[test]
        fn foreign_virtual_interface_is_not_excluded() {
            let other_vpn = candidate(
                v4_gateway(10, 8, 0, 1),
                70,
                Some(777),
                0,
                1,
            );

            let selected = select_unique_ipv4_default(
                &[physical_candidate(), other_vpn, wintun_candidate()],
                Some(wintun_identity()),
            )
            .unwrap();

            assert_eq!(selected.ifindex, 70);
            assert_eq!(selected.luid, Some(777));
        }

        #[test]
        fn reused_ifindex_with_other_luid_is_not_excluded() {
            let reused = candidate(
                v4_gateway(10, 9, 0, 1),
                65,
                Some(888),
                0,
                1,
            );

            let selected = select_unique_ipv4_default(
                &[physical_candidate(), reused, wintun_candidate()],
                Some(wintun_identity()),
            )
            .unwrap();

            assert_eq!(selected.ifindex, 65);
            assert_eq!(selected.luid, Some(888));
        }

        #[test]
        fn tun_identity_is_immutable_within_lease_and_cleared() {
            let leases = DynamicBypassGate::default();
            let first = leases.allocate_pending();
            let first_identity = TunIdentity {
                ifindex: 65,
                luid: WINTUN_LUID,
            };
            assert!(leases.register_tun_identity(first, first_identity).is_err());
            assert!(leases.activate_pending(first));
            assert_eq!(leases.register_tun_identity(first, first_identity), Ok(true));
            assert_eq!(
                leases.register_tun_identity(first, first_identity),
                Ok(false)
            );
            assert_eq!(leases.tun_identity(first), Some(first_identity));

            let recreated_identity = TunIdentity {
                ifindex: 66,
                luid: WINTUN_LUID + 1,
            };
            assert!(leases
                .register_tun_identity(first, recreated_identity)
                .is_err());
            assert_eq!(leases.tun_identity(first), Some(first_identity));

            leases.invalidate();
            assert_eq!(leases.tun_identity(first), None);
            let second = leases.allocate_pending();
            assert!(leases.activate_pending(second));
            assert!(leases.register_tun_identity(first, first_identity).is_err());
            assert_eq!(leases.tun_identity(second), None);

            let second_identity = TunIdentity {
                ifindex: 67,
                luid: WINTUN_LUID + 2,
            };
            assert_eq!(
                leases.register_tun_identity(second, second_identity),
                Ok(true)
            );
            assert!(leases.register_tun_identity(first, first_identity).is_err());
            assert_eq!(leases.tun_identity(second), Some(second_identity));
            assert!(!leases.close(first));
            assert_eq!(leases.tun_identity(second), Some(second_identity));
            assert!(leases.close(second));
            assert_eq!(leases.tun_identity(second), None);
        }

        #[test]
        fn interface_name_lookup_rejects_ambiguous_matches() {
            let unique = [(23u32, "Wi-Fi", Some("Wi-Fi"))];
            assert_eq!(unique_interface_index_by_name("Wi-Fi", unique).unwrap(), 23);
            assert!(unique_interface_index_by_name("missing", unique).is_err());

            let ambiguous = [
                (23u32, "anet-client", Some("Wi-Fi")),
                (65u32, "Ethernet", Some("anet-client")),
            ];
            let error = unique_interface_index_by_name("anet-client", ambiguous).unwrap_err();
            assert!(error.to_string().contains("ambiguous"));
        }

        #[test]
        fn live_anchor_requires_registered_tun_identity() {
            let leases = DynamicBypassGate::default();
            let lease = leases.allocate_pending();
            assert!(leases.activate_pending(lease));

            let error = DesktopRouteManager::require_live_tun_identity(&leases, lease)
                .expect_err("active lease without TUN identity must not invoke live selection");
            assert!(error.downcast_ref::<TunIdentityNotReady>().is_some());

            let identity = TunIdentity {
                ifindex: 65,
                luid: WINTUN_LUID,
            };
            assert_eq!(leases.register_tun_identity(lease, identity), Ok(true));
            assert_eq!(
                DesktopRouteManager::require_live_tun_identity(&leases, lease).unwrap(),
                identity
            );
        }

        #[test]
        fn selector_without_tun_identity_keeps_legacy_ranking() {
            let selected = select_unique_ipv4_default(
                &[physical_candidate(), wintun_candidate()],
                None,
            )
            .unwrap();
            assert_eq!(selected.gateway, v4_gateway(10, 0, 0, 1));
            assert_eq!(selected.ifindex, 65);
            assert_eq!(selected.luid, Some(WINTUN_LUID));
        }

        #[test]
        fn dynamic_lease_invalidates_stale_lifecycle() {
            let leases = DynamicBypassGate::default();
            let first = leases.allocate_pending();
            assert!(!leases.is_active(first));
            assert!(leases.activate_pending(first));
            assert!(leases.is_active(first));

            leases.invalidate();
            let second = leases.allocate_pending();
            assert!(!leases.is_active(first));
            assert!(!leases.is_active(second));
            assert!(!leases.close(first));
            assert!(leases.activate_pending(second));
            assert!(leases.is_active(second));
            assert!(leases.close(second));
            assert!(!leases.is_active(second));
        }

        #[tokio::test]
        async fn blocking_barrier_waits_for_started_operation() {
            let barrier = Arc::new(BlockingBarrier::default());
            let worker_barrier = barrier.clone();
            let (started_tx, started_rx) = oneshot::channel();
            let handle = tokio::task::spawn_blocking(move || {
                let _guard = worker_barrier.enter();
                let _ = started_tx.send(());
                std::thread::sleep(Duration::from_millis(50));
            });
            started_rx.await.unwrap();

            let waiter = tokio::spawn({
                let barrier = barrier.clone();
                async move { barrier.wait_idle().await }
            });
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert!(!waiter.is_finished());
            handle.await.unwrap();
            timeout(Duration::from_secs(1), waiter)
                .await
                .expect("barrier did not release")
                .unwrap();
        }

        #[cfg(target_os = "windows")]
        #[test]
        fn added_route_remains_owned_when_post_add_list_fails() {
            struct PostAddListError {
                lists: AtomicUsize,
                added: StdMutex<Vec<Route>>,
            }

            impl BypassRouteBackend for PostAddListError {
                fn list(&self) -> std::io::Result<Vec<Route>> {
                    if self.lists.fetch_add(1, Ordering::SeqCst) == 1 {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::Other,
                            "injected post-add list failure",
                        ))
                    } else {
                        Ok(self
                            .added
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .clone())
                    }
                }

                fn add(&self, route: &Route) -> std::io::Result<()> {
                    self.added
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push(route.clone());
                    Ok(())
                }
            }

            let backend = PostAddListError {
                lists: AtomicUsize::new(0),
                added: StdMutex::new(Vec::new()),
            };
            let state = Mutex::new(RouteState {
                original_gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                original_ifindex: Some(7),
                original_luid: Some(0x1122_3344_5566_7788),
                added_routes: Vec::new(),
            });
            let leases = DynamicBypassGate::default();
            let lease = leases.allocate_pending();
            assert!(leases.activate_pending(lease));
            let target = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));

            let registration = DesktopRouteManager::ensure_dynamic_bypass_route_blocking(
                &backend, &state, &leases, lease, target, 32,
            )
            .expect("add succeeded, post-check failure must be reported separately");

            assert_eq!(registration.outcome, BypassRouteOutcome::Added);
            assert!(!registration.publishable);
            assert_eq!(backend.lists.load(Ordering::SeqCst), 2);
            assert_eq!(
                backend
                    .added
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .len(),
                1
            );

            let state = state.blocking_lock();
            assert_eq!(state.added_routes.len(), 1);
            assert_eq!(state.added_routes[0].destination, target);
            assert_eq!(state.added_routes[0].prefix, 32);
        }

        #[cfg(target_os = "windows")]
        #[test]
        fn already_existing_route_is_external_and_not_owned() {
            struct AlreadyExistsBackend {
                lists: AtomicUsize,
                route: StdMutex<Option<Route>>,
            }

            impl BypassRouteBackend for AlreadyExistsBackend {
                fn list(&self) -> std::io::Result<Vec<Route>> {
                    if self.lists.fetch_add(1, Ordering::SeqCst) == 0 {
                        Ok(Vec::new())
                    } else {
                        Ok(self
                            .route
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .clone()
                            .into_iter()
                            .collect())
                    }
                }

                fn add(&self, route: &Route) -> std::io::Result<()> {
                    *self
                        .route
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(route.clone());
                    Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "injected already exists",
                    ))
                }
            }

            let backend = AlreadyExistsBackend {
                lists: AtomicUsize::new(0),
                route: StdMutex::new(None),
            };
            let state = Mutex::new(RouteState {
                original_gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                original_ifindex: Some(7),
                original_luid: Some(0x1122_3344_5566_7788),
                added_routes: Vec::new(),
            });
            let leases = DynamicBypassGate::default();
            let lease = leases.allocate_pending();
            assert!(leases.activate_pending(lease));
            let target = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));

            let registration = DesktopRouteManager::ensure_dynamic_bypass_route_blocking(
                &backend, &state, &leases, lease, target, 32,
            )
            .expect("external exact route should be classified as external");

            assert_eq!(registration.outcome, BypassRouteOutcome::AlreadyExternal);
            assert!(registration.publishable);
            assert!(state.blocking_lock().added_routes.is_empty());
        }
    }
}

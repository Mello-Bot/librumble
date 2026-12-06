//! WP-L05 timeline tests: the real `ping::KeepAlive` and `transport::TransportPolicy` driven together on a
//! paused Tokio clock, against a scripted server that decides for each keep-alive tick whether the UDP ping is
//! counted and echoed, and that answers every TCP ping 50 ms later (so no assertion sits on the 20 s boundary).

use std::time::Duration;

use mumble_client::connect::Timeouts;
use mumble_client::ping::{KeepAlive, Tick};
use mumble_client::transport::{
    FallbackCause, TransportChange, TransportMode, TransportPolicy, TransportState, VoiceRoute,
};
use tokio::time::Instant;

const REPLY_DELAY: Duration = Duration::from_millis(50);

/// What happens to the UDP ping of a tick (and its echo).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Path {
    /// Counted by the server and echoed, both in time for the reply to this tick's TCP ping.
    Works,
    /// Counted and echoed, but only in time for the following reply.
    Late,
    /// Lost both ways.
    Blocked,
}

/// Something the scenario does between ticks, at a given time since the start.
#[derive(Debug, Clone, Copy)]
enum Action {
    SetMode(TransportMode),
    /// The process stalls: the clock moves on without a keep-alive tick.
    Stall(Duration),
}

#[derive(Debug, Default)]
struct Record {
    changes: Vec<(Duration, TransportChange)>,
    udp_pings: Vec<Duration>,
    tunnel_pings: Vec<Duration>,
    tick_times: Vec<Duration>,
    states: Vec<(Duration, TransportState)>,
}

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

/// Runs `ticks` keep-alive ticks of a connection that starts now.
async fn drive(
    mode: TransportMode,
    udp_known_broken: bool,
    ticks: u32,
    path: impl Fn(u32) -> Path,
    actions: &[(Duration, Action)],
) -> (TransportPolicy, Record) {
    let start = Instant::now();
    let mut keepalive = KeepAlive::new(&Timeouts::default());
    let mut policy = TransportPolicy::new(mode, udp_known_broken, start);
    let mut record = Record::default();
    let (mut remote, mut local, mut late) = (0u32, 0u32, 0u32);
    let mut actions = actions.iter().copied().peekable();
    let mut tick = 0u32;
    while tick < ticks {
        let action_at = actions.peek().map(|(at, _)| start + *at);
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(action_at.unwrap_or(start)), if action_at.is_some() => {
                let (_, action) = actions.next().unwrap();
                match action {
                    Action::SetMode(mode) => {
                        let plan = policy.set_mode(mode, Instant::now());
                        assert!(!plan.udp);
                        if plan.tunnel {
                            record.tunnel_pings.push(start.elapsed());
                        }
                        record.states.push((start.elapsed(), policy.state()));
                    }
                    Action::Stall(duration) => tokio::time::advance(duration).await,
                }
            }
            beat = keepalive.tick() => {
                assert_eq!(beat, Tick::Ping);
                tick += 1;
                record.tick_times.push(start.elapsed());
                let plan = policy.ping_plan();
                if plan.tunnel {
                    record.tunnel_pings.push(start.elapsed());
                }
                if plan.udp {
                    record.udp_pings.push(start.elapsed());
                    policy.on_udp_ping_sent(Instant::now());
                    match path(tick) {
                        Path::Works => {
                            remote += 1;
                            local += 1;
                        }
                        Path::Late => late += 1,
                        Path::Blocked => {}
                    }
                }
                // The TCP ping goes out now; the server answers 50 ms later with its count.
                tokio::time::sleep(REPLY_DELAY).await;
                keepalive.on_pong();
                let change = policy.on_tcp_pong(remote, local, Instant::now());
                (remote, local, late) = (remote + late, local + late, 0);
                if let Some(change) = change {
                    record.changes.push((start.elapsed(), change));
                    if policy.ping_plan().tunnel && matches!(change, TransportChange::FellBack { .. }) {
                        // D-10: one tunnelled ping at once on the move to the tunnel.
                        record.tunnel_pings.push(start.elapsed());
                    }
                }
                assert_eq!(policy.route() == VoiceRoute::Tunnel, policy.ping_plan().tunnel);
            }
        }
    }
    (policy, record)
}

/// The keep-alive tick times `from..=to` seconds, every 5 s.
fn every_tick(from: u64, to: u64) -> Vec<Duration> {
    (from..=to).step_by(5).map(secs).collect()
}

#[tokio::test(start_paused = true)]
async fn udp_works_all_along() {
    let (policy, record) = drive(TransportMode::Auto, false, 60, |_| Path::Works, &[]).await;
    assert!(record.changes.is_empty());
    assert_eq!(record.udp_pings, every_tick(5, 300));
    assert!(record.tunnel_pings.is_empty());
    assert_eq!(policy.state(), TransportState::Udp);
    assert!(policy.udp_confirmed());
}

#[tokio::test(start_paused = true)]
async fn udp_blocked_from_the_start() {
    let (policy, record) = drive(TransportMode::Auto, false, 60, |_| Path::Blocked, &[]).await;
    assert_eq!(
        record.changes,
        [(ms(20_050), TransportChange::FellBack { cause: FallbackCause::CannotSendOrReceive, remember: true })]
    );
    assert_eq!(record.udp_pings, every_tick(5, 300));
    let mut tunnel = vec![ms(20_050)];
    tunnel.extend(every_tick(25, 300));
    assert_eq!(record.tunnel_pings, tunnel);
    assert_eq!(policy.state(), TransportState::Fallback { cause: FallbackCause::CannotSendOrReceive });
}

#[tokio::test(start_paused = true)]
async fn udp_blocked_then_unblocked() {
    let path = |tick| if tick <= 12 { Path::Blocked } else { Path::Works };
    let (policy, record) = drive(TransportMode::Auto, false, 60, path, &[]).await;
    assert_eq!(
        record.changes,
        [
            (ms(20_050), TransportChange::FellBack { cause: FallbackCause::CannotSendOrReceive, remember: true }),
            // The pings of 65, 70, 75 and 80 s were counted both ways.
            (ms(80_050), TransportChange::Recovered),
        ]
    );
    let mut tunnel = vec![ms(20_050)];
    tunnel.extend(every_tick(25, 80));
    assert_eq!(record.tunnel_pings, tunnel);
    assert_eq!(record.udp_pings, every_tick(5, 300));
    assert_eq!(policy.state(), TransportState::Udp);
}

#[tokio::test(start_paused = true)]
async fn udp_breaks_mid_connection() {
    let path = |tick| if tick <= 8 { Path::Works } else { Path::Blocked };
    let (_, record) = drive(TransportMode::Auto, false, 20, path, &[]).await;
    // Last rise at 40.05 s; at 60.05 s exactly 20 s have passed, not more.
    assert_eq!(
        record.changes,
        [(ms(65_050), TransportChange::FellBack { cause: FallbackCause::CannotSendOrReceive, remember: false })]
    );
    assert_eq!(record.changes[0].1.memory_update(), None);
}

#[tokio::test(start_paused = true)]
async fn suspend_like_gap() {
    // Works; at 32 s the clock jumps 40 s without a tick; the late tick's ping is counted only in the
    // following reply.
    let path = |tick| if tick == 7 { Path::Late } else { Path::Works };
    let (policy, record) = drive(TransportMode::Auto, false, 20, path, &[(secs(32), Action::Stall(secs(40)))]).await;
    assert_eq!(record.tick_times[6], secs(72), "the late tick comes right after the stall");
    assert_eq!(record.tick_times[7], secs(77), "then one every 5 s again");
    assert!(record.changes.is_empty());
    assert_eq!(policy.state(), TransportState::Udp);
}

#[tokio::test(start_paused = true)]
async fn force_tcp_whole_connection() {
    let (policy, record) = drive(TransportMode::ForceTcp, false, 60, |_| Path::Works, &[]).await;
    assert!(record.changes.is_empty());
    assert!(record.udp_pings.is_empty());
    assert_eq!(record.tunnel_pings, every_tick(5, 300));
    assert_eq!(policy.state(), TransportState::Forced);
}

#[tokio::test(start_paused = true)]
async fn force_tcp_toggled() {
    let actions =
        [(secs(31), Action::SetMode(TransportMode::ForceTcp)), (secs(92), Action::SetMode(TransportMode::Auto))];
    let (policy, record) = drive(TransportMode::Auto, false, 24, |_| Path::Works, &actions).await;
    assert!(record.changes.is_empty());
    let mut tunnel = vec![secs(31)];
    tunnel.extend(every_tick(35, 90));
    assert_eq!(record.tunnel_pings, tunnel);
    let mut udp = every_tick(5, 30);
    udp.extend(every_tick(95, 120));
    assert_eq!(record.udp_pings, udp);
    assert_eq!(record.states, [(secs(31), TransportState::Forced), (secs(92), TransportState::Udp)]);
    assert_eq!(policy.state(), TransportState::Udp);
}

#[tokio::test(start_paused = true)]
async fn remembered_broken_and_still_broken() {
    let (policy, record) = drive(TransportMode::Auto, true, 60, |_| Path::Blocked, &[]).await;
    assert!(record.changes.is_empty());
    assert_eq!(record.udp_pings, every_tick(5, 300));
    assert_eq!(record.tunnel_pings, every_tick(5, 300));
    assert_eq!(policy.state(), TransportState::Fallback { cause: FallbackCause::RememberedBroken });
}

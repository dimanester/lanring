//! Windows host tests for `neighbors` (agent A1): the table is compared with
//! PowerShell's `Get-NetNeighbor -AddressFamily IPv4`. Reads the table
//! only; sends nothing.
//!
//! Run: `LANRING_WIN_FIXED=1 cargo test --target x86_64-pc-windows-gnu -p lanring-win --test a1_neighbors`
#![cfg(windows)]

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::process::Command;

use lanring_win::neighbors::{self, NeighborState};

/// `Get-NetNeighbor` rows: (if_index, ip) -> (MAC text, state name).
fn get_netneighbor() -> HashMap<(u32, Ipv4Addr), (String, String)> {
    let script = "$ProgressPreference='SilentlyContinue'; Get-NetNeighbor -AddressFamily IPv4 | ForEach-Object { '{0}|{1}|{2}|{3}' -f $_.ifIndex, $_.IPAddress, $_.LinkLayerAddress, $_.State }";
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .expect("powershell.exe runs");
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let mut it = l.trim().split('|');
            let ix = it.next()?.parse().ok()?;
            let ip = it.next()?.parse().ok()?;
            let mac = it.next()?.to_string();
            let state = it.next()?.to_string();
            Some(((ix, ip), (mac, state)))
        })
        .collect()
}

/// `AA-BB-CC-DD-EE-FF` as PowerShell prints it.
fn ps_mac(m: [u8; 6]) -> String {
    m.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join("-")
}

#[test]
fn table_agrees_with_get_netneighbor() {
    let ps = get_netneighbor();
    let ours = neighbors::neighbors(None).expect("neighbors() works");
    let (a, b) = (ours.len(), ps.len());
    // Entries come and go between the two snapshots: allow a little slack.
    let slack = 3.max(b / 10);
    assert!(
        a.abs_diff(b) <= slack,
        "row count differs: ours {a}, Get-NetNeighbor {b}"
    );
    let mut matched = 0;
    let mut state_diff = 0;
    for n in &ours {
        let Some((mac, state)) = ps.get(&(n.if_index, n.ip)) else {
            continue;
        };
        matched += 1;
        if let Some(m) = n.mac {
            // A resolved MAC never changes between two snapshots taken a
            // second apart unless the device itself changed. An all-zero
            // MAC from PowerShell is an entry that was unresolved when it
            // looked and resolved a moment later (M5: a phone's entry went
            // Incomplete -> Reachable in between): a race, not a mismatch;
            // its state differs too, so the state count below covers it.
            if mac != "00-00-00-00-00-00" {
                assert_eq!(&ps_mac(m), mac, "MAC of a neighbor entry");
            }
        }
        if n.state.name() != state {
            state_diff += 1;
        }
        // Permanent entries are stable: their state must agree exactly.
        if n.state == NeighborState::Permanent {
            assert_eq!(state, "Permanent");
        }
    }
    assert!(
        matched + slack >= a,
        "only {matched} of {a} rows found in Get-NetNeighbor"
    );
    // States can race (Reachable -> Stale) but not for most rows.
    assert!(state_diff <= slack, "{state_diff} state differences");
    println!(
        "neighbors: ours {a}, Get-NetNeighbor {b}, matched {matched}, state differences {state_diff}"
    );
}

#[test]
fn interface_filter_and_mac_rules() {
    let all = neighbors::neighbors(None).expect("neighbors() works");
    for n in &all {
        if let Some(m) = n.mac {
            assert_ne!(m, [0; 6]);
            assert_eq!(m[0] & 1, 0, "no multicast MAC");
        }
        // Multicast and limited-broadcast IPs never carry a MAC here.
        if n.ip.is_multicast() || n.ip.is_broadcast() {
            assert!(n.mac.is_none(), "{n:?}");
        }
    }
    let Some(first) = all.first() else {
        return;
    };
    let one = neighbors::neighbors(Some(first.if_index)).expect("filtered");
    assert!(!one.is_empty());
    assert!(one.iter().all(|n| n.if_index == first.if_index));
    let expected = all.iter().filter(|n| n.if_index == first.if_index).count();
    assert!(one.len().abs_diff(expected) <= 3);
}

#[test]
fn snapshot_is_cheap() {
    // SPEC.md §2.4 polls every 100 ms: one snapshot must take well under
    // that (measured ~0.4 ms; see the README).
    let t = std::time::Instant::now();
    for _ in 0..50 {
        neighbors::neighbors(None).expect("neighbors() works");
    }
    let per_call = t.elapsed() / 50;
    assert!(
        per_call < std::time::Duration::from_millis(10),
        "{per_call:?}"
    );
}

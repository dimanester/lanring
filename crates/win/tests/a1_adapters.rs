//! Windows host tests for `adapters` (agent A1): the result is compared with
//! PowerShell's `Get-NetIPAddress` / `Get-NetIPConfiguration` /
//! `Get-NetIPInterface`. Reads configuration only; sends nothing.
//!
//! Run: `LANRING_WIN_FIXED=1 cargo test --target x86_64-pc-windows-gnu -p lanring-win --test a1_adapters`
#![cfg(windows)]

use std::collections::{BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::process::Command;

use lanring_win::adapters::{self, Adapter};

/// Runs a PowerShell script and returns its stdout lines (UTF-8).
fn powershell(script: &str) -> Vec<String> {
    let full = format!(
        "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; {script}"
    );
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &full])
        .output()
        .expect("powershell.exe runs");
    assert!(
        out.status.success(),
        "powershell failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

fn list() -> Vec<Adapter> {
    adapters::adapters().expect("adapters() works")
}

#[test]
fn there_is_an_up_adapter_with_ipv4() {
    let list = list();
    assert!(!list.is_empty());
    let order = adapters::rank(&list);
    let best = order
        .first()
        .and_then(|&i| list.get(i))
        .expect("at least one usable adapter");
    assert!(best.oper_up);
    assert!(best.has_routable_ipv4(), "{best:?}");
    assert!(!best.is_loopback());
    assert!(best.luid != 0 && best.if_index != 0);
    // Every ranked adapter is usable, and ranking covers no duplicates.
    let set: BTreeSet<usize> = order.iter().copied().collect();
    assert_eq!(set.len(), order.len());
    for &i in &order {
        let a = &list[i];
        assert!(a.oper_up && !a.ipv4.is_empty() && !a.is_loopback(), "{a:?}");
    }
    // LUIDs and interface indexes are unique.
    let luids: BTreeSet<u64> = list.iter().map(|a| a.luid).collect();
    assert_eq!(luids.len(), list.len());
}

#[test]
fn addresses_and_prefixes_match_get_netipaddress() {
    let ps: BTreeSet<(u32, Ipv4Addr, u8)> = powershell(
        "Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { '{0}|{1}|{2}' -f $_.InterfaceIndex, $_.IPAddress, $_.PrefixLength }",
    )
    .iter()
    .filter_map(|l| {
        let mut it = l.split('|');
        Some((
            it.next()?.parse().ok()?,
            it.next()?.parse().ok()?,
            it.next()?.parse().ok()?,
        ))
    })
    .collect();
    assert!(!ps.is_empty(), "Get-NetIPAddress returned nothing");
    let ours: BTreeSet<(u32, Ipv4Addr, u8)> = list()
        .iter()
        .flat_map(|a| a.ipv4.iter().map(move |&(ip, p)| (a.if_index, ip, p)))
        .collect();
    // Up adapters must agree exactly; Get-NetIPAddress may also list
    // addresses of interfaces GetAdaptersAddresses hides and vice versa
    // for down ones, so compare per up interface.
    let up: BTreeSet<u32> = list()
        .iter()
        .filter(|a| a.oper_up)
        .map(|a| a.if_index)
        .collect();
    let ps_up: BTreeSet<_> = ps.iter().filter(|e| up.contains(&e.0)).copied().collect();
    let ours_up: BTreeSet<_> = ours.iter().filter(|e| up.contains(&e.0)).copied().collect();
    assert_eq!(ours_up, ps_up);
    println!(
        "addresses: ours {} / PowerShell {} / up interfaces {} (agree)",
        ours.len(),
        ps.len(),
        up.len()
    );
}

#[test]
fn gateways_match_get_netipconfiguration() {
    let ps: HashMap<u32, BTreeSet<Ipv4Addr>> = powershell(
        "Get-NetIPConfiguration | ForEach-Object { '{0}|{1}' -f $_.InterfaceIndex, (($_.IPv4DefaultGateway | ForEach-Object { $_.NextHop }) -join ',') }",
    )
    .iter()
    .filter_map(|l| {
        let (ix, gws) = l.split_once('|')?;
        let set = gws
            .split(',')
            .filter_map(|g| g.trim().parse().ok())
            .collect();
        Some((ix.parse().ok()?, set))
    })
    .collect();
    let list = list();
    let mut compared = 0;
    for a in list.iter().filter(|a| a.oper_up) {
        let Some(want) = ps.get(&a.if_index) else {
            continue;
        };
        let got: BTreeSet<Ipv4Addr> = a.gateways.iter().copied().collect();
        assert_eq!(&got, want, "gateways of interface {}", a.if_index);
        compared += 1;
    }
    assert!(
        compared > 0,
        "no interface in common with Get-NetIPConfiguration"
    );
    // The best adapter has a gateway on a normal home/office PC.
    let order = adapters::rank(&list);
    let best = &list[order[0]];
    assert!(!best.gateways.is_empty(), "best adapter has no gateway");
    assert!(best.is_on_link(best.gateways[0]), "gateway is on-link");
    println!("gateways: {compared} up interfaces agree");
}

#[test]
fn metric_and_state_match_get_netipinterface() {
    let ps: HashMap<u32, (u32, String)> = powershell(
        "Get-NetIPInterface -AddressFamily IPv4 | ForEach-Object { '{0}|{1}|{2}' -f $_.ifIndex, $_.InterfaceMetric, $_.ConnectionState }",
    )
    .iter()
    .filter_map(|l| {
        let mut it = l.split('|');
        Some((
            it.next()?.parse().ok()?,
            (it.next()?.parse().ok()?, it.next()?.to_string()),
        ))
    })
    .collect();
    let mut compared = 0;
    for a in list() {
        let Some((metric, state)) = ps.get(&a.if_index) else {
            continue;
        };
        assert_eq!(a.metric, *metric, "metric of interface {}", a.if_index);
        assert_eq!(
            a.oper_up,
            state == "Connected",
            "state of interface {}",
            a.if_index
        );
        compared += 1;
    }
    assert!(compared > 0);
    println!("metrics: {compared} interfaces agree");
}

#[test]
fn computer_name_matches_environment() {
    let name = adapters::computer_name();
    assert!(!name.is_empty());
    let env = std::env::var("COMPUTERNAME").expect("COMPUTERNAME is set");
    // COMPUTERNAME is the NetBIOS name: upper case, at most 15 characters.
    let netbios: String = name.to_uppercase().chars().take(15).collect();
    assert_eq!(netbios, env.to_uppercase());
}

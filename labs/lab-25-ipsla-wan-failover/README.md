# Lab 25: Dual-ISP Floating Static Route & IP SLA Failover

## Lab Overview & State Drift Summary
* **Objective:** Automatically withdraw the primary ISP default route (`AD 1`) and activate the backup ISP floating static route (`AD 254`) when upstream traffic is blackholed while the physical WAN interface remains `up/up`.
* **Verified State Drift (`t25_before.json` -> `t25_after.json`):**
  * **IP SLA Monitor 1 (`10.0.12.2`):** `Latest operation return code: OK` -> `No connection`
  * **Track 10:** `Reachability is Up` -> `Reachability is Down`
  * **Static Default Route:** `0.0.0.0/0 [1/0] via 10.0.12.2` -> `0.0.0.0/0 [254/0] via 192.168.122.1`

---

## Production Hardening Bonus (Real-World Dual-WAN Safeguards)

In production branch deployments, pinging only the directly connected ISP gateway (`10.0.12.2`) is not enough—the ISP's local PE router can stay reachable while its upstream core drops traffic, and existing NAT translations stay pinned to the dead WAN IP after failover.

### 1. Dual-Target End-to-End Probing (`track list boolean or`)
Ping two independent upstream targets (`8.8.8.8` and `1.1.1.1`) pinned via `/32` host routes out ISP1 (`10.0.12.2`), and combine them with `boolean or` so failover only triggers if **both** targets become unreachable (preventing false failovers from a single server outage).

```cisco
configure terminal
!
! Pin probe destinations strictly to Primary ISP (prevents recursive routing via ISP2)
ip route 8.8.8.8 255.255.255.255 10.0.12.2
ip route 1.1.1.1 255.255.255.255 10.0.12.2
!
! Probe 1: Google DNS (IOS 12.4 syntax)
ip sla monitor 1
 type echo protocol ipIcmpEcho 8.8.8.8 source-interface FastEthernet1/0
 timeout 2000
 frequency 5
exit
ip sla monitor schedule 1 life forever start-time now
!
! Probe 2: Cloudflare DNS (IOS 12.4 syntax)
ip sla monitor 2
 type echo protocol ipIcmpEcho 1.1.1.1 source-interface FastEthernet1/0
 timeout 2000
 frequency 5
exit
ip sla monitor schedule 2 life forever start-time now
!
! Individual Track Objects
track 11 rtr 1 reachability
track 12 rtr 2 reachability
!
! Master Track Object: Up as long as EITHER target responds (OR logic)
track 20 list boolean or
 object 11
 object 12
 delay down 5 up 15
exit
!
! Apply Master Track 20 to Primary Default Route
no ip route 0.0.0.0 0.0.0.0 10.0.12.2 track 10
ip route 0.0.0.0 0.0.0.0 10.0.12.2 track 20
ip route 0.0.0.0 0.0.0.0 192.168.122.1 254
!
end
```

### 2. EEM Applet to Flush Stale NAT Translations on Failover
Automatically clear pinned NAT sessions whenever `track 20` transitions (`Up->Down` or `Down->Up`) so active client sessions re-establish immediately over the active ISP.

```cisco
configure terminal
!
event manager applet CLEAR_NAT_ON_WAN_FAILOVER
 event track 20 state any
 action 1.0 syslog msg "WAN Failover Event: Clearing stale NAT translations"
 action 2.0 cli command "enable"
 action 3.0 cli command "clear ip nat translation *"
!
end
```

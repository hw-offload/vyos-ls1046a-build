# FDO TODO: Remaining Work

## Engineering Work

### Priority Tier 1 — Vendor Parity and Core Kernel/Dataplane Gaps

1. **W3-3 (G11, Parity P5): Tunnel offload**
   - 6in4 and 4in6 encap and decap (`fdo.tunnel_offload`, default on) run in hardware over plain, VLAN and PPPoE-over-VLAN underlays and plain and VLAN-tagged bridges on both channels, and over untagged PPPoE on `rolling`. A moved underlay route and a lost PPPoE session withdraw the records, and the flow returns to hardware.
   - **Known limit:** the strip classes take every 6in4 and 4in6 frame of their port. Once a bridge member has terminated a tunnel, other tunnels that are only bridged in through that member are forwarded in software (about 2.1 Gbit/s, no loss) until the port is disengaged.
   - **Follow-up:** `F-262` host pass for oversize 6in4, so that encap can be offloaded over a 1500 B underlay. 4in6 has no host pass.
   - **Fact to keep (`F_367.py`, both channels):** the FMan parses only the first 160 bytes of a received frame: 256 minus the 96-byte margin (`FMBM_RIM`, `FMBM_RPSO`) that VLAN push needs and the vendor also sets; do not shrink it. Frames whose headers end beyond that, for example after 104 bytes of IPv6 destination options (96 with a VLAN tag), arrive on the RX error queue. `dpaa_eth` receives them in software and counts them as `rx parse limit recovered`. Passed on both routers with 0 to 504 bytes of options, engaged and disengaged.
2. **W3-7 (Parity P2): Punt policer default**
   - `F-352`/`F-364` with devlink control are proven on both routers, opt-in with `fdo.punt_rate_enable=1`. Decide on default-on: PIR also caps software forwarding per ingress port at about 2.3 Gbit/s at 1500 bytes.
3. **W3-5 (Parity P6): Multicast offload**
   - Routed and bridged groups run in hardware on both channels (`fdo.mc_offload`, default on). Exact on both channels with 8 members; the MFC counters match the delivered packets and bytes, and a host join on an egress port withdraws the root.
   - `fixes/188` is not in a published image: in shipped `rolling` images software-forwarded multicast never leaves the router. Neither is `fixes/4103`: on 6.18 the flowtable loses about 3% of routed UDP to a host the bridge has no FDB entry for.
   - Not tested: module unload with live groups (unloading is refused while a root is installed).
4. **W1-8 (Parity P4) and IPsec §2g VTI steering**
   - Outbound VTI (`fdo.ipsec_vti`, default off) is board-proven on both channels with manual keys: IPv4 UDP and TCP, rekey without loss, no cleartext after SA removal. A VTI and forced NAT-T set up through VyOS (strongSwan) pass between the routers with `fdo.ipsec_vti` off. Still open: the same VTI with it on.
   - Inbound VTI steering is not written.
   - Inbound steering for tunnels configured through VyOS (`fdo.ipsec_in_mixed`) is on by default, and `vyos-1x-071` raises the default replay window from 32 to 128. Images with both defaults pass on both routers: a VyOS policy tunnel uses window 128 and carries traffic both ways on the hardware path without loss, an explicit `replay-window` still wins, and a VTI tunnel works. VTI inbound stays on the CPUs (`plans/FDO-IPSEC-OFFLOAD-PLAN.md`).
   - ESP transport (`fdo.ipsec_transport`, default on) passes K1, K2, K3 (windows 32 and 64) and K5 on both routers.
   - Outbound IPsec with inner or outer IPv6 stays in software unless the tunnel route MTU covers what the LAN MAC admits, so oversize packets get a Packet Too Big (`plans/FDO-IPSEC-OFFLOAD-PLAN.md`). Passed on both routers. Offload over a 1500 B WAN needs a host pass for oversize IPv6. Inbound flows stay in software when a decrypted packet could exceed the LAN MTU, counting the 1508 B the WAN MAC admits at any smaller MTU (passed on the board at 1500/1500, 1400/1400 and 1400/1500). In a policy tunnel the peer drops the resulting IPv4 "need to frag", because it is sent outside the tunnel (`XfrmInTmplMismatch`); the same happens with inbound steering off.

### Priority Tier 2 — VPP 26.10, Kernel/Build Hygiene, and Linux 7.4 Userland

5. **VPP AF_XDP Zero-Copy P5–P7 and VPP 26.10 (T-FR-V1–V4, T-OA-E1–E3)**
   - VPP 26.10 builds with DPDK 26.07 (Trixie only, `vpp_2610` workflow option, unpublished). It has not run on a board.
   - Batched RX `xdp_do_flush()` / RCU (P5) in `af_xdp_pool_main.c` and multi-worker / soft-RSS evaluation (P6): measure on a board first (`plans/VPP-AFXDP-ZC-FULLSPEED.md`).
6. **Channel work from N2–N4** (`plans/USERLAND-N1-N3-PREP.md`)
   - Patch `bgpd.frr.j2` auto-route-target for FRR 10.8 (N3).
   - Rebase strongSwan 6.1.0 DMVPN (N2).
   - Verify jool/nat-rtsp/accel-ppp-ng on 7.4 (N4).
   - Hardware drop rules (nft, tc, ethtool) raised one QMan error interrupt per packet, because the record enqueued to FQID 0. `F-368` sends them to one shared parked queue with a 0-byte tail drop. Passed on DUT1 from a cold boot: a `tc` and an `ethtool` rule each dropped 40 of 40 packets with no error interrupt (40 before). Not yet run on `trixie` hardware. Do not flood-test drop rules.
7. **Flow Scaling** (`plans/FDO-FLOW-SCALING-PLAN.md`)
   - S6 byte threshold (`hardware-offload-min-bytes`) is board-proven on both channels. Narrowing `fdo_flow_lifecycle_lock` (S4) is rejected: re-profiled, not worth its risk.
   - S5 last-MAC cache is board-proven on both channels: 20 events with an unchanged MAC cause no flow walk, a changed MAC causes one.

### Priority Tier 3 — Standalone Programs and Beyond-Parity Differentiators

8. **VyView Read-Only Frontier Panels (T-FR-U2/U3)**
   - Wire per-port dataplane, fallback reasons, IPsec/WGFP, QoS drops, and `frontier-telemetry/v1` panels in `/mnt/builds/vyview` per `/mnt/builds/vyview-readonly-contract.md` (and push local `ethtool -S` removal commit).
9. **Tailscale Mode C and Conntrack Bypass (057)**
   - Mode C: co-located local Headscale + client.
   - Gated behind Mode A/B + Phase 4 DUT qualification (`plans/TAILSCALE-HEADSCALE-WGFP-PLAN.md`).
10. **Platform Layering (T-FR-P1 → T-FR-P3)**
    - Extract `boards/ls1046a/board.env` (`specs/frontier-board-layering-plan.md`) with byte-identical LS1046A output to unblock the first candidate port (BPI-R4 MT7988A PPE).
11. **Zero-Microcode Differentiators (T-FR-X1, X2b, X7–X16)**
    - **Best immediate ROI:**
      - T-FR-X1: `fman-emulator` host CI harness (unblocks X8/X14/X16).
      - T-FR-X7: `specs/x7-slow-path-l4cv-hash-spec.md` — propagate FMan L4CV checksum + KeyGen `skb->hash` into `dpaa_eth.c` for all software/VRF/Suricata/CAKE traffic.
    - **Conditional / Wave 3+:**
      - T-FR-X2b Jool HW NAT64 hook (if F-357 probe passes on silicon).
      - X8 soft-parser CoPP.
      - X9 live flow mirror via `REPLICATE_PKT`.
      - X10 Linux 7.4 multi-VRF offload.
      - X11 per-flow `0x05` police/remark.
      - X12 Suricata Track 1/2 prefix-IPS (`plans/FDO-SURICATA-OFFLOAD-PLAN.md`).
      - X13 MOBIKE `xfrm_state_migrate`.
      - X14 inner-header RSS.
      - X15 IEEE 1588 PTP.
      - X16 HW-stamped flow aging.

## Coded Work Awaiting Cold-DUT Proof or Qualification

Some remaining items are implemented but still need the stated build, host, or cold-boot board proof. The first published pair predates the Dec 28–30 changes below; do not treat those changes as qualified from the earlier release gates.

| Category | Outstanding work |
|---|---|
| **Dec 28–29 implementations** | Tailscale backend kernel + `ts_acl` + opt-in WGFP on both channels; F-359 WGFP INPUT address-group block (<2 s); NAT-T with a strongSwan peer (F-343 is board-proven with manual keys). |
| **Dec 30–31 kernel/FDO work** | outbound VTI steering (`fdo.ipsec_vti=1`) with strongSwan SAs; F-361 lab-only HC SYNC failure injection for W4-3 same-boot orphan readmit. |
| **Default-off parity and Wave 3 silicon** | W3-1 (F-354 DSCP→PCP map §3.5); W3-2b (two-tag and 0x88A8 ingress; the routed push is done); W2-3 → W3-4 (`bridge_pppoe_session=1`). |
| **Already-coded Tier 1 probes and ops** | T-FR-X2 (F-357 0x51/0x52 NAT64 1-flow probe via `bin/fdo-natpt-probe.py`); T-FR-X3 (F-351 nft ingress flags offload + shared table); T-FR-X4/X5 live CLI + F-353 `dpaa_counters`; P0-4 9k RX FIFO 80 vs 112 KiB A/B (0179); P0-6 `kunit=true` SA/FQ fault injection; W2-5 A11 fragment battery. |
| **Qualification, defects, and benchmarks** | T9806 DNS RPZ dual-channel qualification (`plans/DNS-FORWARDING-FILTERING-PLAN.md` D0–D4); T-OA-D4 >=60 cold-boot post-F-338 WGFP spread cycles with `sercap.py` (plus Nov 10 2-tunnel bidir single-stream black hole & intermittent GPY115C eth1 BMCR=0x71c0 loopback loss); T-FR-PQ1–PQ4 external PQ interop; #54 ASF-10G-T copper SFP+ & fresh USB-to-eMMC install; TX-5 WGFP delta A/B & TX-8 bidirectional channel switch; parity/soak evidence (W2-1 10k PPPoE, W2-2 B7b, W4-1 24 h soak); and 372 pending rows in `perf/full-retest-manifest.csv` (unblocked after the Dec 25 pppd 2.5.5 rig fix). |

## Recommended Build and Test Sequence

1. **Board tests on images `2026.12.31-0505` (both channels), features on by default or used in normal configurations**
   - Passed on both routers (images `2026.12.31-0238`): XFRM SA ordering, F-343 NAT-T, 094/096 partial-offload bridges and bonds, W3-2a stacked VLANs, F-360 port rules.
   - Passed on `2026.12.31-0505` (both routers): F-359 (accelerated WireGuard peer stops within 0.6 s of an INPUT address-group block and recovers on unblock); Tailscale kernel backend with a bench Headscale: `ts_acl` closed before login, grant revocation under TCP/UDP load (IPv4/IPv6 in software, forwarded IPv4 with WGFP), daemon `SIGKILL` and node deletion on `trixie`.
   - Tailscale still open: SNAT on the enforcing router with fast receive, relay to direct changes with WGFP, failed policy updates, MagicDNS/PeerAPI, MTU steps, Tailscale SaaS, T-OA-D4.
   - Tailscale finding: a peer reachable on several ports can select the management port. `show vpn tailscale offload` then still says `eligible-direct` while every packet is punted to software. Fixed (`cae31709`, `6f6260a2`) and passed on both routers, images `2026.12.31-0636-rolling` and `2026.12.31-0622-trixie`, cold boot: the status names the real outer port, WGFP installs no record for a peer without a usable outer path and withdraws existing ones (4 of 4, punting ended within about 5 s), and grant revocation under WGFP still passes.
   - Passed on both routers (images `2026.12.31-1706-rolling` and `2026.12.31-1730-trixie`, cold boot): software filters on a clsact egress hook are seen for routed and WGFP flows, and offload returns after removal; CEETM DSCP filters stay in hardware; oversize IPv6 in IPsec; `F-363` log limit; the VPP 1766 B MTU commit guard; Tailscale IPv6 with WGFP, including grant revocation.
   - VyOS strongSwan tunnel between the routers: policy mode and forced NAT-T pass on both. VTI failed on `trixie`, because Debian 13 restricts the strongSwan service and the up/down hook crashed; fixed (`vyos-1x-068`, `strongswan.service.d`) and passed on the `1730-trixie` image.
   - By design: WGFP receive stays in software for flows that are source-NATed on egress, which includes Tailscale's default subnet-route NAT.
2. **Default-off silicon gates, one at a time from a cold boot**
   - T-FR-X2/X3.
3. **Off-board code**
   - T-FR-X7 slow-path L4CV + KeyGen `skb->hash`, or the T-FR-X1 `fman-emulator` CI harness.
   - Inbound VTI steering.

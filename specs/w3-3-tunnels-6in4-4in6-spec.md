# W3-3 (`G11` / `#24`): 6in4 (`sit`) & 4in6 (`ip6_tnl`) Tunnel Offload Specification

**Status: encap and decap offload implemented on both channels (`tunnel_offload`, default on) and proven on the silicon of both (cold boot). Both directions of 6in4 and 4in6 run at 9.15 Gbit/s over a 1500 B underlay without CPU load. `F-358` emits the `0x44` insert, `F-366` the `0x19` strip and the parser program, and `kernel/common/patches/fixes/186-nf-flow-offload-tunnel-path.patch` delivers the encap rule. Records need no MURAM; the strip classes take their tables from the PCD arena. UDP encap still needs an underlay that is larger than the LAN MTU.**

## 1. Owned Soft-Parser Arena (`T-M6-SP1` / `T-M6-SP2`)

- **Total budget:** `1984` bytes in FMan parser code RAM (`FMPR_RPIMAC` `0x01AC7844`).
- **Load invariant (`F-266`):** Never write parser code RAM while `PEN=1`; always execute `PEN 1→0` → wait `PSTAT=0` → load → `PEN 0→1`, and write `$nia` (RA bytes 93–95) on punt/redirect.
- **Non-overlapping arena reservations:**
  1. `0x40..0xc7` (`136` bytes): existing `F-266`/`F-334` shared control-punt image (TCP SYN/FIN/RST + IPv4 options + IPv6 Hop-by-Hop).
  2. `0x100..0x27f`: per-port `F-332` RSS punt bytecode (`10` words/port).
  3. The tunnel branch is part of the per-port control-punt program (`F-366`), not a separate slot. It runs in the outer IP header's soft sequence and selects the strip class with a `KG_DIRECT` NIA.

## 2. Encap / Decap & Fail-Closed Limits

- **Encap (`INSERT_L3_HDR` `0x44`):** pre-built outer IPv4 (20 B) or IPv6 (40 B) header template. Microcode 210.10.1 does **not** dynamically copy outer DF from inner packets; flows requiring dynamic outer DF, IPv4 options, IPv6 extension headers, or nested tunnels (`tunnel-in-tunnel`) MUST fall back to software (`unsupported_feature`).
- **Decap (`REMOVE_FIRST_IP_HDR` `0x19`):** strips the outer IP header, followed by the inner TTL/hop-limit decrement (`0x21`/`0x29`), an optional single VLAN push and `INSERT_L2_HDR` (`0x41`). The parser program punts what Linux must see: outer CE, outer IPv4 fragments and options, outer IPv6 extension headers, outer TTL 1, inner TTL or hop limit 1, inner options and inner TCP SYN/FIN/RST.
- **Revocation:** tunnel endpoint route/neighbour change or `sit`/`ip6tnl` netdev down flushes all records referencing that tunnel netdev.

## 3. Classifier in `fdo.ko`

- **Switch:** module parameter `tunnel_offload` (bool, default `1`, `0644`). With it off, `fdo_flow_offload_replace()` never calls into `fdo_tunnel.c`, so behaviour is unchanged.
- **Gate:** with the switch on, `fdo_tnl_replace_gate()` runs after `fdo_parse_action()` and after the conntrack-zone hold. A flow whose `META` ingress is a `sit` netdev (`ARPHRD_SIT`, kind `sit`) or an `ip6tnl` netdev (`ARPHRD_TUNNEL6`, kind `ip6tnl`, proto `0` or `IPPROTO_IPIP`), whose egress is one, or that carries a `FLOW_ACTION_TUNNEL_ENCAP` entry, gets exactly one verdict, counted in the read-only `tunnel_stats` parameter. The gate returns `1` for an approved encap, `2` for an approved decap (both counted `ok`), `0` for a non-tunnel flow, and `-EOPNOTSUPP` (`unsupported_action` fallback) otherwise. Verdicts beyond the template rules: `no_path` (tunnel netdev handed over without the D1 encap entry: the kernel hook refused the header or the underlay, or the outer next hop is not resolved yet), `transit` (outer protocol 41/4 flow of a tunnel the router only forwards), `path_mismatch` (encap entry disagrees with the tunnel netdev, or the redirect is not a plain Ethernet FMan port, or the route to the remote endpoint leaves elsewhere or the cached neighbour differs from the rule's MAC), `combo` (NAT, IPsec or PPPoE on the same flow; encap accepts a VLAN pop, decap a single VLAN push), `mtu` (A.5) and `no_emitter` (the kernel's `fman_pcd` lacks `F-358`).
- **D1 driver contract:** the encap rule must carry exactly one `FLOW_ACTION_TUNNEL_ENCAP` whose `ip_tunnel_info` is a TX key with no tunnel id, ports, options, nexthop object or FOU/GUE encapsulation (`fdo_tnl_info_params()`), a `REDIRECT` to the lower Ethernet port and Ethernet mangles that write both underlay MACs completely (`fdo_tnl_eth_mangle()`/`fdo_tnl_eth_ok()`, decoded in the raw-memory layout of `flow_offload_eth_src/dst()`). The tuple cookie's NEIGH `ifidx` names the tunnel netdev, whose parameters must match the encap key (`fdo_tnl_params_match()`; ECN bits ignored).
- **Underlay next hop:** an approved flow skips the inner next-hop lookup and resolves the outer next hop through the normal neighbour path (as an outbound IPsec flow does), so `follows_neigh` republishes on a MAC change. REPLACE falls back with `-EAGAIN` when the resolved port or MACs differ from the rule's REDIRECT and mangles.
- **Decap gate:** the tunnel netdev names the ingress in `META`, and no block is bound to it, so `fdo_tnl_block_installs()` lets the FMan port below it install. The rule needs both strip classes on that port, `ttl_punt`, no inbound IPsec policy and no default block. The record goes into the strip class table, and `fdo_hw` closes the classes to new records while the parser program changes.
- **MTU rule, encap:** an inner packet of any size can reach the record (`max(port MTU, 1500) + 8`, `fdo_tnl_rx_max_ip()`). If that size plus the outer header fits the underlay (`fdo_tnl_mtu_ok()`), every protocol is offloaded and the record has no size check. Otherwise only TCP is offloaded, with the `0x05` check at the tunnel size, and only if the segment size the receiver advertised also fits (A.5). UDP stays in software.
- **MTU rule, decap:** the strip record has no size check, so the largest packet the port admits, less the outer header, must fit the egress route (`fdo_tnl_flow_mtu_ok()`).
- **Segment size (`fdo_mss.c`):** a `POST_ROUTING` hook behind every MSS clamp stores the MSS option of each SYN in the conntrack (`td_mss`, kernel patch `190`, in existing padding). `MSS + 20 + IP header` bounds every packet of the opposite direction. A connection whose SYN was not seen has no bound.
- **Revocation:** `tnl_ifindex` joins the device-change hit set (`NETDEV_DOWN`, `NETDEV_UNREGISTER`, `NETDEV_CHANGE` and `NETDEV_CHANGEMTU` on a `sit`/`ip6tnl` netdev queue it; lower-port changes use the existing paths), the remote endpoint joins the FIB-change match, and underlay neighbour changes follow the existing `nh_ifindex`/`nh_ip` path.
- **Static-template rules (`fdo_tnl_check()`):** refuse a wildcard endpoint (including ISATAP), FOU/GUE or `collect_md` encapsulation, a non-Ethernet underlay or tunnel-to-tunnel flow, an inherited TTL/hop limit (`0`), an inherited TOS/traffic class, dynamic DF (`sit` with DF and MTU below `1280`), an inherited flow label, the `ip6tnl` encapsulation-limit option (any tunnel without `IP6_TNL_F_IGN_ENCAP_LIMIT`; VyOS defaults `encaplimit` to `4`, so `encaplimit none` is required), and decap DSCP copy (`RCV_DSCP_COPY`). The inner family must match the mode: IPv6 for 6in4, IPv4 for 4in6.
- **W2-6 holds:** the tunnel netdev and its underlay must pass `fdo_flow_ingress_eligible_rcu()` (no VRF, macvlan, `rx_handler` or foreign namespace). Decap requires no `XFRM_POLICY_IN` policy and no default block in the inbound direction. Encap applies the same rule to `XFRM_POLICY_OUT`, so traffic that IPsec protects outside the tunnel cannot leave in cleartext. The non-default conntrack zone hold runs before the gate.
- **Template (`fdo_tnl_build_outer()`):** a 20 B IPv4 or 40 B IPv6 outer header, matching the vendor `tnl_build_header()`. IPv4 total length, identification and checksum, and IPv6 payload length, are `0` so the microcode can fill them per packet. ECN is Not-ECT, and DF is never set (D5). An inherited TOS stays refused until B3 shows what inherit TC copies.
- **ECN deviation:** Linux copies inner ECT into the outer header per packet. A fixed template cannot, so an offloaded flow runs in RFC 6040 compatibility mode (outer Not-ECT, D3).
- **Emitter (`F-358`):** `struct fman_pcd_fe_flow_action` gains `tnl_type` (1 = 4o6, 2 = 6o4), `tnl_hdr_len` and `tnl_hdr[40]`, advertised by `FMAN_PCD_FE_TNL_INSERT`. `fe_flow_add` emits `0x44` (`calc_cksum` for 6o4, identification start 1, statistics pointer 0) after NAT and before `0x41`, switches the `0x41` EtherType to the outer family and sets the enqueue `hdr_xpnd_sz` to the header length. It requires an L2 rewrite and refuses with `-EOPNOTSUPP` an egress MTU without fragment-disable, policer, DSCP map, VLAN push, PPPoE, bridge, OH fragmentation, or NAT-T on the same record, and with `-E2BIG` a record over the 256 B budget. A record with `tnl_type` 0 is byte-identical to before.
- **Kernel side of D1 (`fixes/186`):** `sit` and `ip6_tnl` report a `DEV_PATH_TUNNEL` hop from `ndo_fill_forward_path` only to a caller that sets `ctx->tunnel`; for any other caller the path ends at the tunnel netdev, so the software flow is unchanged. `nf_flow_offload_rule_alloc()` asks for the hop for every rule it builds and keeps nothing in the flow. The hook refuses a header that differs per packet, a `fwmark`, FOU/GUE, an IPsec-protected or IPv6-gateway outer route, and the builder refuses any underlay that is not a plain Ethernet port. The rule then keeps its previous form and the flow stays in software.
- **Checks:** `tests/flowtable-tunnel-e2e/run.sh` (qemu guest, both kernels: software flow, `TUNNEL_ENCAP` key, underlay port and MACs, next-hop change, refusals, reference and leak checks), KUnit `fdo_tunnel_suite` (`tests/fdo_test_tunnel.c`: templates, refusals, mangle decode, `ip_tunnel_info` lowering, MTU table), host `tests/test_w3_3_tunnels.py` (which locks the C golden templates and MTU table to the host model) and `tests/test_f358_tunnel_insert.py` (applies `F-358` to the assembled `fman_pcd`).

## Addendum: resolved design

This addendum answers four design questions: flowtable delivery, the `0x44`/`0x19` record emitter, soft-parser ownership, and ECN/MTU/revocation.

### A.1 Delivery of the tunnel to the flow-offload path

What the kernels deliver without `fixes/186`:

- 6.18 (`rolling`): neither `sit` nor `ip6_tnl` implements `ndo_fill_forward_path`. `nft_dev_fill_forward_path()` sends a non-Ethernet `dst->dev` to `out:` with a zero MAC (`net/netfilter/nf_flow_table_path.c:56-59`), and in 6.18 a failed walk is ignored (`nft_dev_forward_path()`, lines 194-206). So a flow routed into a tunnel is still added, with `xmit_type` NEIGH and the tunnel netdev as egress. The `FLOW_CLS_REPLACE` reaches `fdo.ko` with the tunnel netdev in the redirect action and, for the decap direction, as the `FLOW_DISSECTOR_KEY_META` ingress. That differs from what the prototype's section 4 item 3 says.
- 7.4 (`trixie`): `ip6_tnl_fill_forward_path()` handles only IPv6 inside IPv6 and returns `-EOPNOTSUPP` for an IPv4 inner (`net/ipv6/ip6_tunnel.c:1839-1862`). In 7.4 a failed walk aborts `nft_flow_route()` with `-ENOENT` (`nf_flow_table_path.c:225-239`, `:313-327`), so a 4in6 flow is not added at all, even to the software flowtable. A `sit` flow walks to a single `DEV_PATH_ETHERNET` entry for the `sit` device (`net/core/dev.c` `dev_fill_forward_path()`), and `tun_num` stays 0. `nf_flow_offload_unsupported()` refuses only `tun_num != 0` (`nf_flow_table_offload.c:1190-1196`), which is why the hardware refusal the prototype describes never triggers for 6in4 or 4in6.
- `fdo.ko` binds through `flow_indr_dev` for every netdev, then decides inside REPLACE. A device with no BMI port returns `-ENODEV`, and the flow stays software-only (`kernel/fdo/oot-modules/fdo/fdo_flow_offload.c:8686-8760`). That is the correct fail-closed default, and tunnel offload must remain an explicit opt-in on top of it.

The kernel must therefore describe the tunnel to the driver. Two shapes are possible:

1. **Kernel path hop (recommended).** A local kernel patch gives `sit` and `ip6_tnl` (ipip6) an `ndo_fill_forward_path` that pushes a `DEV_PATH_TUNNEL` hop. The hop records the outer family, protocol (41 or 4), TTL, TOS, flags (inherit TOS, DF, encap limit, DSCP copy, flow-label hash), the source and destination addresses, the next hop, the lower ifindex and the next-hop MAC. The walk then continues on the underlay device, and an unresolved underlay neighbour returns `-EAGAIN` so the flow is retried rather than offloaded with a zero MAC.
   - The vendor carries exactly this as `struct nf_flow_tunnel` (`we-are-mono/ASK:patches/kernel/6.18/143-ask-flowtable-tunnel-path.patch`, lines 77-120 and 195-236).
   - That patch rides on the vendor's `FLOW_CLS_HAS_NF_CONTEXT` ABI (`nf_dst`, `nf_session`), and our tree does not carry it: neither `include/net/flow_offload.h` in the assembled tree nor `fdo.ko` uses those fields. Port only the data model, `DEV_PATH_TUNNEL` and the tunnel record kept in `flow_offload_tuple` and `nf_flow_route`.
   - Hand the record to the driver through the hardware rule, not through the software tuple. `nf_flow_rule_route_ipv4/ipv6` appends a `FLOW_ACTION_TUNNEL_ENCAP` or `FLOW_ACTION_TUNNEL_DECAP` entry (already defined; `nf_flow_table_offload.c:664-731` uses them today for lwtunnel). The entry carries an `ip_tunnel_info` built from the record. In the encap direction the rule also points `REDIRECT` and the Ethernet mangles at the lower device and the underlay next hop. In the decap direction nothing is added: the rule names the tunnel netdev as `META` ingress, and the driver finds the port below it with a route lookup for the remote endpoint.
   - As implemented, the record is resolved again for every hardware rule and is not kept in `flow_offload_tuple` or `nf_flow_route`. A record stored with the flow would keep the old next-hop MAC after an underlay change, REPLACE would refuse it with `-EAGAIN` on every refresh, and the flow could not re-offload (B5). `FLOW_ACTION_TUNNEL_DECAP` is not emitted.
   - The software tuple keeps the tunnel netdev as its NEIGH egress, so the software fast path still encapsulates through `sit` or `ip6_tnl`. On 7.4 the same patch also makes `ip6_tnl` accept an IPv4 inner, which removes the `-ENOENT` above.
2. **Driver-side resolve.** `fdo.ko` maps the tunnel netdev to the underlay itself: it reads the parms, does a FIB lookup on the remote endpoint, and looks up the neighbour. No kernel patch is needed. The cost is that the driver's lookup can disagree with the kernel's own transmit path, for example on policy routing, VRF or `fwmark`, and nothing then tells the driver it was wrong. The vendor rejected this approach for that reason (patch 143 commit message, lines 8-60).

The key format needs no new scheme. Production uses one match-all scheme with the 46-byte dual-lane generic key: a family byte (L3 byte 0 masked `0xF0`), the validated IPv4 src/dst lane (`0x0b`), the validated IPv6 src/dst lanes (`0x1b`), the protocol byte, and the L4 ports (qdrant 2026-08-21 and 2026-09-06; `F-224`/`F-243`). The hard parser follows protocol 41 into the IPv6 HXS and protocol 4 into the IPv4 HXS when the outer header is the first IP header (RM §5.9.4.7.7, Tables 5-344/5-346). So for a 6in4 frame, as measured on the board:

- The family byte is `0x40` and the IPv4 lane holds the outer addresses.
- The IPv6 lanes are zero: codes `0x0b` and `0x1b` select the first IP header only.
- The protocol byte and the ports come from the inner L4 header.

4in6 is the mirror image, with family `0x60`, the outer addresses in the IPv6 lanes and a zero IPv4 lane. The routed key therefore cannot carry a decap record: two inner host pairs with the same protocol and ports in one tunnel have the same key, and the second would be sent to the first one's next hop.

Decap needs its own per-port FE class, one per mode, because both modes together exceed the 56-byte key limit. Codes `0x0c` (IPv4) and `0x1c` (IPv6) select the second IP header. The measured 45-byte keys, which the production key extends, are:

| Mode | Generic extract commands | Key |
| --- | --- | --- |
| 6in4 | `0x87FF0B0C 0x8FFF1C08 0x8FFF1C18 0x80FF7200 0x83FF7E00` | outer IPv4 pair, inner IPv6 source, inner IPv6 destination, inner protocol, inner ports |
| 4in6 | `0x8FFF1B08 0x8FFF1B18 0x87FF0C0C 0x80FF7200 0x83FF7E00` | outer IPv6 source, outer IPv6 destination, inner IPv4 pair, inner protocol, inner ports |

This has the same fields as the vendor tunnel key (outer protocol and addresses plus the inner tuple; `cdx/cdx_pcd.c:206-226`, `cdx/cdx_ehash.c:1437-1460`), which also uses a separate scheme. The production key is 50 bytes: two more extracts add the outer VLAN TCI (`0x81FF0500`) and the PPPoE session ID (`0x81FF0802`), so the same tunnel addresses on two VLANs or sessions cannot share a record. The decap record goes in the class table of the underlay ingress port.

One consequence follows:

- A transit IPv4 protocol-41 flow (a tunnel that only passes through the router) is keyed in hardware by its outer addresses with the inner protocol and ports, so an IPv4 record built with protocol 41 and zero ports never hits. That is harmless: the record misses, the frame goes to the host, and nothing is misdelivered. On a port with strip classes the driver refuses forwarded protocol 41, so a 6in4 tunnel that only passes through stays in software while `tunnel_offload` is on. Forwarded GRE, IPIP and ESP are not affected.

```mermaid
sequenceDiagram
    participant CT as nft flowtable
    participant TN as sit / ip6_tnl ndo_fill_forward_path
    participant RT as nf_flow_rule_route
    participant FDO as fdo.ko REPLACE
    participant HW as fman_pcd ehash
    CT->>TN: walk from the tunnel netdev
    TN-->>CT: DEV_PATH_TUNNEL record, continue on the underlay (-EAGAIN if no neighbour)
    CT->>RT: software tuple keeps the tunnel netdev as NEIGH egress
    RT->>FDO: META ingress, TUNNEL_ENCAP/DECAP(ip_tunnel_info), REDIRECT lower dev, eth mangles
    FDO->>FDO: gate on tunnel_offload, refuse list (A.4), MTU rule (A.5)
    FDO->>HW: encap 50 B routed key in the LAN port table, decap 49 B strip key in the underlay port's class
```

### A.2 Header emitter for `0x44` and `0x19`

`0x44` (`INSERT_L3_HDR`) and `0x19` (`REMOVE_FIRST_IP_HDR`) are FE-VM ehash data opcodes. They sit in the per-flow record's opcode bytes, like `0x05` and `0x41`, and they are not HMCD controller commands (qdrant 2026-08-29; SDK `fm_ehash.h:158` and `:171`). Their parameters live inline in the DDR record's parameter area. No separate MURAM template exists.

`0x44` parameter (`en_ehash_insert_l3_hdr`, SDK `fm_ehash.h:452-473`), big-endian:

| Word | Bits | Field |
| --- | --- | --- |
| 0 | 28 | `calc_cksum`: compute the outer IPv4 header checksum |
| 0 | 27 | inherit TC: copy the inner TOS/traffic class into the outer header |
| 0 | 26 | DF (ignored by 210.10.1, see A.5) |
| 0 | 25..24 | type: 0 custom, 1 = 4o6, 2 = 6o4 |
| 0 | 23..16 | header length (20 or 40) |
| 0 | 15..0 | IPv4 identification start value (vendor uses 1) |
| 1 | 31..24 | route-destination offset |
| 1 | 23..0 | statistics pointer, a MURAM offset; 0 = none |
| 2.. | | outer header bytes, padded to 4 B |

`0x19` parameter: one word. Bits 31..24 hold flags (bit 24 copies the outer DSCP to the inner header), and bits 23..0 hold the statistics MURAM offset, where 0 means none.

The microcode updates the length fields and the IC `0xd4` delta on insert (qdrant 2026-09-09). The vendor encoders are `create_tunnel_insert_hm`/`create_tunnel_remove_hm` (`cdx/cdx_ehash.c:2862-2944`), and the template layout matches the prototype's `fdo_tnl_build_outer()`: length, ID and checksum zero, ECN Not-ECT.

The vendor chain order is fixed (`cdx/cdx_ehash.c:1160-1215`), and the enqueue FE's header-expansion size is the tunnel header length (`:3193`):

```mermaid
flowchart LR
    subgraph Decap["Decap record (underlay port table)"]
        D1[strip Eth/VLAN/PPPoE] --> D2["0x19 REMOVE_FIRST_IP_HDR"] --> D3["0x21 / 0x29 inner TTL or hop limit"] --> D4["0x41 INSERT_L2_HDR"] --> D5[ENQ]
    end
    subgraph Encap["Encap record (LAN port table)"]
        E1[strip Eth/VLAN] --> E2["0x21 / 0x29 or NAT"] --> E3["0x44 INSERT_L3_HDR"] --> E4["0x41 INSERT_L2_HDR (underlay MAC)"] --> E5["ENQ, hdr_xpnd = 20 or 40"]
    end
```

Record budget: records are 320 B with the key at offset 8. The opcodes sit at `8 + ALIGN(key, 4)` and the parameters 16 bytes after that. The 6-bit ×4 `PARAM_OFFSET` caps the parameter area at 252 B, and the build budget is 256 B (`fman_pcd.c:2430-2433`, `:3241`, `:3318-3324`). The FE record key for the dual-lane scheme is `FDO_FE_KEY_SIZE_DUAL` = 50 B, so the parameters start at offset 76, and a 4in6 `0x44` parameter is 48 B (8 + 40). That fits next to `0x05`, `0x21`/`0x29` and the `0x41` L2 header. The emitter must extend the existing `BUILD_BUG_ON`/runtime budget check, not bypass it.

The statistics pointer stays 0. That makes the emitter DDR-only: no MURAM is allocated or written for tunnel records. Per-flow counters keep coming from the record's existing stats flag.

### A.3 Soft-parser ownership

The hard parser walks into the inner header by itself (A.1). The program is needed to select the strip class and to punt.

`fman_pcd` owns it as part of the per-port control-punt program (`F-266`, `F-364`, `F-365`, `F-366`). `FMAN_PCD_PUNT_DECAP` adds the tunnel branch. In the outer IP header's soft sequence the program punts an outer CE or an outer fragment, and for protocol 41 or next header 4 it writes the `KG_DIRECT` scheme of the strip class to `$nia`. That choice survives the inner headers, and a later punt (inner TTL, options, TCP control) overrides it.

Order matters. Both strip classes are attached before the program refers to them, and the program stops referring to them before they are detached. A port carries at most three classes, and the strip classes share it only with the IPsec ESP class.

### A.4 ECN

- **Encap.** With inherit TC clear, the outer header carries the template's fixed DSCP and Not-ECT. That is RFC 6040 compatibility mode, which is legal, but it differs from Linux: `ip_tunnel` copies the inner ECN in normal mode, so ECN marks on the underlay are lost. With inherit TC set, the outer TOS/TC is the inner byte, DSCP and ECN together. That equals Linux for a `tos inherit` tunnel, so inherit TC becomes the supported mode for such tunnels instead of a refusal. What bit 27 copies is board proof B3. A fixed-TOS tunnel is offloaded in compatibility mode (D3).
- **Decap.** `0x19` can copy DSCP but has no ECN logic. RFC 6040 §4.2 requires an outer CE to set CE on an ECT inner packet and to drop a Not-ECT inner packet. The parser program punts every outer CE frame, and Linux applies the rule.

### A.5 MTU and PMTU

210.10.1 fills the IPv4 fragment field itself and ignores the template DF, so the outer IPv4 header never carries DF (`cdx/cdx_flowtable_hw.c:450-474`). The `0x05` check with fragment-disable counts the outer header. What it does with a larger packet was measured on `rolling`:

| Inner packet above the tunnel MTU | Result |
| --- | --- |
| IPv4, DF set (4in6) | punted; Linux sends ICMP with the tunnel MTU |
| IPv4, DF clear (4in6) | sent as an oversize outer frame, lost on a 1500 B link, no ICMP |
| IPv6 (6in4) | the same: sent oversize, no Packet Too Big |

The check alone is therefore not enough, and the microcode has no host pass for IPv6 (`F-262`). The vendor accepts the loss and asks for a clamped MSS. FDO admits a TCP flow only when the MSS that its receiver advertised, as seen behind any clamp, keeps every segment within the tunnel MTU. Otherwise the flow stays in software and path MTU discovery works. So:

- an endpoint behind the tunnel that advertises a fitting MSS needs no configuration;
- for hosts on a 1500 B LAN at both ends, clamp the MSS on the tunnel interface to get hardware offload;
- UDP over a 1500 B underlay stays in software, because nothing bounds its size.

The same bound admits IPv6 inside IPsec, and IPsec over IPv6, on a 1500 B WAN.

The tunnel netdev MTU, the underlay MTU and the ingress MTU are captured at REPLACE. `NETDEV_CHANGEMTU` on any of them revokes the flow (A.6).

### A.6 Revocation

A tunnel record depends on the tunnel netdev, the lower device, the underlay route and the underlay neighbour. Each of these events flushes every record whose captured tunnel or lower ifindex matches, through the existing retirement path:

- `NETDEV_DOWN`, `NETDEV_UNREGISTER`, `NETDEV_CHANGE` (parameter changes through `ip_tunnel_update()` raise `netdev_state_change()`) or `NETDEV_CHANGEMTU` on the tunnel or lower device;
- a FIB event for the remote endpoint (`fdo_fib_event()`, `fdo_flow_offload.c:5271`);
- `NETEVENT_NEIGH_UPDATE` for the underlay next hop (`fdo_neigh.c`).

The flowtable re-offers the flow on its next refresh, and the kernel path hop (A.1) then sees the new underlay, or returns `-EAGAIN` while the neighbour is unresolved. With shape 2 the driver must also re-run its own lookup on every such event. That is a further reason to prefer shape 1.

The prototype refusal list stays: wildcard/ISATAP/6rd, FOU/`collect_md`, nesting, inherited flow label, encap limit, dynamic DF, multicast, and TTL 0 (inherit). The vendor's `ft_tunnel_hop()` refuses the same set (`cdx/ask_flowtable_core.c:1583-1680`).

### Decisions (approved)

D1-D4 are approved with the recommended options below; D5 follows from the microcode.


- **D1. Delivery shape.** Recommendation: shape 1, a local kernel patch for both channels that adds the `DEV_PATH_TUNNEL` hop and passes the tunnel to the driver as `FLOW_ACTION_TUNNEL_ENCAP`/`DECAP` plus the lower-device redirect. This is the vendor data model without the vendor `FLOW_CLS_HAS_NF_CONTEXT` ABI. On 7.4 the patch also lets `ip6_tnl` accept an IPv4 inner. It is a kernel patch, so it needs approval.
- **D2. Tunnel soft-parser code and decap.** Done: the tunnel branch is part of the `F-266` program, which is proven on silicon.
- **D3. ECN on fixed-TOS encap.** RFC 6040 compatibility mode (outer Not-ECT) is used, a documented deviation from Linux, and use inherit TC for `tos inherit` tunnels once B3 passes.
- **D4. MURAM.** Recommendation: statistics pointer 0 in both `0x44` and `0x19`. A per-tunnel MURAM counter is a MURAM write and needs separate approval.
- **D5. Outer DF.** It is never set, which is not configurable on 210.10.1. A tunnel with `pmtudisc` (the Linux default) is offloaded only under the A.5 MTU rules. The deviation is that the far side sees DF clear.

### Board proof required

All runs use a cold boot, eth3 only, and a few pings or a short flow, never a flood.

- **B1. Key.** Send one 6in4 frame and one 4in6 frame to an armed port, capture the key with `hash_probe`, and compare it with the crc64 of the predicted 46 B key: outer lane, inner lane, inner protocol, inner ports.
- **B2. Encap record.** One 6in4 and one 4in6 flow get a hardware hit. Check the wire bytes against `fdo_tnl_build_outer()` (length, ID, checksum) and confirm that MURAM used is unchanged.
- **B3. Inherit TC.** With bit 27 set, show which bits the outer header receives from inner TOS values `0x00`, `0xb8`, `0x01` and `0x03`.
- **B4. Oversize.** A 6in4 frame over the underlay MTU reaches the host, which sends a PTB. For 4in6, the refusal is logged when the MTU invariant fails.
- **B5. Revocation.** Take the tunnel down, change the remote endpoint, flap the underlay neighbour, and change the MTU. Each one must remove the records, and the flow must re-offload after the change.
- **B6. 7.4 software path.** A 4in6 flow is added to the software flowtable. This passes in the qemu guest and still needs a board run.

### Board results

Images 2026.12.31-0238 on 6.18.70 and 7.4.0, cold boot, same result on both.

- **B1: the predicted key was wrong.** Image 2027.01.01-0948 on 6.18.68, cold boot, one drop record at a time. The routed key of a tunnel frame holds the outer addresses, a zero inner lane, and the inner protocol and ports (TCP and UDP, both modes). Encap hits do not test this, because an encap flow arrives with one IP header. With a temporary class and the extract commands in A.1, a record matched its own inner flow 5/5 and a second inner source with the same ports 0/5, in both modes. A scheme chosen in the outer IP header's soft sequence (`095F 03ss 0048 0001 1BFE 0000`) stays selected while the hard parser walks the inner headers, for inner TCP and UDP, so the tunnel branch of the punt program can select the class.
- **B2: pass.** Both families get a hardware hit, the outer lengths and the IPv4 checksum are correct, and MURAM used is unchanged.
- **B3:** not run. Nothing in the driver sets bit 27.
- **B4: pass with the rules in section 3 and A.5.** A guard on the port MTU alone let inner packets above the tunnel limit leave as oversize frames. Image 2027.01.01-1106 with the current module (6.18.68, cold boot), 1500 B underlay: with a fitting or clamped MSS 9.15 Gbit/s in hardware, with a 1440 B MSS and no clamp 1.36 Gbit/s in software with working path MTU discovery. With an underlay MTU of 1600 and tunnel MTU 1508 all protocols are offloaded (6.18.70 and 7.4.0).
- **B5: pass.** Each change removed or republished the record within about 0.3 s, and the flow offloaded again afterwards.
- **B6: pass.**
- **B7, decap: pass** (`rolling`, 6.18.68, cold boot). 6in4 and 4in6 carry TCP at 9.15 Gbit/s in each direction and UDP at 2 Gbit/s without loss, with a few packets per test on the CPU; software decap reached 0.87 Gbit/s. The same rate with a tagged LAN (pop before the insert, push after the strip). In both modes, 20 crafted frames of each kind: inner TTL 1, inner options or hop-by-hop, outer options, outer CE, outer TTL 1 and an unknown outer source go to the CPU 20/20, outer fragments 40/40; inner TTL 2 and a changed outer DSCP stay in hardware. Linux then sends the ICMP error, applies the ECN rule or reassembles. Frames with a wrong IPv4 header checksum are dropped by the parser.
- **B8, revocation: pass.** Clearing `tunnel_offload` and adding an inbound IPsec policy each move a running stream to software, and undoing them moves it back. Forwarded GRE, IPIP and ESP keep their hardware path on ports with strip classes.

### Evidence

- qdrant 2026-08-29: `0x44` and `0x19` are FE-VM ehash data opcodes, not HMCD.
- qdrant 2026-09-09: FE-VM INSERT updates the lengths and the IC `0xd4` delta.
- qdrant 2026-08-21 (`F-224`) and 2026-09-06 (`F-243`): the 46 B dual-lane GEC key; family bytes `0x40`/`0x60` measured on silicon; a lane absent from the frame is zero-filled.
- qdrant 2026-10-09 (`F-262`): IPv4 oversize host-pass works, and the IPv6 fragmenter drops silently.
- qdrant 2026-10-15 and 2026-10-20 (`F-266`/`F-334`): the PEN load sequence and the requirement to write `$nia`. qdrant 2026-08-20: a live parser stop wedged RX.
- LS1046A DPAA RM §5.9.4.7.7 and Tables 5-344/5-346: protocol 41 goes to the IPv6 HXS and protocol 4 to the IPv4 HXS when the outer header is the first IP header, with two IP layers supported.
- `arch/fman-microcode-210-programming-reference.md` §7 (FE types) and §10.2 (record); `specs/fman-keygen-flow-key-spec.md` §4.1 (outer and inner KG fields).
- SDK `fm_ehash.h:151-171`, `:446-480`. ASK `cdx/cdx_ehash.c:1160-1215`, `:1437-1460`, `:2862-2944`, `:3193`; `cdx/cdx_pcd.c:206-226`; `cdx/cdx_flowtable_hw.c:329`, `:450-474`; `cdx/ask_flowtable_core.c:1583-1680`; `config/pcd/cdx_sp.xml:79-150`; `patches/kernel/6.18/143-ask-flowtable-tunnel-path.patch`.
- Assembled 6.18: `net/netfilter/nf_flow_table_path.c:45-70`, `:194-230`; `nf_flow_table_offload.c:664-731`; `drivers/net/ethernet/freescale/fman/fman_pcd.c:2430-2450`, `:3225-3345`.
- 7.4: `net/ipv6/ip6_tunnel.c:1839-1882`; `net/netfilter/nf_flow_table_path.c:225-327`; `nf_flow_table_offload.c:1190-1196`; `net/core/dev.c` `dev_fill_forward_path()`.
- `fdo.ko`: `fdo_flow_offload.c:5271` (FIB events), `:8686-8760` (indirect bind, `-ENODEV` fallback).

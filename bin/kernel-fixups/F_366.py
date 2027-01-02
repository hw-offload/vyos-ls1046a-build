"""F-366: strip 6in4 and 4in6 in hardware, and check the size of inserts (W3-3).

Record (fman_pcd_ehash_add_key):
  - tnl_decap (1 = 4o6, 2 = 6o4) emits REMOVE_FIRST_IP_HDR (0x19, one zero word:
    no DSCP copy, no statistics record) behind the 04/11/12 L2 prefix and before
    TTL, which then acts on the carried header (vendor create_tunnel_remove_hm()).
  - an insert (tnl_type) may carry an MTU check. The ENQ MTU then counts the
    outer header, and FRAG_DISABLE keeps the microcode from fragmenting.
  - both may run over a VLAN tag or a PPPoE session, or both. An insert puts them
    behind the outer header (44, 43, 42) and a strip takes them off before it
    (12, 14, 19), the vendor's fill_actions() order.
  - tnl_inherit_tc (4in6) copies the carried DSCP outward (0x44 word bit 27).

Parser: FMAN_PCD_PUNT_DECAP makes the port's IPv4 program (F-364) punt protocol
41, and its IPv6 program punt next header 4, when the outer ECN field is CE: RFC
6040 4.2 marks or drops the carried packet, which 0x19 cannot. Protocol 41 is
also punted when the outer packet is a fragment: the first one carries the inner
ports and would be stripped short. The bit also takes
protocol 41 out of FMAN_PCD_PUNT_TRANSIT, because the strip's key needs the
parser to reach the inner header. Next header 60 is steered like 4: ip6_tnl puts
its encapsulation limit there. The class key tells a fragment behind it apart.

Key: the routed key of a tunnel frame holds the outer addresses but not the
inner ones, so two inner hosts could share a record. Strip records live in a
class of their own (class cfg tnl_decap, one per mode) whose key has both. Such
a class has no HXS hook: the punt program above selects its scheme through $nia
behind the checks. Without the class the program ignores FMAN_PCD_PUNT_DECAP,
and the class cannot be detached while a program selects it. The parser runs the
same program for a second IP header, so it first checks that this is the
outermost one: 0x19 removes that, whatever selected the class.

With the new fields and the new bit zero, records and programs are unchanged.
Must run after F-358 and F-365. Idempotent; count-gated anchors.
"""

import sys
from pathlib import Path

MARK = "F-366"
FILE = Path("drivers/net/ethernet/freescale/fman/fman_pcd.c")
HDR = Path("include/linux/fsl/fman_pcd.h")

HDR_EDITS = (
    ("#define FMAN_PCD_PUNT_ALL\t(FMAN_PCD_PUNT_TCP_CTL | FMAN_PCD_PUNT_TTL | \\\n"
     "\t\t\t\t FMAN_PCD_PUNT_TRANSIT | FMAN_PCD_PUNT_TRANSIT_ESP)\n",
     "/* F-366: the port strips 6in4/4in6. Punt an outer CE mark; protocol 41 is\n"
     " * then no longer ended by _TRANSIT. Needs _PUNT_TTL. */\n"
     "#define FMAN_PCD_PUNT_DECAP\t0x10\n"
     "#define FMAN_PCD_PUNT_ALL\t(FMAN_PCD_PUNT_TCP_CTL | FMAN_PCD_PUNT_TTL | \\\n"
     "\t\t\t\t FMAN_PCD_PUNT_TRANSIT | FMAN_PCD_PUNT_TRANSIT_ESP | \\\n"
     "\t\t\t\t FMAN_PCD_PUNT_DECAP)\n"),
    ("\tu8   tnl_type;\n",
     "\tu8   tnl_type;\n"
     "\tu8   tnl_decap;\t/* F-366: REMOVE_FIRST_IP_HDR (0x19), 1 = 4o6, 2 = 6o4 */\n"
     "\tbool tnl_inherit_tc;\t/* F-366: 4o6 insert copies the carried DSCP */\n"),
    ("\tu8  tnl_type;\t\t/* F-358 (W3-3): 1 = 4o6, 2 = 6o4 */\n",
     "\tu8  tnl_type;\t\t/* F-358 (W3-3): 1 = 4o6, 2 = 6o4 */\n"
     "\tu8  tnl_decap;\t\t/* F-366: strip, 1 = 4o6, 2 = 6o4 */\n"
     "\tbool tnl_inherit_tc;\t/* F-366 */\n"),
    ("#define FMAN_PCD_FE_TNL_INSERT\t1\n",
     "#define FMAN_PCD_FE_TNL_INSERT\t1\n"
     "/* F-366: ... and REMOVE_FIRST_IP_HDR (0x19), and an MTU check on inserts. */\n"
     "#define FMAN_PCD_FE_TNL_REMOVE\t1\n"
     "/* F-366: both also over a VLAN tag and a PPPoE session. */\n"
     "#define FMAN_PCD_FE_TNL_L2\t1\n"),
    ("\tu8   hxs_slot;\t\t\t/* parser HXS slot",
     "\t/* F-366: 1 = 4o6, 2 = 6o4 strip class. Selected by the punt program, so\n"
     "\t * hxs_slot must be FMAN_PCD_FE_CLASS_NO_HXS and there is no code. */\n"
     "\tu8   tnl_decap;\n"
     "\tu8   hxs_slot;\t\t\t/* parser HXS slot"),
    ("#define FMAN_PCD_FE_CLASS_MAC_MAX\t2\n",
     "#define FMAN_PCD_FE_CLASS_MAC_MAX\t2\n"
     "#define FMAN_PCD_FE_CLASS_NO_HXS\t0xffU\t/* F-366 */\n"),
)

PREFIX = ("\t\t\t    (vlan && vlan->tnl_type)) { /* F-260/F-261, F-358 */\n"
          "\t\t\t\tr[opc_off + oi++] = %s;\n")

EDITS = (
    # --- parser ---
    ("#define FMAN_PCD_PUNT_IP_WORDS\t\t20U", "#define FMAN_PCD_PUNT_IP_WORDS\t\t29U"),
    ("\t(FMAN_PCD_PUNT_TRANSIT | FMAN_PCD_PUNT_TRANSIT_ESP)\n",
     "\t(FMAN_PCD_PUNT_TRANSIT | FMAN_PCD_PUNT_TRANSIT_ESP | \\\n"
     "\t FMAN_PCD_PUNT_DECAP)\t/* F-366 */\n"),
    ("static u32 fman_pcd_punt_transit_bit(u16 proto)\n"
     "{\n"
     "\treturn proto == 50 ? FMAN_PCD_PUNT_TRANSIT_ESP : FMAN_PCD_PUNT_TRANSIT;\n"
     "}\n",
     "static bool fman_pcd_punt_ends(u16 proto, u32 transit)\n"
     "{\n"
     "\tif (proto == 50)\n"
     "\t\treturn transit & FMAN_PCD_PUNT_TRANSIT_ESP;\n"
     "\t/* F-366: a port that strips 6in4 parses on into it. */\n"
     "\tif (proto == 41 && (transit & FMAN_PCD_PUNT_DECAP))\n"
     "\t\treturn false;\n"
     "\treturn transit & FMAN_PCD_PUNT_TRANSIT;\n"
     "}\n"),
    ("\treturn label == 0x04bU ? (u8)(mask & FMAN_PCD_PUNT_TRANSIT_ESP) : 0;\n",
     "\treturn label == 0x04bU ? (u8)(mask & (FMAN_PCD_PUNT_TRANSIT_ESP |\n"
     "\t\t\t\t\t      FMAN_PCD_PUNT_DECAP)) : 0;\n"),
    ("\ttests = ((transit & FMAN_PCD_PUNT_TRANSIT) ? 3U : 0U) +\n"
     "\t\t((transit & FMAN_PCD_PUNT_TRANSIT_ESP) ? 1U : 0U);\n",
     "\ttests = ((transit & FMAN_PCD_PUNT_TRANSIT) ?\n"
     "\t\t (transit & FMAN_PCD_PUNT_DECAP ? 2U : 3U) : 0U) +\n"
     "\t\t((transit & FMAN_PCD_PUNT_TRANSIT_ESP) ? 1U : 0U) +\n"
     "\t\t((transit & FMAN_PCD_PUNT_DECAP) ? 4U : 0U);\t/* F-366 */\n"),
    ("\treturn tests ? 12U + 2U * tests : 12U;\n",
     "\t/* and 6 halfwords to recognise the outermost header */\n"
     "\treturn 12U + 2U * tests + (transit & FMAN_PCD_PUNT_DECAP ? 3U : 0U);\n"),
    ("\tn = 12U;\n"
     "\tfor (i = 0; proto[i]; i++)\n"
     "\t\tif (fman_pcd_punt_transit_bit(proto[i]) & transit)\n"
     "\t\t\tn += n == 12U ? 5U : 4U;\n",
     "\tn = transit & FMAN_PCD_PUNT_DECAP ? 34U : 12U;\n"
     "\tfor (i = 0; proto[i]; i++)\n"
     "\t\tif (fman_pcd_punt_ends(proto[i], transit))\n"
     "\t\t\tn += n == 12U ? 5U : 4U;\n"),
    ("\tfrom = 12U;\n\tfor (i = 0; proto[i]; i++) {\n"
     "\t\tif (!(fman_pcd_punt_transit_bit(proto[i]) & transit))\n",
     "\tfrom = 12U;\n"
     "\tif (transit & FMAN_PCD_PUNT_DECAP) {\n"
     "\t\t/* F-366: punt 6in4 (4in6) whose outer ECN field is CE, and\n"
     "\t\t * 6in4 in an outer fragment (MF or an offset) */\n"
     "\t\tconst u16 skip = (u16)(base + 33U);\n\n"
     "\t\t/* Only the outermost header: the strip takes that one off, and\n"
     "\t\t * this also runs for a header inside another tunnel. Parse\n"
     "\t\t * array byte 0x14 holds L3R bits 0-7 (RM table 5-349): the\n"
     "\t\t * family's \"first IP\" bit, alone or with \"options\". */\n"
     "\t\thw[from++] = 0;\n"
     "\t\thw[from++] = 0x3140;\n"
     "\t\thw[from++] = (u16)(0x4000U | (base + 18U));\n"
     "\t\thw[from++] = v6 ? 0x40 : 0x80;\n"
     "\t\thw[from++] = (u16)(0x5000U | skip);\n"
     "\t\thw[from++] = v6 ? 0x41 : 0x81;\n"
     "\t\tif (v6) {\t/* 4in6, plain or behind destination options */\n"
     "\t\t\thw[from++] = 0;\n"
     "\t\t\thw[from++] = 0x9b8e;\n"
     "\t\t\thw[from++] = (u16)(0x4000U | (base + 26U));\n"
     "\t\t\thw[from++] = 4;\n"
     "\t\t}\n"
     "\t\thw[from++] = 0;\n"
     "\t\thw[from++] = v6 ? 0x9b8e : 0xa78e;\n"
     "\t\thw[from++] = (u16)(0x5000U | skip);\t/* jump if not */\n"
     "\t\thw[from++] = v6 ? 60 : 41;\n"
     "\t\tif (!v6) {\n"
     "\t\t\thw[from++] = 0;\n"
     "\t\t\thw[from++] = 0x9f9a;\t\t/* MF and offset */\n"
     "\t\t\thw[from++] = (u16)(0x5000U | (base + punt));\n"
     "\t\t\thw[from++] = 0;\n"
     "\t\t}\n"
     "\t\thw[from++] = 0;\n"
     "\t\thw[from++] = v6 ? 0x8582 : 0x8782;\t\t/* ECN field */\n"
     "\t\thw[from++] = (u16)(0x4000U | (base + punt));\n"
     "\t\thw[from++] = 3;\n"
     "\t\t/* $nia = the strip class; an inner punt may still replace it */\n"
     "\t\thw[from++] = 0x095f;\n"
     "\t\thw[from++] = (u16)tnl_nia;\n"
     "\t\thw[from++] = (u16)(tnl_nia >> 16);\n"
     "\t}\n"
     "\tfor (i = 0; proto[i]; i++) {\n"
     "\t\tif (!fman_pcd_punt_ends(proto[i], transit))\n"),
    ("static int fman_pcd_punt_build_ip(u16 prs_off, u16 label, u32 nia, u32 transit,\n",
     "static int fman_pcd_punt_build_ip(u16 prs_off, u16 label, u32 nia, u32 transit,\n"
     "\t\t\t\t  u32 tnl_nia,\n"),
    ("\t    (label != 0x033U && label != 0x04bU) || nia >> 24)\n",
     "\t    (label != 0x033U && label != 0x04bU) || nia >> 24 ||\n"
     "\t    ((transit & FMAN_PCD_PUNT_DECAP) && (!tnl_nia || tnl_nia >> 24)))\n"),
    ("/*\n * Next engine for the port's own program of HXS entry @i, 0 when the shared\n",
     "/* F-366: KG_DIRECT next engine of a port's strip classes, [0] 4o6 (outer IPv6)\n"
     " * and [1] 6o4 (outer IPv4); 0 = no class. fman_pcd_punt_lock. */\n"
     "static u32 fman_pcd_tnl_nia[0x28][2];\n\n"
     "/* None once the port disarms: nothing may select a class that goes away. */\n"
     "static u32 fman_pcd_tnl_nia_locked(struct fman_pcd *pcd, u8 port, u32 label)\n"
     "{\n"
     "\tif (!pcd || port >= ARRAY_SIZE(fman_pcd_tnl_nia) ||\n"
     "\t    !test_bit(port, pcd->fe_port_armed) ||\n"
     "\t    (label != 0x033U && label != 0x04bU))\n"
     "\t\treturn 0;\n"
     "\treturn fman_pcd_tnl_nia[port][label == 0x033U];\n"
     "}\n\n"
     "/* Forget a strip class, unless an attached program still selects it. */\n"
     "static int fman_pcd_tnl_release(u8 port, u8 decap)\n"
     "{\n"
     "\tunsigned int i, j;\n"
     "\tint rc = 0;\n\n"
     "\tmutex_lock(&fman_pcd_punt_lock);\n"
     "\tfor (i = 0; i < ARRAY_SIZE(fman_pcd_punt_ports); i++)\n"
     "\t\tfor (j = 0; j < FMAN_PCD_PUNT_NHXS; j++)\n"
     "\t\t\tif (fman_pcd_punt_ports[i].port &&\n"
     "\t\t\t    fman_pcd_punt_ports[i].hw_port_id == port &&\n"
     "\t\t\t    (fman_pcd_punt_ports[i].transit[j] & FMAN_PCD_PUNT_DECAP))\n"
     "\t\t\t\trc = -EBUSY;\n"
     "\tif (!rc)\n"
     "\t\tfman_pcd_tnl_nia[port][decap - 1] = 0;\n"
     "\tmutex_unlock(&fman_pcd_punt_lock);\n"
     "\treturn rc;\n"
     "}\n\n"
     "/*\n * Next engine for the port's own program of HXS entry @i, 0 when the shared\n"),
    ("static int fman_pcd_punt_attach_locked(struct fman *fm, struct fman_pcd_punt_port *slot,\n"
     "\t\t\t\t       struct fman_port *port, u8 hw_port_id,\n"
     "\t\t\t\t       unsigned int i)\n",
     "static int fman_pcd_punt_attach_locked(struct fman *fm, struct fman_pcd_punt_port *slot,\n"
     "\t\t\t\t       struct fman_port *port, u8 hw_port_id,\n"
     "\t\t\t\t       unsigned int i, bool shared)\n"),
    (" * (F-364), else to the shared code. Punt lock held.\n",
     " * (F-364), else to the shared code, or to that in any case. Punt lock held.\n"),
    ("\tu8 transit = slot->want[i];\n",
     "\tconst u32 tnl_nia = fman_pcd_tnl_nia_locked(fman_get_pcd(fm), hw_port_id,\n"
     "\t\t\t\t\t\t    label);\t/* F-366 */\n"
     "\tu8 transit = shared ? 0 :\n"
     "\t\t     slot->want[i] & (tnl_nia ? 0xff : ~FMAN_PCD_PUNT_DECAP);\n"),
    ("\tu32 nia = fman_pcd_punt_nia_locked(fman_get_pcd(fm), hw_port_id, i);\n",
     "\tu32 nia = shared ? 0 :\n"
     "\t\t  fman_pcd_punt_nia_locked(fman_get_pcd(fm), hw_port_id, i);\n"),
    # set: compare with what is in effect, and never end without the punt
    ("\t\tif (want == have && (!want || transit == slot->want[i]))\n",
     "\t\t/* F-366: a program that fell short of @mask is built again. */\n"
     "\t\tif (!fman_pcd_tnl_nia_locked(fman_get_pcd(fm), hw_port_id,\n"
     "\t\t\t\t\t     fman_pcd_punt_hxs[i].label))\n"
     "\t\t\ttransit &= ~FMAN_PCD_PUNT_DECAP;\n"
     "\t\tif (want == have && (!want || transit == slot->transit[i]))\n"),
    ("\t\trc = want ? fman_pcd_punt_attach_locked(fm, slot, port, hw_port_id, i) :\n"
     "\t\t\t    fman_pcd_punt_detach_locked(fm, slot, port, i);\n"
     "\t\tif (rc && !ret)\n"
     "\t\t\tret = rc;\n",
     "\t\trc = want ? fman_pcd_punt_attach_locked(fm, slot, port, hw_port_id, i, false) :\n"
     "\t\t\t    fman_pcd_punt_detach_locked(fm, slot, port, i);\n"
     "\t\tif (rc && !ret)\n"
     "\t\t\tret = rc;\n"
     "\t\t/* F-366: the old program is gone; without any, the FE would drop\n"
     "\t\t * an expiring packet and answer nothing. */\n"
     "\t\tif (rc && want && have)\n"
     "\t\t\tfman_pcd_punt_attach_locked(fm, slot, port, hw_port_id, i, true);\n"),
    ("fman_pcd_punt_build_ip(off, (u16)label, nia, transit, code);",
     "fman_pcd_punt_build_ip(off, (u16)label, nia, transit, tnl_nia, code);"),
    # --- class ---
    ("struct fman_pcd_fe_class {\n\tbool active;\n",
     "struct fman_pcd_fe_class {\n\tbool active;\n"
     "\tu8   tnl_decap;\t\t/* F-366: no HXS hook; 1 = 4o6, 2 = 6o4 */\n"),
    ("int fman_pcd_fe_class_attach(struct fman *fm, u8 hw_port_id,\n",
     "/* F-366: a strip class shares a port with the ESP class and the other mode's\n"
     " * strip class. The ETH hook runs before the program that selects it, so the\n"
     " * L2 class can stay too; the UDP hook would replace $nia afterwards. */\n"
     "static bool fman_pcd_fe_class_tnl_clash(const struct fman_pcd_fe_class *cls,\n"
     "\t\t\t\t\tconst struct fman_pcd_fe_class_cfg *cfg)\n"
     "{\n"
     "\tconst u8 hxs = cls->tnl_decap ? cfg->hxs_slot : cls->hxs_slot;\n\n"
     "\tif (cls->tnl_decap && cfg->tnl_decap)\n"
     "\t\treturn cls->tnl_decap == cfg->tnl_decap;\n"
     "\treturn hxs != 0 && hxs != 12;\n"
     "}\n\n"
     "int fman_pcd_fe_class_attach(struct fman *fm, u8 hw_port_id,\n"),
    ("\tif (cfg->hxs_slot >= 16 || cfg->key_size == 0 || cfg->key_size > 56)\n",
     "\tif (cfg->tnl_decap ?\n"
     "\t    (cfg->tnl_decap > 2 || cfg->hxs_slot != FMAN_PCD_FE_CLASS_NO_HXS ||\n"
     "\t     cfg->code_words || cfg->mac_exclude_cnt ||\n"
     "\t     hw_port_id >= ARRAY_SIZE(fman_pcd_tnl_nia)) : cfg->hxs_slot >= 16)\n"
     "\t\treturn -EINVAL;\t/* F-366 */\n"
     "\tif (cfg->key_size == 0 || cfg->key_size > 56)\n"),
    ("\t\t\tu8 cur_hxs = fp->classes[c].hxs_slot;\n\n",
     "\t\t\tu8 cur_hxs = fp->classes[c].hxs_slot;\n\n"
     "\t\t\tif (fp->classes[c].tnl_decap || cfg->tnl_decap) {\t/* F-366 */\n"
     "\t\t\t\tif (!fman_pcd_fe_class_tnl_clash(&fp->classes[c], cfg))\n"
     "\t\t\t\t\tcontinue;\n"
     "\t\t\t\terr = -EBUSY;\n"
     "\t\t\t\tgoto out_unlock;\n"
     "\t\t\t}\n"),
    ("\t/* Reserve HXS slot + parser code RAM atomically against F-266 punt. */\n"
     "\tmutex_lock(&fman_pcd_punt_lock);\n",
     "\tif (cfg->tnl_decap)\n"
     "\t\tgoto reserved;\t/* F-366: no hook and no code of its own */\n"
     "\t/* Reserve HXS slot + parser code RAM atomically against F-266 punt. */\n"
     "\tmutex_lock(&fman_pcd_punt_lock);\n"),
    ("\t/* 1. Allocate per-port secondary DDR ehash table. */\n",
     "reserved:\n"
     "\t/* 1. Allocate per-port secondary DDR ehash table. */\n"),
    ("\t/* 4. Prepare soft-parser bytecode (F-324 ETH MAC-exclude filter,\n",
     "\tif (cfg->tnl_decap) {\n"
     "\t\tcode_words = 0;\n"
     "\t\tgoto publish;\n"
     "\t}\n\n"
     "\t/* 4. Prepare soft-parser bytecode (F-324 ETH MAC-exclude filter,\n"),
    ("\tspin_lock(&pcd->fe_stats_lock);\n\tcls->hxs_slot = cfg->hxs_slot;\n",
     "publish:\n"
     "\tspin_lock(&pcd->fe_stats_lock);\n"
     "\tcls->tnl_decap = cfg->tnl_decap;\t/* F-366 */\n"
     "\tcls->hxs_slot = cfg->hxs_slot;\n"),
    ("\t*class_idx_out = row;\n",
     "\tif (cfg->tnl_decap) {\t/* F-366: programs attached from here on use it */\n"
     "\t\tmutex_lock(&fman_pcd_punt_lock);\n"
     "\t\tfman_pcd_tnl_nia[hw_port_id][cfg->tnl_decap - 1] =\n"
     "\t\t\t0x00480300U | (scheme_id & 0x1FU);\n"
     "\t\tmutex_unlock(&fman_pcd_punt_lock);\n"
     "\t}\n"
     "\t*class_idx_out = row;\n"),
    ("err_release_prs:\n",
     "err_release_prs:\n"
     "\tif (cfg->tnl_decap)\t/* F-366 */\n"
     "\t\tgoto out_unlock;\n"),
    ("\t/* 1. Disarm HXS slot so no new frame enters the soft-parser hook. */\n",
     "\tif (cls->tnl_decap) {\n"
     "\t\t/* F-366: the programs that selected it are gone; drain them. */\n"
     "\t\terr = fman_pcd_tnl_release(port_id, cls->tnl_decap);\n"
     "\t\tif (err)\n"
     "\t\t\treturn err;\n"
     "\t\terr = fman_pcd_fe_teardown_sync(pcd);\n"
     "\t\tif (err)\n"
     "\t\t\tgoto fault;\n"
     "\t\tgoto unbind;\n"
     "\t}\n\n"
     "\t/* 1. Disarm HXS slot so no new frame enters the soft-parser hook. */\n"),
    ("\t/* 4. Unbind and zero-clear KG scheme (byte-exact pcd-snapshot). */\n",
     "unbind:\n"
     "\t/* 4. Unbind and zero-clear KG scheme (byte-exact pcd-snapshot). */\n"),
    # --- record ---
    ("\tif (vlan && vlan->tnl_type) {\n\t\tsize_t tnl_end = FMAN_EHASH_FLOW_KEY_OFF +\n"
     "\t\t\t\t ALIGN(key_size, sizeof(u32)) + 16 + 4 + 12 +\n",
     "\tif (vlan && vlan->tnl_type) {\n\t\tsize_t tnl_end = FMAN_EHASH_FLOW_KEY_OFF +\n"
     "\t\t\t\t ALIGN(key_size, sizeof(u32)) + 16 + 4 + 12 +\n"
     "\t\t\t\t (vlan->egress_mtu ? 8 : 0) +\t/* F-366 */\n"
     "\t\t\t\t (vlan->flags & FMAN_PCD_VLANF_PPPOE_INSERT ? 8 : 0) +\n"
     "\t\t\t\t (vlan->flags & FMAN_PCD_VLANF_PUSH ? 8 : 0) +\n"),
    ("\t\t    vlan->tnl_type > 2 || vlan->egress_mtu ||\n",
     "\t\t    vlan->tnl_type > 2 || vlan->tnl_decap ||\n"
     "\t\t    (vlan->tnl_inherit_tc && vlan->tnl_type != 1) ||\n"
     "\t\t    !vlan->egress_mtu != !(vlan->flags & FMAN_PCD_VLANF_FRAG_DISABLE) ||\n"),
    ("\t\t    (vlan->flags & (FMAN_PCD_VLANF_PUSH |\n"
     "\t\t\t\t    FMAN_PCD_VLANF_PPPOE_STRIP |\n"
     "\t\t\t\t    FMAN_PCD_VLANF_PPPOE_INSERT |\n",
     "\t\t    (vlan->flags & (FMAN_PCD_VLANF_PPPOE_STRIP |\n"),
    ("\t\t\t\t    FMAN_PCD_VLANF_NATT_INBOUND |\n"
     "\t\t\t\t    FMAN_PCD_VLANF_FRAG_DISABLE)))\n"
     "\t\t\treturn -EOPNOTSUPP;\n"
     "\t\tif (tnl_end > 256)\n"
     "\t\t\treturn -E2BIG;\n"
     "\t}\n",
     "\t\t\t\t    FMAN_PCD_VLANF_NATT_INBOUND)))\n"
     "\t\t\treturn -EOPNOTSUPP;\n"
     "\t\tif (tnl_end > 256)\n"
     "\t\t\treturn -E2BIG;\n"
     "\t}\n"
     "\t/* F-366: a strip is a plain routed L2/TX record plus 0x19, with at most\n"
     "\t * the outer packet's tag and PPPoE session off and one VLAN push.\n"
     "\t * eth_type is the carried family. */\n"
     "\tif (vlan && vlan->tnl_decap &&\n"
     "\t    (!(l2_dst && l2_src && eth_type) || vlan->tnl_decap > 2 ||\n"
     "\t     eth_type != (vlan->tnl_decap == 1 ? 0x0800 : 0x86dd) ||\n"
     "\t     (nat && nat->flags) || vlan->egress_mtu || vlan->sec_police ||\n"
     "\t     vlan->dscp_fq_map || vlan->natpt_dir || vlan->push_tpid2 ||\n"
     "\t     vlan->dscp_pcp_map || vlan->tnl_inherit_tc ||\n"
     "\t     (vlan->flags & ~(FMAN_PCD_VLANF_PUSH | FMAN_PCD_VLANF_POP |\n"
     "\t\t\t      FMAN_PCD_VLANF_PPPOE_STRIP))))\n"
     "\t\treturn -EOPNOTSUPP;\n"),
    (PREFIX % "FMAN_EHASH_OPC_UPDATE_ETH_RX_STATS",
     (PREFIX % "FMAN_EHASH_OPC_UPDATE_ETH_RX_STATS").replace(
         "vlan->tnl_type))", "(vlan->tnl_type || vlan->tnl_decap)))")),
    (PREFIX % "FMAN_EHASH_OPC_STRIP_ALL_VLAN",
     (PREFIX % "FMAN_EHASH_OPC_STRIP_ALL_VLAN").replace(
         "vlan->tnl_type))", "(vlan->tnl_type || vlan->tnl_decap)))")),
    ("\t\t\t\t\tcpu_to_be32(((u32)vlan->tnl_type << 24) |\n",
     "\t\t\t\t\tcpu_to_be32(((u32)vlan->tnl_type << 24) |\n"
     "\t\t\t\t\t\t    (vlan->tnl_inherit_tc ? BIT(27) : 0) |\t/* F-366 */\n"),
    ("\t\t\tvlan_oi = oi;\t/* prefix opcodes",
     "\t\t\tif (vlan && vlan->tnl_decap) {\n"
     "\t\t\t\tr[opc_off + oi++] = 0x19;\t/* F-366: REMOVE_FIRST_IP_HDR */\n"
     "\t\t\t\t*(__be32 *)(r + ttl_param_off) = 0;\n"
     "\t\t\t\tttl_param_off += 4;\n"
     "\t\t\t}\n"
     "\t\t\tvlan_oi = oi;\t/* prefix opcodes"),
    ("\t\t\t.tnl_type    = action->tnl_type,\t/* F-358 */\n",
     "\t\t\t.tnl_type    = action->tnl_type,\t/* F-358 */\n"
     "\t\t\t.tnl_decap   = action->tnl_decap,\t/* F-366 */\n"
     "\t\t\t.tnl_inherit_tc = action->tnl_inherit_tc,\n"),
    ("\t\t\t\t\t\t  action->tnl_type) ? &_vlan : NULL,\n",
     "\t\t\t\t\t\t  action->tnl_type ||\n"
     "\t\t\t\t\t\t  action->tnl_decap) ? &_vlan : NULL,\n"),
)


def apply(root: Path) -> None:
    out = {}
    for rel, edits in ((FILE, EDITS), (HDR, HDR_EDITS)):
        path = root / rel
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            sys.exit(f"### {MARK}: FATAL: {path} not found")
        if MARK in text:
            print(f"### {MARK}: {rel.name} already applied")
            continue
        for old, new in edits:
            if text.count(old) != 1:
                sys.exit(f"### {MARK}: FATAL: {rel.name}: {old[:90]!r} found {text.count(old)} times (expected 1)")
            text = text.replace(old, new)
        out[path] = text
    for path, text in out.items():
        path.write_text(text, encoding="utf-8")
        print(f"### {MARK}: patched {path}")


if __name__ == "__main__":
    apply(Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd())

"""F-364: send soft-parser punts through the port's CPU punt policer.

F-352 meters ehash misses, but the F-266/F-332/F-334 parser punts (TCP
SYN/FIN/RST, TTL or hop limit <= 1, IPv4 options, IPv6 hop-by-hop) went around
the meter: TCP to the port's RSS scheme, the rest to its default FQ. When the
port has a punt profile, each parser program now names that profile as its next
engine; the profile hands conforming frames to the same RSS scheme.

The IPv4 and IPv6 routines are shared code with absolute jumps, so a metered
port gets its own relocated copy in the F-323 parser arena (3 slots each). Ports
without a profile keep the shared code. Disarm is refused while any per-port
copy is attached, because the profile and the scheme must outlive it.

Must run after F-332, F-334 and F-352. Idempotent; count-gated anchors.
"""

import sys
from pathlib import Path

MARK = "F-364"
FILE = Path("drivers/net/ethernet/freescale/fman/fman_pcd.c")

EDITS = (
    # published profile id, readable under the punt lock
    ("\tu8 fe_port_profile[0x28];\n",
     "\tu8 fe_port_profile[0x28];\n\n"
     "\t/* F-364: punt policer profile of an armed port, 0 = none. Set before\n"
     "\t * fe_port_armed and cleared after it, so a reader that holds\n"
     "\t * fman_pcd_punt_lock and sees the port armed may use it. */\n"
     "\tu8 fe_punt_plcr[0x28];\n"),
    ("\terr = fman_pcd_plcr_alloc_punt(pcd, port_id, &hw, &fp->miss_plcr_profile_id);\n"
     "\tif (err) {\n"
     "\t\t*unowned = !fp->miss_plcr_profile_id;\n"
     "\t\treturn err;\n"
     "\t}\n"
     "\treturn fman_pcd_fe_node_set_miss_action(pcd, node_off,\n"
     "\t\t\t\t\t       FE_MISS_PLCR_NIA | fp->miss_plcr_profile_id);\n",
     "\terr = fman_pcd_plcr_alloc_punt(pcd, port_id, &hw, &fp->miss_plcr_profile_id);\n"
     "\tif (err) {\n"
     "\t\t*unowned = !fp->miss_plcr_profile_id;\n"
     "\t\treturn err;\n"
     "\t}\n"
     "\terr = fman_pcd_fe_node_set_miss_action(pcd, node_off,\n"
     "\t\t\t\t\t       FE_MISS_PLCR_NIA | fp->miss_plcr_profile_id);\n"
     "\tif (!err)\n"
     "\t\tWRITE_ONCE(pcd->fe_punt_plcr[port_id], fp->miss_plcr_profile_id);\n"
     "\treturn err;\n"),
    ("\tif (!fp || !fp->miss_plcr_profile_id)\n"
     "\t\treturn 0;\n\n"
     "\t/* The caller has detached every MISS producer",
     "\tif (!fp || !fp->miss_plcr_profile_id)\n"
     "\t\treturn 0;\n"
     "\tWRITE_ONCE(pcd->fe_punt_plcr[port_id], 0);\n\n"
     "\t/* The caller has detached every MISS producer"),
    # per-HXS copies instead of one TCP copy
    ("#define FMAN_PCD_PUNT_TCP_RSS_SLOTS\t3U\n",
     "#define FMAN_PCD_PUNT_IP_WORDS\t\t12U\t/* F-364 */\n"
     "#define FMAN_PCD_PUNT_SLOTS(words)\tDIV_ROUND_UP(words, 4U)\t/* 16 B each */\n"),
    ("\t/* F-332: per-port TCP HXS 4-core RSS punt state in G4 parser arena. */\n"
     "\tbool tcp_rss_active;\n"
     "\tu8 tcp_rss_sid;\n"
     "\tu16 tcp_prs_off;\n"
     "\tu32 tcp_prev_code[FMAN_PCD_PUNT_TCP_RSS_WORDS];\n",
     "\t/* F-332/F-364: the port's own program of each HXS in the G4 parser\n"
     "\t * arena; offset 0 = the HXS runs the shared code. */\n"
     "\tu16 copy_off[FMAN_PCD_PUNT_NHXS];\n"
     "\tu8 copy_words[FMAN_PCD_PUNT_NHXS];\n"
     "\tu32 copy_prev[FMAN_PCD_PUNT_NHXS][FMAN_PCD_PUNT_IP_WORDS];\n"),
    # TCP emitter takes the next engine
    (" * at @prs_off targeting @rss_sid ($nia=$hpnia=0x00480100|rss_sid) with\n",
     " * at @prs_off with $nia=$hpnia=@nia (RSS scheme or F-364 policer) and\n"),
    ("static int fman_pcd_punt_build_tcp_rss(u16 prs_off, u8 rss_sid,\n",
     "static int fman_pcd_punt_build_tcp_rss(u16 prs_off, u32 nia,\n"),
    ("\tu32 base_pc, ret_pc, lo;\n", "\tu32 base_pc, ret_pc, lo, hi;\n"),
    ("\t    prs_off + FMAN_PCD_PUNT_TCP_RSS_WORDS * 4U > 0x800U ||\n"
     "\t    rss_sid >= 32U)\n",
     "\t    prs_off + FMAN_PCD_PUNT_TCP_RSS_WORDS * 4U > 0x800U ||\n"
     "\t    nia >> 24)\n"),
    ("\tlo = 0x0100U | (u32)(rss_sid & 0x1FU);\n",
     "\tlo = nia & 0xffffU;\n\thi = nia >> 16;\n"),
    ("\tcode[5] = (lo << 16) | 0x0048U;\n", "\tcode[5] = (lo << 16) | hi;\n"),
    ("\tcode[7] = 0x00480001U;\n\tcode[8] = 0x1bfe0001U;\n\tcode[9] = 0x1bfe0000U;\n\treturn 0;\n}\n",
     "\tcode[7] = (hi << 16) | 1U;\n\tcode[8] = 0x1bfe0001U;\n\tcode[9] = 0x1bfe0000U;\n\treturn 0;\n}\n"
     "\n"
     "/*\n"
     " * F-364: relocate the shared IPv4 or IPv6 routine at @label to @prs_off with\n"
     " * $nia=$hpnia=@nia. Halfwords 2, 6 and 10 jump to the punt (+13) and 12 to\n"
     " * the return (+21). A punt confirms its header before it ends the parse, so\n"
     " * the RSS scheme behind the policer can hash the addresses; it does not go\n"
     " * back to the hard parser, where a later class hook would replace $nia.\n"
     " */\n"
     "static int fman_pcd_punt_build_ip(u16 prs_off, u16 label, u32 nia,\n"
     "\t\t\t\t  u32 code[FMAN_PCD_PUNT_IP_WORDS])\n"
     "{\n"
     "\tconst unsigned int base = prs_off / 2U;\n"
     "\tu16 hw[FMAN_PCD_PUNT_IP_WORDS * 2];\n"
     "\tunsigned int i, from;\n"
     "\n"
     "\tif (!code || prs_off < 0x100U || (prs_off & 3U) ||\n"
     "\t    prs_off + FMAN_PCD_PUNT_IP_WORDS * 4U > 0x800U ||\n"
     "\t    (label != 0x033U && label != 0x04bU) || nia >> 24)\n"
     "\t\treturn -EINVAL;\n"
     "\tfor (i = 0; i < 13U; i++) {\n"
     "\t\tfrom = label - 0x020U + i;\n"
     "\t\thw[i] = (u16)(fman_pcd_punt_code[from / 2U] >>\n"
     "\t\t\t      ((from & 1U) ? 0 : 16));\n"
     "\t}\n"
     "\tfor (i = 2; i <= 10U; i += 4)\n"
     "\t\thw[i] = (u16)((hw[i] & ~0x3ffU) | (base + 13U));\n"
     "\thw[12] = (u16)((hw[12] & ~0x3ffU) | (base + 21U));\n"
     "\thw[13] = 0x095f;\t\t/* $nia */\n"
     "\thw[14] = (u16)nia;\n"
     "\thw[15] = (u16)(nia >> 16);\n"
     "\thw[16] = 0x094f;\t\t/* $hpnia */\n"
     "\thw[17] = (u16)nia;\n"
     "\thw[18] = (u16)(nia >> 16);\n"
     "\thw[19] = 0x0001;\t\t/* confirm */\n"
     "\thw[20] = 0x1bff;\t\t/* end of parse */\n"
     "\thw[21] = 0x0001;\n"
     "\thw[22] = 0x1bfe;\t\t/* back to the hard parser */\n"
     "\thw[23] = 0;\n"
     "\tfor (i = 0; i < FMAN_PCD_PUNT_IP_WORDS; i++)\n"
     "\t\tcode[i] = ((u32)hw[2 * i] << 16) | hw[2 * i + 1];\n"
     "\treturn 0;\n"
     "}\n"
     "\n"
     "/*\n"
     " * Next engine for the port's own program of HXS entry @i, 0 when the shared\n"
     " * code is right: the punt policer, or for TCP the miss RSS scheme (F-332).\n"
     " */\n"
     "static u32 fman_pcd_punt_nia_locked(struct fman_pcd *pcd, u8 port, unsigned int i)\n"
     "{\n"
     "\tu8 sid, id;\n"
     "\n"
     "\tif (!pcd || port >= ARRAY_SIZE(pcd->fe_punt_plcr) ||\n"
     "\t    !test_bit(port, pcd->fe_port_armed) ||\n"
     "\t    fman_pcd_kg_port_get_miss_rss_scheme(pcd, port, &sid))\n"
     "\t\treturn 0;\n"
     "\tid = READ_ONCE(pcd->fe_punt_plcr[port]);\n"
     "\tif (id)\n"
     "\t\treturn FE_MISS_PLCR_NIA | id;\n"
     "\treturn fman_pcd_punt_hxs[i].feature == FMAN_PCD_PUNT_TCP_CTL ?\n"
     "\t       0x00480100U | sid : 0;\n"
     "}\n"),
    # fence covers every copy
    ("\tunsigned int i;\n\tint ret = 0;\n\n\tmutex_lock(&fman_pcd_punt_lock);\n"
     "\tfor (i = 0; i < ARRAY_SIZE(fman_pcd_punt_ports); i++) {\n"
     "\t\tif (fman_pcd_punt_ports[i].port &&\n"
     "\t\t    fman_pcd_punt_ports[i].hw_port_id == (u8)port_id &&\n"
     "\t\t    fman_pcd_punt_ports[i].tcp_rss_active) {\n",
     "\tunsigned int i;\n\tint ret = 0;\n\n\tmutex_lock(&fman_pcd_punt_lock);\n"
     "\tfor (i = 0; i < ARRAY_SIZE(fman_pcd_punt_ports); i++) {\n"
     "\t\tif (fman_pcd_punt_ports[i].port &&\n"
     "\t\t    fman_pcd_punt_ports[i].hw_port_id == (u8)port_id &&\n"
     "\t\t    memchr_inv(fman_pcd_punt_ports[i].copy_off, 0,\n"
     "\t\t\t       sizeof(fman_pcd_punt_ports[i].copy_off))) {\n"),
    ("disarm refused while TCP RSS punt active\\n",
     "disarm refused while a per-port parser punt is attached\\n"),
)

SET_DOC = "/**\n * fman_pcd_ctl_punt_set() - choose which frames one RX port punts\n"
HELPERS = """\
/*
 * Attach HXS entry @i of a port: to a program of its own when one is needed
 * (F-364), else to the shared code. Punt lock held.
 */
static int fman_pcd_punt_attach_locked(struct fman *fm, struct fman_pcd_punt_port *slot,
\t\t\t\t       struct fman_port *port, u8 hw_port_id,
\t\t\t\t       unsigned int i)
{
\tconst bool tcp = fman_pcd_punt_hxs[i].feature == FMAN_PCD_PUNT_TCP_CTL;
\tconst unsigned int words = tcp ? FMAN_PCD_PUNT_TCP_RSS_WORDS :
\t\t\t\t\t FMAN_PCD_PUNT_IP_WORDS;
\tu32 label = fman_pcd_punt_hxs[i].label;
\tu32 nia = fman_pcd_punt_nia_locked(fman_get_pcd(fm), hw_port_id, i);
\tu32 code[FMAN_PCD_PUNT_IP_WORDS];
\tu16 off = 0;
\tint rc = 0;

\tif (nia)
\t\trc = fman_pcd_g4_prs_alloc_locked(FMAN_PCD_PUNT_SLOTS(words), &off);
\tif (rc == -ENOSPC) {
\t\tpr_warn_ratelimited("fman_pcd: F-364 port 0x%02x parser arena full; HXS %u punts to one FQ, unmetered\\n",
\t\t\t\t    hw_port_id, fman_pcd_punt_hxs[i].hxs);
\t\toff = 0;
\t} else if (rc) {
\t\treturn rc;
\t}
\tif (off) {
\t\trc = tcp ? fman_pcd_punt_build_tcp_rss(off, nia, code) :
\t\t\t   fman_pcd_punt_build_ip(off, (u16)label, nia, code);
\t\tif (rc) {
\t\t\tfman_pcd_g4_prs_free_locked(off, FMAN_PCD_PUNT_SLOTS(words));
\t\t\treturn rc;
\t\t}
\t\trc = fman_pcd_prs_write(fm, off, code, slot->copy_prev[i], words);
\t\tif (rc) {
\t\t\t/* Nothing was written; any other error keeps the slots. */
\t\t\tif (rc == -ETIMEDOUT)
\t\t\t\tfman_pcd_g4_prs_free_locked(off, FMAN_PCD_PUNT_SLOTS(words));
\t\t\treturn rc;
\t\t}
\t\tlabel = off / 2U;
\t}
\trc = fman_port_sp_attach(port, fman_pcd_punt_hxs[i].hxs, label,
\t\t\t\t &slot->saved_ssa[i]);
\tif (rc) {
\t\tif (off && !fman_pcd_prs_write(fm, off, slot->copy_prev[i], NULL, words))
\t\t\tfman_pcd_g4_prs_free_locked(off, FMAN_PCD_PUNT_SLOTS(words));
\t\treturn rc;
\t}
\tslot->copy_off[i] = off;
\tslot->copy_words[i] = (u8)words;
\tslot->attached |= BIT(i);
\treturn 0;
}

/* Detach HXS entry @i and take back its own program. Punt lock held. */
static int fman_pcd_punt_detach_locked(struct fman *fm, struct fman_pcd_punt_port *slot,
\t\t\t\t       struct fman_port *port, unsigned int i)
{
\tconst unsigned int words = slot->copy_words[i];
\tconst u16 off = slot->copy_off[i];
\tint rc;

\trc = fman_port_sp_disarm(port, fman_pcd_punt_hxs[i].hxs, slot->saved_ssa[i]);
\tif (rc)
\t\treturn rc;
\tslot->attached &= ~BIT(i);
\tslot->copy_off[i] = 0;
\tif (!off)
\t\treturn 0;
\t/* Nothing jumps there any more; a failed restore keeps the slots. */
\trc = fman_pcd_prs_write(fm, off, slot->copy_prev[i], NULL, words);
\tif (!rc)
\t\tfman_pcd_g4_prs_free_locked(off, FMAN_PCD_PUNT_SLOTS(words));
\treturn rc;
}

"""
LOOP_START = "\t\tu32 label = fman_pcd_punt_hxs[i].label;\n\t\tbool used_rss = false;\n"
LOOP_END = "\t\tif (rc) {\n\t\t\tif (!ret)\n\t\t\t\tret = rc;\n\t\t\tcontinue;\n\t\t}\n\t\tslot->attached ^= BIT(i);\n"
LOOP_NEW = """\
\t\tint rc;

\t\tif (want == have)
\t\t\tcontinue;
\t\trc = want ? fman_pcd_punt_attach_locked(fm, slot, port, hw_port_id, i) :
\t\t\t    fman_pcd_punt_detach_locked(fm, slot, port, i);
\t\tif (rc && !ret)
\t\t\tret = rc;
"""


def apply(root: Path) -> None:
    path = root / FILE
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        sys.exit(f"### {MARK}: FATAL: {path} not found")
    if MARK in text:
        print(f"### {MARK}: already applied")
        return
    for old, new in EDITS:
        if text.count(old) != 1:
            sys.exit(f"### {MARK}: FATAL: {old[:70]!r} found {text.count(old)} times (expected 1)")
        text = text.replace(old, new)
    if text.count(LOOP_START) != 1:
        sys.exit(f"### {MARK}: FATAL: punt loop start found {text.count(LOOP_START)} times (expected 1)")
    start = text.index(LOOP_START)
    end = text.find(LOOP_END, start)
    if end < 0 or end - start > 5000:
        sys.exit(f"### {MARK}: FATAL: punt loop end not found")
    text = text[:start] + LOOP_NEW + text[end + len(LOOP_END):]
    if text.count(SET_DOC) != 1:
        sys.exit(f"### {MARK}: FATAL: punt_set kernel-doc found {text.count(SET_DOC)} times (expected 1)")
    path.write_text(text.replace(SET_DOC, HELPERS + SET_DOC), encoding="utf-8")
    print(f"### {MARK}: patched {path}")


if __name__ == "__main__":
    apply(Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd())
